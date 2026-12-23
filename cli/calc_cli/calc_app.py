"""`calc` command line entry point (typer)."""

import getpass
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, cast

import boto3
import typer
from calc_core.domain import ids
from calc_core.domain.expression import parse_expression
from calc_core.domain.serialization import decimal_to_float
from rich.console import Console

from calc_cli.common import auth
from calc_cli.common.auth import CognitoClient, cognito_client
from calc_cli.common.config import (
    EXIT_TECHNICAL,
    CalcHome,
    CliError,
    CloudFormationClient,
    Config,
    config_from_file,
    config_from_stack,
    load_config,
    save_config,
)
from calc_cli.common.graphql import GraphQlClient, GraphQlTransport, RequestsTransport
from calc_cli.common.output import history_table, print_calculation, verbose_trace
from calc_cli.common.ws_session import (
    HEARTBEAT_SECONDS,
    Session,
    WebsocketsConnector,
    WsConnector,
    require_secure_url,
)

EXIT_BUSINESS = 2
_DEFAULT_HISTORY_LIMIT = 20
_NO_WEBSOCKET = "this stack has no WebSocket endpoint; run 'calc configure --stack <stack>' again"


def _cloudformation_client(profile: str | None, region: str | None) -> CloudFormationClient:
    session = boto3.Session(profile_name=profile, region_name=region)
    client: Any = session.client("cloudformation")
    return cast(CloudFormationClient, client)


@dataclass
class Dependencies:
    """Everything with side effects, replaceable in tests."""

    home: CalcHome = field(default_factory=CalcHome)
    transport: GraphQlTransport = field(default_factory=RequestsTransport)
    cloudformation_factory: Callable[[str | None, str | None], CloudFormationClient] = (
        _cloudformation_client
    )
    cognito_factory: Callable[[str], CognitoClient] = cognito_client
    prompt_email: Callable[[], str] = lambda: input("Email: ")
    prompt_password: Callable[[], str] = lambda: getpass.getpass("Password: ")
    now: Callable[[], float] = time.time
    ws_connector: WsConnector = field(default_factory=WebsocketsConnector)
    read_line: Callable[[], str] = lambda: input("> ")
    heartbeat_seconds: float = HEARTBEAT_SECONDS
    out: Console = field(default_factory=Console)
    err: Console = field(default_factory=lambda: Console(stderr=True))


def create_app(deps: Dependencies | None = None) -> typer.Typer:
    deps = deps or Dependencies()
    app = typer.Typer(
        help="Real-time calculator client.",
        no_args_is_help=True,
        pretty_exceptions_show_locals=False,
    )

    def fail(message: str, code: int = EXIT_TECHNICAL) -> typer.Exit:
        deps.err.print(f"error: {message}", markup=False)
        return typer.Exit(code)

    @app.command()
    def configure(
        stack: Annotated[
            str | None,
            typer.Option(help="CloudFormation stack name, for example stk-useast2-oecalc-ws-dev."),
        ] = None,
        outputs_file: Annotated[
            Path | None,
            typer.Option(
                help="Outputs of the Terraform path (terragrunt output -json client_config)."
            ),
        ] = None,
        profile: Annotated[str | None, typer.Option(help="AWS profile.")] = None,
        region: Annotated[str | None, typer.Option(help="AWS region.")] = None,
        user_pool_id: Annotated[str | None, typer.Option(help="Explicit user pool id.")] = None,
        client_id: Annotated[str | None, typer.Option(help="Explicit app client id.")] = None,
        graphql_url: Annotated[str | None, typer.Option(help="Explicit GraphQL URL.")] = None,
    ) -> None:
        """Write ~/.calc/config.json from stack outputs or explicit values."""
        try:
            if stack and outputs_file:
                raise CliError("pass --stack or --outputs-file, not both")
            if outputs_file:
                config = config_from_file(outputs_file)
            elif stack:
                config = config_from_stack(deps.cloudformation_factory(profile, region), stack)
            elif region and user_pool_id and client_id and graphql_url:
                config = Config(region, user_pool_id, client_id, graphql_url)
            else:
                raise CliError(
                    "pass --stack or --outputs-file, "
                    "or all of --region --user-pool-id --client-id --graphql-url"
                )
            save_config(deps.home, config)
        except CliError as error:
            raise fail(str(error)) from None
        except Exception:
            raise fail("could not read the stack outputs") from None
        deps.out.print(f"Configuration saved to {deps.home.config_path}", markup=False)

    @app.command()
    def login() -> None:
        """Sign in with email and password (the password is not echoed)."""
        try:
            config = load_config(deps.home)
            auth.login(
                deps.cognito_factory(config.region),
                config,
                deps.prompt_email(),
                deps.prompt_password(),
                deps.home,
                deps.now,
            )
        except CliError as error:
            raise fail(str(error)) from None
        deps.out.print("Signed in.")

    @app.command()
    def logout() -> None:
        """Delete the stored tokens."""
        auth.logout(deps.home)
        deps.out.print("Signed out.")

    @app.command()
    def whoami() -> None:
        """Print the email and sub of the signed-in user."""
        try:
            email, sub = auth.identity_from_token(auth.load_tokens(deps.home).id_token)
        except CliError as error:
            raise fail(str(error)) from None
        deps.out.print(f"email: {email}", markup=False)
        deps.out.print(f"sub: {sub}", markup=False)

    def graphql_client(verbose: bool) -> GraphQlClient:
        config = load_config(deps.home)
        token = auth.valid_id_token(
            deps.cognito_factory(config.region), config, deps.home, deps.now
        )
        correlation_id = ids.generate_correlation_id()
        trace = verbose_trace(deps.err, correlation_id) if verbose else None
        return GraphQlClient(deps.transport, config.graphql_url, token, correlation_id, trace)

    @app.command()
    def compute(
        expression: Annotated[str, typer.Argument(help='Expression such as "10 / 2".')],
        tx_id: Annotated[str | None, typer.Option(help="Reuse a transaction id.")] = None,
        verbose: Annotated[bool, typer.Option(help="Show redacted exchanges.")] = False,
    ) -> None:
        """Compute one operation and print the result and its txId."""
        try:
            parsed = parse_expression(expression)
            if tx_id is not None and not ids.is_valid_tx_id(tx_id):
                raise ValueError("--tx-id must be a UUID v4")
            tx_id = tx_id or ids.generate_tx_id()
            item = graphql_client(verbose).calculate(
                tx_id, decimal_to_float(parsed.a), decimal_to_float(parsed.b), parsed.op.value
            )
        except (ValueError, CliError) as error:
            raise fail(str(error)) from None
        if not print_calculation(deps.out, item):
            raise typer.Exit(EXIT_BUSINESS)

    @app.command()
    def session() -> None:
        """Open a live WebSocket session: type expressions, `exit` or Ctrl+C to leave."""
        try:
            config = load_config(deps.home)
            cognito = deps.cognito_factory(config.region)

            def token() -> str:
                return auth.valid_id_token(cognito, config, deps.home, deps.now)

            if not config.websocket_url:
                raise CliError(_NO_WEBSOCKET)
            require_secure_url(config.websocket_url)
            live = Session(
                deps.ws_connector,
                config.websocket_url,
                token,
                deps.out,
                deps.err,
                deps.heartbeat_seconds,
            )
            live.open()
        except CliError as error:
            raise fail(str(error)) from None
        started = datetime.fromtimestamp(deps.now(), UTC).isoformat()
        deps.out.print(f"Connected (session started {started})", markup=False)
        try:
            live.run(deps.read_line)
        except CliError as error:
            raise fail(str(error)) from None

    @app.command()
    def history(
        last: Annotated[int | None, typer.Option(min=1, help="Number of entries.")] = None,
        since: Annotated[str | None, typer.Option(help="ISO 8601 lower bound.")] = None,
        verbose: Annotated[bool, typer.Option(help="Show redacted exchanges.")] = False,
    ) -> None:
        """List past calculations, newest first."""
        try:
            if since is not None:
                datetime.fromisoformat(since.replace("Z", "+00:00"))
            items = graphql_client(verbose).history(last or _DEFAULT_HISTORY_LIMIT, since)
        except ValueError:
            raise fail(
                "--since must be an ISO 8601 date, for example 2026-10-06T00:00:00Z"
            ) from None
        except CliError as error:
            raise fail(str(error)) from None
        deps.out.print(history_table(items))

    return app


app = create_app()
