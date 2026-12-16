"""`calc-ops` command line entry point: the operator's live monitor (typer)."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Annotated

import typer
from rich.console import Console

from calc_cli.common import auth
from calc_cli.common.auth import CognitoClient, cognito_client
from calc_cli.common.config import EXIT_TECHNICAL, CalcHome, CliError, load_config
from calc_cli.common.events_client import EventsConnector, OpsWatcher, WebsocketsEventsConnector

_NO_EVENTS = "this stack has no Events API endpoint; run 'calc configure --stack <stack>' again"


@dataclass
class OpsDependencies:
    """Everything with side effects, replaceable in tests."""

    home: CalcHome = field(default_factory=CalcHome)
    cognito_factory: Callable[[str], CognitoClient] = cognito_client
    now: Callable[[], float] = time.time
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    events_connector: EventsConnector = field(default_factory=WebsocketsEventsConnector)
    out: Console = field(default_factory=Console)
    err: Console = field(default_factory=lambda: Console(stderr=True))


def create_app(deps: OpsDependencies | None = None) -> typer.Typer:
    deps = deps or OpsDependencies()
    app = typer.Typer(
        help="Live operations monitor (operators only).",
        no_args_is_help=True,
        pretty_exceptions_show_locals=False,
    )

    @app.callback()
    def main() -> None:
        """Operator tools; `watch` is the only command today."""

    @app.command()
    def watch(
        max_events: Annotated[int | None, typer.Option(min=1, hidden=True)] = None,
        max_seconds: Annotated[float | None, typer.Option(min=0.1, hidden=True)] = None,
    ) -> None:
        """Watch every user's operations and sessions live; Ctrl+C to stop.

        Uses the same configuration and sign-in as `calc` (`calc configure`, `calc login`); the
        user must belong to the `ops` group. Hidden options for tests and the e2e driver:
        `--max-events N` and `--max-seconds S` stop the command (exit 0, with the summary) once
        N events were received or S seconds passed.
        """
        try:
            config = load_config(deps.home)
            if not config.events_http_domain or not config.events_realtime_domain:
                raise CliError(_NO_EVENTS)
            cognito = deps.cognito_factory(config.region)

            def token() -> str:
                return auth.valid_id_token(cognito, config, deps.home, deps.now)

            token()
            OpsWatcher(
                deps.events_connector,
                config.events_realtime_domain,
                config.events_http_domain,
                token,
                deps.out,
                deps.err,
                deps.clock,
                deps.sleep,
                max_events,
                max_seconds,
            ).run()
        except CliError as error:
            deps.err.print(f"error: {error}", markup=False)
            raise typer.Exit(EXIT_TECHNICAL) from None

    return app


app = create_app()
