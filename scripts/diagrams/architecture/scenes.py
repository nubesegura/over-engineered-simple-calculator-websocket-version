"""Scenes of the architecture page: nodes, edges and the steps of each scenario, drawn from what is built.

Each node and edge belongs to one scene (its id starts with the scene prefix). build.py hides everything else at
the start of a scene, so every scene can place its own nodes in the shared zones of layout.py.
Every claim in a caption must be traceable to template.yaml, src/, graphql/, appsync/, scripts/ or
.github/workflows/; the README lists the sources and what was left out.
"""

from typing import Any

from layout import EXT, OUT, C, D, E, M

NODES: dict[str, dict[str, Any]] = {}
EDGES: dict[str, dict[str, Any]] = {}
SCENES: list[dict[str, Any]] = []
_scene = ""


def begin(scene_id: str) -> None:
    global _scene
    _scene = scene_id


def node(
    nid: str,
    slot: dict[str, int],
    kind: str,
    icon: str,
    title: str,
    sub: str,
    detail: str,
    **kw: Any,
) -> None:
    if nid in NODES:
        raise ValueError(f"duplicate node {nid}")
    NODES[nid] = {
        **slot,
        "kind": kind,
        "icon": icon,
        "title": title,
        "sub": sub,
        "detail": detail,
        "scene": _scene,
        **kw,
    }


def edge(eid: str, a: str, b: str, kind: str, label: str = "", **kw: Any) -> None:
    if eid in EDGES:
        raise ValueError(f"duplicate edge {eid}")
    e: dict[str, Any] = {"from": a, "to": b, "kind": kind, "scene": _scene, **kw}
    if label:
        e["label"] = label
    EDGES[eid] = e


def scene(
    tab: str,
    desc: str,
    steps: list[dict[str, Any]],
    late: tuple[str, ...] = (),
    start: dict[str, Any] | None = None,
) -> None:
    SCENES.append(
        {
            "id": _scene,
            "tab": tab,
            "desc": desc,
            "steps": steps,
            "late": list(late),
            "startDelta": start or {},
        }
    )


def step(title: str, text: str, **kw: Any) -> dict[str, Any]:
    return {"title": title, "text": text, **kw}


# Shared node texts (each scene still draws its own node).
COG = "prod (own mode): user pool cgnp-useast2-oecalc-ws-prod of this stack (Lite tier, users created by an administrator, email login) and its public CLI client cgnc-useast2-oecalc-ws-cli-prod (USER_PASSWORD_AUTH, ID token 60 minutes). dev (shared mode): the pool and the single app client of the webpage repository (stk-useast2-oecalc-auth-dev), not created here. The three entry points accept tokens of that one client only."
APIG = "API Gateway WebSocket API apig-useast2-oecalc-ws-<env>, stage named after the environment (auto deploy, 10 requests per second, burst 20; $connect 2 per second, burst 5). Route selection $request.body.action; routes $connect (authorized), $disconnect, calculate and $default, all to one proxy integration of ws-handler. In dev also reachable as wss://wss.<web domain> (custom domain, no stage segment)."
AUTH = "fnc-useast2-oecalc-ws-authorizer-<env>: Lambda REQUEST authorizer of $connect (128 MB, 5 s). Takes the token from the Authorization header; only when the header is absent and AcceptQueryToken is true (dev) from the token query parameter. Verifies it (RS256, keys cached 1 hour and refetched at most once a minute, iss, aud = the one app client, token_use = id, exp). Fails closed and never logs the token."
HDL = "fnc-useast2-oecalc-ws-handler-<env>: proxy handler of every WebSocket route (256 MB, 10 s, layer calc_core). Identity comes only from the authorizer context, never from the message."
CFN_FN = "fnc-useast2-oecalc-ws-calculate-<env>: direct Lambda resolver of Mutation.calculate (256 MB, 10 s, layer calc_core). Raises INVALID_REQUEST, IDEMPOTENCY_CONFLICT or INTERNAL_ERROR; AppSync returns the class name as errorType."
IDEM = "tb-useast2-oecalc-ws-idempotency-<env>: Powertools idempotency records, key {sub}:{txId}, payload [a, b, op] checked, TTL attribute expiration (24 hours). On demand, SSE."
CALC = "tb-useast2-oecalc-ws-calculations-<env>: partition key userId (Cognito sub), sort key {createdAt}#{txId}. Attribute source is single (GraphQL) or ws (WebSocket). On demand, SSE; stream NEW_IMAGE; point-in-time recovery and deletion protection in prod only."
GQL = "AppSync GraphQL API gql-useast2-oecalc-ws-<env>: Cognito user pool authorization (default ALLOW) limited to the one app client (anchored AppIdClientRegex), introspection disabled, query depth limit 5, resolver count limit 10, X-Ray, field logs at ERROR without verbose content."
EVT = "AppSync Events API appse-useast2-oecalc-ws-ops-<env>, channel namespace ops. Connect with Cognito (tokens of this app client only) or IAM; publish with IAM only; subscribe with Cognito, and the onSubscribe handler admits only the group ops."
PUB = "fnc-useast2-oecalc-ws-ops-publisher-<env>: reads INSERT records of the calculations stream and publishes operation events (256 MB, 30 s, layer calc_core). Best effort: a publish problem never fails the batch."
STRM = "Stream of the calculations table (NEW_IMAGE) and its event source mapping, generated by SAM from the CalculationsStream event: filter INSERT, batch 10, no batching window, start at LATEST, partial batch responses, bisect on error, 3 retries, SQS on failure."
CLI_SESS = "calc session (src/cli): signs in with the stored Cognito tokens, opens the WebSocket with the ID token in the Authorization header, sends one calculate message per typed line, sends a heartbeat every 300 s. Works against prod; in dev the CLIs cannot sign in (the shared webpage client is confidential, ADR 0013)."
CLI_COMP = "calc compute and calc history (src/cli): call the GraphQL endpoint with the ID token in the Authorization header and an x-correlation-id header. No AWS credentials are needed after calc configure."
OPS = "calc-ops watch (src/cli): subscribes to /ops/* on the Events real-time endpoint with a Cognito ID token of a user in the group ops; prints each operation once and the session events. In dev nobody is in ops in the shared pool yet (ADR 0013)."
LOGS = "CloudWatch log groups, JSON, 14 days in dev and 90 in prod: /aws/lambda/fnc-useast2-oecalc-ws-{calculate,authorizer,handler,ops-publisher}-<env>, /aws/appsync/apis/<api-id> for both AppSync APIs, and /aws/apigateway/apig-useast2-oecalc-ws-<env> (stays empty, open finding)."
GH = " GitHub has no official AWS icon: the generic AWS Git repository icon is used."
ROLE = "The deployment role of each AWS account, assumed with GitHub OIDC (no stored keys). It is not created by this repository; its ARN is the secret ROLE_ARN of the GitHub environment."

# =====================================================================================================
# 1. WebSocket session (happy path)
# =====================================================================================================
begin("session")
node("w_user", OUT(3), "client", "client-light", "calc session", "user CLI", CLI_SESS)
node("w_cog", E(0), "auth", "cognito", "Cognito pool", "user pool, client", COG)
node("w_apig", E(3), "edge", "api-gateway", "WebSocket API", "stage <env>", APIG)
node("w_auth", C(1), "auth", "lambda-function", "authorizer", "Lambda, $connect", AUTH)
node(
    "w_hdl", C(3), "compute", "lambda-function", "ws-handler", "Lambda, all routes", HDL
)
node("w_idem", D(2), "data", "ddb-table", "Idempotency", "table, TTL 24 h", IDEM)
node("w_calc", D(4), "data", "ddb-table", "Calculations", "table, source ws", CALC)
node("w_evt", M(3), "edge", "appsync", "AppSync Events", "/ops/sessions", EVT)
edge(
    "w_user_cog",
    "w_user",
    "w_cog",
    "call",
    "sign in",
    fromSide="t",
    toSide="l",
    labelAt=0.3,
)
edge("w_user_apig", "w_user", "w_apig", "call", "", fromSide="r", toSide="l")
edge(
    "w_apig_auth",
    "w_apig",
    "w_auth",
    "call",
    "$connect",
    fromSide="r",
    toSide="l",
    fromAt=0.25,
    labelAt=0.5,
)
edge(
    "w_auth_cog",
    "w_auth",
    "w_cog",
    "call",
    "JWKS keys",
    fromSide="t",
    toSide="r",
    labelAt=0.6,
)
edge(
    "w_apig_hdl",
    "w_apig",
    "w_hdl",
    "call",
    "route",
    fromSide="r",
    toSide="l",
    fromAt=0.6,
    toAt=0.6,
    labelAt=0.5,
)
edge(
    "w_hdl_idem",
    "w_hdl",
    "w_idem",
    "call",
    "sub:txId",
    fromSide="r",
    toSide="l",
    fromAt=0.3,
    labelAt=0.5,
)
edge(
    "w_hdl_calc",
    "w_hdl",
    "w_calc",
    "call",
    "PutItem",
    fromSide="r",
    toSide="l",
    fromAt=0.7,
    labelAt=0.5,
)
edge(
    "w_hdl_evt",
    "w_hdl",
    "w_evt",
    "event",
    "session event",
    fromSide="r",
    toSide="l",
    labelAt=0.75,
)
scene(
    "1. WebSocket session",
    "A user keeps a live session open and calculates over it: calc session in prod (token in the header); in dev the webpage in a browser, with the token in the URL on wss://wss.<web domain>. The Cognito pool is this stack's in prod and the webpage repository's in dev.",
    [
        step(
            "The user signs in",
            "After calc configure --stack has stored the stack outputs, calc login sends email and password to the public app client (USER_PASSWORD_AUTH, no AWS credentials needed). Tokens are kept in ~/.calc/tokens.json and refreshed when they expire.",
            flow=["w_user_cog", "~w_user_cog"],
        ),
        step(
            "calc session opens the WebSocket",
            "calc session connects to the WebSocketUrl output and sends the ID token in the Authorization header. A browser cannot set headers on a WebSocket, so in dev (AcceptQueryToken true) it sends the token as the query parameter token, on WebSocketCustomUrl wss://wss.<web domain>.",
            flow=["w_user_apig"],
        ),
        step(
            "$connect runs the authorizer",
            "API Gateway calls the REQUEST authorizer. It reads the header first, then (dev only) the query token, checks signature and claims against the pool keys (cached per container) and returns Allow with the context sub and subPrefix.",
            flow=["w_apig_auth", "w_auth_cog", "~w_auth_cog", "~w_apig_auth"],
            pulse=["w_auth"],
        ),
        step(
            "The handler announces the session",
            "The $connect route reaches ws-handler, which publishes a connected event on /ops/sessions (IAM signed, one attempt of 1 s, best effort) and accepts the connection. The CLI prints Connected.",
            flow=["w_apig_hdl", "w_hdl_evt", "~w_apig_hdl", "~w_user_apig"],
        ),
        step(
            "A typed line becomes a message",
            'The user types 10 / 2. The CLI parses it locally and sends {"action": "calculate", "txId": <uuid>, "a": "10", "b": "2", "op": "DIVIDE"}; the action field selects the calculate route.',
            flow=["w_user_apig", "w_apig_hdl"],
        ),
        step(
            "Idempotency is checked first",
            "Powertools records the key {sub}:{txId} with the payload [a, b, op] for 24 hours. A repeat of the same txId and payload returns the stored result without computing again.",
            flow=["w_hdl_idem", "~w_hdl_idem"],
        ),
        step(
            "The same use case as GraphQL",
            "calc_core computes with exact decimals (rounded to 10 places) and stores the row with source ws. Division by zero is stored too, with status ERROR and errorCode DIVIDE_BY_ZERO.",
            flow=["w_hdl_calc"],
        ),
        step(
            "The reply uses the same connection",
            'The calculate route has a $default route response, so the handler\'s {"type": "result", "calculation": {...}} goes back to the caller. The CLI prints the result and the txId.',
            flow=["~w_apig_hdl", "~w_user_apig"],
        ),
        step(
            "Heartbeat, then leaving",
            "Every 300 s the CLI sends a ping action; it reaches $default and the UNKNOWN_ACTION reply is ignored. On exit or Ctrl+C the connection closes and $disconnect publishes a disconnected event.",
            flow=["w_user_apig", "w_apig_hdl", "w_hdl_evt"],
        ),
    ],
)

# =====================================================================================================
# 2. GraphQL compute and history
# =====================================================================================================
begin("graphql")
node(
    "g_user",
    OUT(3),
    "client",
    "client-light",
    "calc compute",
    "and calc history",
    CLI_COMP,
)
node("g_cog", E(0), "auth", "cognito", "Cognito pool", "user pool, client", COG)
node("g_gql", E(3), "edge", "appsync", "AppSync GraphQL", "Cognito auth", GQL)
node(
    "g_cfn", C(2), "compute", "lambda-function", "calculate", "Lambda resolver", CFN_FN
)
node(
    "g_res",
    C(5),
    "compute",
    "appsync",
    "history resolver",
    "APPSYNC_JS 1.0.0",
    "Unit resolver of Query.history (graphql/resolvers/history.js) on the data source ds_calculations. The partition key is always the caller's sub, never an argument. AppSync is drawn with its own service icon; a resolver has no icon of its own.",
)
node("g_idem", D(1), "data", "ddb-table", "Idempotency", "table, TTL 24 h", IDEM)
node("g_calc", D(3), "data", "ddb-table", "Calculations", "table", CALC)
edge(
    "g_user_cog",
    "g_user",
    "g_cog",
    "call",
    "sign in",
    fromSide="t",
    toSide="l",
    labelAt=0.3,
)
edge("g_user_gql", "g_user", "g_gql", "call", "", fromSide="r", toSide="l")
edge(
    "g_gql_cfn",
    "g_gql",
    "g_cfn",
    "call",
    "Mutation.calculate",
    fromSide="r",
    toSide="l",
    fromAt=0.3,
    labelAt=0.5,
)
edge(
    "g_gql_res",
    "g_gql",
    "g_res",
    "call",
    "Query.history",
    fromSide="r",
    toSide="l",
    fromAt=0.8,
    labelAt=0.5,
)
edge(
    "g_cfn_idem",
    "g_cfn",
    "g_idem",
    "call",
    "sub:txId",
    fromSide="r",
    toSide="l",
    fromAt=0.3,
    labelAt=0.5,
)
edge(
    "g_cfn_calc",
    "g_cfn",
    "g_calc",
    "call",
    "PutItem",
    fromSide="r",
    toSide="l",
    fromAt=0.7,
    toAt=0.25,
    labelAt=0.5,
)
edge(
    "g_res_calc",
    "g_res",
    "g_calc",
    "call",
    "Query by sub",
    fromSide="r",
    toSide="l",
    toAt=0.75,
    labelAt=0.3,
)
scene(
    "2. GraphQL and history",
    "calc compute and calc history use the AppSync GraphQL API. The same calculation rules and tables as the WebSocket session.",
    [
        step(
            "The same sign-in",
            "The CLI uses the stored Cognito tokens and refreshes them when they expire; the ID token is what AppSync checks.",
            flow=["g_user_cog", "~g_user_cog"],
        ),
        step(
            "calc compute posts the mutation",
            'calc compute "10 / 2" sends Mutation.calculate with the ID token and an x-correlation-id header. AppSync rejects a missing or invalid token itself; introspection is disabled.',
            flow=["g_user_gql"],
        ),
        step(
            "A direct Lambda resolver",
            "Through the data source ds_calculate and the AppSync service role, AppSync invokes calculate with the whole request context: the caller's sub comes from the verified token.",
            flow=["g_gql_cfn"],
        ),
        step(
            "Idempotency, same key",
            "The handler uses the same Powertools settings as ws-handler: key {sub}:{txId}, payload [a, b, op], 24 hours.",
            flow=["g_cfn_idem", "~g_cfn_idem"],
        ),
        step(
            "Stored with source single",
            "The shared use case of calc_core writes the row. The correlation id comes from the header when it is a valid UUID, otherwise a new one.",
            flow=["g_cfn_calc"],
        ),
        step(
            "The result goes back",
            "AppSync returns the Calculation. The CLI prints the result and the txId and exits 0, or 2 for a business error such as DIVIDE_BY_ZERO.",
            flow=["~g_cfn_calc", "~g_gql_cfn", "~g_user_gql"],
        ),
        step(
            "calc history asks for the list",
            "Query.history runs the APPSYNC_JS resolver: a DynamoDB Query on userId = caller's sub, newest first, limit 20 by default and 100 at most, optional since (a UTC time ending in Z).",
            flow=["g_user_gql", "g_gql_res", "g_res_calc"],
        ),
        step(
            "A page comes back",
            "Items and a nextToken when more exist. Rows written before the source attribute existed are returned as single. A backend error becomes a generic InternalError.",
            flow=["~g_res_calc", "~g_gql_res", "~g_user_gql"],
        ),
    ],
)

# =====================================================================================================
# 3. Live monitoring (result push to operators)
# =====================================================================================================
begin("monitor")
node("m_sess", OUT(1), "client", "client-light", "calc session", "user 1", CLI_SESS)
node("m_comp", OUT(3), "client", "client-light", "calc compute", "user 2", CLI_COMP)
node(
    "m_ops",
    OUT(6),
    "client",
    "authenticated-user-light",
    "calc-ops watch",
    "group ops",
    OPS,
)
node("m_apig", E(1), "edge", "api-gateway", "WebSocket API", "calculate route", APIG)
node("m_gql", E(3), "edge", "appsync", "AppSync GraphQL", "Mutation.calculate", GQL)
node("m_evt", E(6), "edge", "appsync", "AppSync Events", "namespace ops", EVT)
node("m_hdl", C(1), "compute", "lambda-function", "ws-handler", "Lambda", HDL)
node(
    "m_cfn", C(3), "compute", "lambda-function", "calculate", "Lambda resolver", CFN_FN
)
node("m_calc", D(2), "data", "ddb-table", "Calculations", "stream NEW_IMAGE", CALC)
node("m_strm", D(4), "data", "ddb-stream", "Table stream", "INSERT only", STRM)
node("m_pub", D(6), "compute", "lambda-function", "ops-publisher", "Lambda, 30 s", PUB)
edge("m_sess_apig", "m_sess", "m_apig", "call", "", fromSide="r", toSide="l")
edge("m_apig_hdl", "m_apig", "m_hdl", "call", "", fromSide="r", toSide="l")
edge(
    "m_hdl_calc",
    "m_hdl",
    "m_calc",
    "call",
    "source ws",
    fromSide="r",
    toSide="l",
    toAt=0.3,
    labelAt=0.5,
)
edge("m_comp_gql", "m_comp", "m_gql", "call", "", fromSide="r", toSide="l")
edge("m_gql_cfn", "m_gql", "m_cfn", "call", "", fromSide="r", toSide="l")
edge(
    "m_cfn_calc",
    "m_cfn",
    "m_calc",
    "call",
    "source single",
    fromSide="r",
    toSide="l",
    toAt=0.7,
    labelAt=0.5,
)
edge(
    "m_calc_strm",
    "m_calc",
    "m_strm",
    "event",
    "NEW_IMAGE",
    fromSide="b",
    toSide="t",
    labelAt=0.5,
)
edge(
    "m_strm_pub",
    "m_strm",
    "m_pub",
    "event",
    "INSERT, batch 10",
    fromSide="b",
    toSide="t",
    labelAt=0.5,
)
edge(
    "m_pub_evt",
    "m_pub",
    "m_evt",
    "event",
    "SigV4 publish",
    fromSide="l",
    toSide="r",
    fromAt=0.7,
    toAt=0.7,
    labelAt=0.5,
)
edge(
    "m_hdl_evt",
    "m_hdl",
    "m_evt",
    "event",
    "/ops/sessions",
    fromSide="l",
    toSide="r",
    fromAt=0.875,
    toAt=0.3,
    via=[[449, 191], [449, 609]],
    labelAt=0.55,
)
edge("m_ops_evt", "m_ops", "m_evt", "call", "", fromSide="r", toSide="l")
scene(
    "3. Live monitoring",
    "Every stored calculation, from either transport, is pushed to the operators through the DynamoDB stream and the AppSync Events API. Users never see each other's operations.",
    [
        step(
            "The operator connects",
            "calc-ops watch opens wss://<events realtime domain>/event/realtime with the sub-protocol aws-appsync-event-ws and the ID token in an auth sub-protocol header, then sends connection_init and waits for connection_ack.",
            flow=["m_ops_evt", "~m_ops_evt"],
        ),
        step(
            "Subscribe to /ops/*",
            "The onSubscribe handler of the namespace ops checks the groups of the token: only the group ops is admitted. The answer is subscribe_success.",
            flow=["m_ops_evt", "~m_ops_evt"],
            pulse=["m_evt"],
        ),
        step(
            "A session calculation is stored",
            "User 1 calculates over the WebSocket; ws-handler stores the row with source ws. It does not publish the operation itself.",
            flow=["m_sess_apig", "m_apig_hdl", "m_hdl_calc"],
        ),
        step(
            "A GraphQL calculation too",
            "User 2 runs calc compute; calculate stores its row with source single. Neither path knows about monitoring.",
            flow=["m_comp_gql", "m_gql_cfn", "m_cfn_calc"],
        ),
        step(
            "The stream picks up new rows",
            "The table stream (NEW_IMAGE) feeds the event source mapping, which passes only INSERT records, up to 10 at a time without a batching window, to the publisher.",
            flow=["m_calc_strm", "m_strm_pub"],
        ),
        step(
            "Operation events are published",
            "The publisher builds one event per row (user = first 8 characters of the sub and ..., numbers as decimal strings, transport graphql or websocket) and posts them SigV4 signed, 5 per request, to /ops/operations; errors also to /ops/errors.",
            flow=["m_pub_evt"],
        ),
        step(
            "The operator sees each operation once",
            "Both events arrive on /ops/*. An error comes twice (operations and errors), so the CLI remembers recent txIds and prints each one once, with time, user prefix, transport, expression and result.",
            flow=["~m_ops_evt"],
        ),
        step(
            "Session events skip the stream",
            "Connected and disconnected are not stored: ws-handler publishes them directly on /ops/sessions, and the operator sees them as session lines.",
            flow=["m_hdl_evt", "~m_ops_evt"],
        ),
        step(
            "Stopping prints a summary",
            "Ctrl+C sends unsubscribe, closes the socket and prints how many operation, session and other events arrived.",
            flow=["m_ops_evt"],
        ),
    ],
)

# =====================================================================================================
# 4. Rejected requests
# =====================================================================================================
begin("rejected")
node("j_user", OUT(2), "client", "client-light", "calc session", "user CLI", CLI_SESS)
node(
    "j_any",
    OUT(5),
    "client",
    "client-light",
    "HTTP client",
    "no credentials",
    "Any client without a token or a signature, like the smoke test of deploy.yml after every deployment.",
)
node(
    "j_ops",
    OUT(6),
    "client",
    "user-light",
    "calc-ops watch",
    "user not in ops",
    "calc-ops watch run by a signed-in user who is not in the Cognito group ops.",
)
node("j_apig", E(2), "edge", "api-gateway", "WebSocket API", "stage <env>", APIG)
node("j_gql", E(4.5), "edge", "appsync", "AppSync GraphQL", "Cognito auth", GQL)
node("j_evt", E(5.5), "edge", "appsync", "AppSync Events", "namespace ops", EVT)
node("j_auth", C(1), "auth", "lambda-function", "authorizer", "Lambda, $connect", AUTH)
node(
    "j_hdl", C(3), "compute", "lambda-function", "ws-handler", "Lambda, all routes", HDL
)
node("j_idem", D(2), "data", "ddb-table", "Idempotency", "table, TTL 24 h", IDEM)
node("j_calc", D(4), "data", "ddb-table", "Calculations", "table", CALC)
edge("j_user_apig", "j_user", "j_apig", "call", "", fromSide="r", toSide="l")
edge(
    "j_apig_auth",
    "j_apig",
    "j_auth",
    "call",
    "$connect",
    fromSide="r",
    toSide="l",
    fromAt=0.3,
    labelAt=0.5,
)
edge(
    "j_apig_hdl",
    "j_apig",
    "j_hdl",
    "call",
    "message",
    fromSide="r",
    toSide="l",
    fromAt=0.7,
    labelAt=0.5,
)
edge("j_hdl_idem", "j_hdl", "j_idem", "call", "", fromSide="r", toSide="l", fromAt=0.3)
edge("j_hdl_calc", "j_hdl", "j_calc", "call", "", fromSide="r", toSide="l", fromAt=0.7)
edge(
    "j_any_gql",
    "j_any",
    "j_gql",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    toAt=0.8,
    via=[[226, 513], [226, 502]],
)
edge(
    "j_any_evt",
    "j_any",
    "j_evt",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.8,
    toAt=0.2,
    via=[[226, 547], [226, 558]],
)
edge(
    "j_ops_evt",
    "j_ops",
    "j_evt",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    toAt=0.8,
    via=[[226, 603], [226, 592]],
)
scene(
    "4. Rejected requests",
    "What is refused and where. Only $connect is authorized on the WebSocket; every later message carries the identity of that connect.",
    [
        step(
            "No token: the upgrade is refused",
            "prod: the identity source is the header, so API Gateway refuses an upgrade without it (401) before any function runs. dev has no identity source (query token allowed): the authorizer runs and denies. The smoke test accepts 401 or 403.",
            nodes={"j_apig": {"badge": "401", "bk": "bad"}},
            flow=["!j_user_apig"],
        ),
        step(
            "A bad token is denied",
            "An expired token, an access token, a token of another client or pool, or unreachable keys: the authorizer returns Deny and logs only a reason code (expired, bad_audience, bad_token_use...). The handler never runs.",
            nodes={"j_apig": {"badge": "DENY", "bk": "bad"}},
            flow=["j_user_apig", "j_apig_auth", "~j_apig_auth", "!j_apig_hdl"],
        ),
        step(
            "A bad line never leaves the CLI",
            "calc session parses each line locally: anything that is not <a> <op> <b> is reported on the terminal and nothing is sent.",
            nodes={"j_apig": {"badge": ""}},
            pulse=["j_user"],
        ),
        step(
            "A bad message: INVALID_REQUEST",
            "A body over 1024 bytes, not a JSON object, an unknown op, a txId that is not a lowercase UUID v4 or an operand that cannot be stored gets an error reply. The connection stays open.",
            nodes={"j_hdl": {"badge": "INVALID", "bk": "warn"}},
            flow=["j_user_apig", "j_apig_hdl", "~j_apig_hdl", "~j_user_apig"],
        ),
        step(
            "Same txId, other payload",
            "The idempotency record rejects it with IDEMPOTENCY_CONFLICT; while the first request still runs the reply is IN_PROGRESS (retry).",
            nodes={"j_hdl": {"badge": "CONFLICT", "bk": "warn"}},
            flow=["j_apig_hdl", "j_hdl_idem", "~j_hdl_idem", "~j_apig_hdl"],
        ),
        step(
            "Division by zero is not a rejection",
            "It is a business result: stored with status ERROR and errorCode DIVIDE_BY_ZERO, shown in the history and to the operators. Any action other than calculate gets UNKNOWN_ACTION.",
            nodes={"j_hdl": {"badge": ""}},
            flow=["j_apig_hdl", "j_hdl_calc", "~j_apig_hdl"],
        ),
        step(
            "GraphQL without a token: 401",
            "AppSync refuses the request itself, before any resolver. The deploy smoke test checks exactly this after every deployment.",
            nodes={"j_gql": {"badge": "401", "bk": "bad"}},
            flow=["!j_any_gql"],
        ),
        step(
            "Events: users never publish",
            "The publish endpoint accepts only IAM (SigV4) callers, so an unsigned POST gets 401 or 403. A real-time connection without a token is accepted, then refused at connection_init.",
            nodes={"j_evt": {"badge": "403", "bk": "bad"}},
            flow=["!j_any_evt"],
        ),
        step(
            "Not in group ops: no subscription",
            "A valid user token connects, but onSubscribe calls unauthorized() because the token has no group ops. The CLI prints not authorized to watch operations.",
            nodes={"j_evt": {"badge": "REFUSED", "bk": "bad"}},
            flow=["j_ops_evt", "!j_ops_evt"],
        ),
    ],
)

# =====================================================================================================
# 5. Internal failures
# =====================================================================================================
begin("failure")
node("f_sess", OUT(1.5), "client", "client-light", "calc session", "user CLI", CLI_SESS)
node("f_comp", OUT(3), "client", "client-light", "calc compute", "user CLI", CLI_COMP)
node("f_cog", E(0), "auth", "cognito", "Cognito pool", "token keys (JWKS)", COG)
node("f_apig", E(1.5), "edge", "api-gateway", "WebSocket API", "stage <env>", APIG)
node("f_gql", E(3), "edge", "appsync", "AppSync GraphQL", "Cognito auth", GQL)
node("f_auth", C(0), "auth", "lambda-function", "authorizer", "Lambda, $connect", AUTH)
node(
    "f_hdl",
    C(1.5),
    "compute",
    "lambda-function",
    "ws-handler",
    "Lambda, all routes",
    HDL,
)
node(
    "f_cfn", C(3), "compute", "lambda-function", "calculate", "Lambda resolver", CFN_FN
)
node("f_evt", D(0), "edge", "appsync", "AppSync Events", "/ops/sessions", EVT)
node("f_calc", D(2), "data", "ddb-table", "Calculations", "table", CALC)
node("f_logs", M(1), "ops", "cw-logs", "CloudWatch Logs", "JSON, 14 or 90 days", LOGS)
node(
    "f_alarm",
    M(3),
    "ops",
    "cw-alarm",
    "Errors alarm",
    "no action",
    "alrm-useast2-oecalc-ws-calculate-errors-<env>: Errors of the calculate function, sum over 5 minutes greater than 0. No action and no notification. It is the only alarm of the stack.",
)
node(
    "f_xray",
    M(5),
    "ops",
    "aws-x-ray",
    "X-Ray",
    "traces",
    "Active tracing on every function and on the GraphQL API (XrayEnabled).",
)
edge("f_sess_apig", "f_sess", "f_apig", "call", "", fromSide="r", toSide="l")
edge(
    "f_apig_auth",
    "f_apig",
    "f_auth",
    "call",
    "$connect",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    toAt=0.8,
    labelAt=0.5,
)
edge(
    "f_auth_cog",
    "f_auth",
    "f_cog",
    "call",
    "JWKS",
    fromSide="l",
    toSide="r",
    labelAt=0.5,
)
edge(
    "f_apig_hdl",
    "f_apig",
    "f_hdl",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.6,
    toAt=0.6,
)
edge(
    "f_hdl_evt",
    "f_hdl",
    "f_evt",
    "event",
    "session event",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    labelAt=0.5,
)
edge(
    "f_hdl_calc",
    "f_hdl",
    "f_calc",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.8,
    toAt=0.2,
)
edge("f_comp_gql", "f_comp", "f_gql", "call", "", fromSide="r", toSide="l")
edge("f_gql_cfn", "f_gql", "f_cfn", "call", "", fromSide="r", toSide="l")
edge(
    "f_cfn_calc",
    "f_cfn",
    "f_calc",
    "call",
    "PutItem",
    fromSide="t",
    toSide="l",
    toAt=0.75,
    labelAt=0.6,
)
edge(
    "f_cfn_logs",
    "f_cfn",
    "f_logs",
    "data",
    "logs",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    labelAt=0.85,
)
edge(
    "f_cfn_alarm",
    "f_cfn",
    "f_alarm",
    "data",
    "Errors metric",
    fromSide="r",
    toSide="l",
    labelAt=0.75,
)
edge(
    "f_cfn_xray",
    "f_cfn",
    "f_xray",
    "data",
    "traces",
    fromSide="r",
    toSide="l",
    fromAt=0.8,
    labelAt=0.85,
)
scene(
    "5. Internal failures",
    "What the user sees and what is recorded when a dependency fails. Only the calculate function has an alarm, and it notifies nobody.",
    [
        step(
            "The table write fails",
            "DynamoDB refuses or times out (or a bug). calculate logs the exception and raises INTERNAL_ERROR; the client sees only Internal error, the detail stays in the log with the correlation id.",
            nodes={"f_calc": {"mode": "down", "badge": "ERROR", "bk": "bad"}},
            flow=["f_comp_gql", "f_gql_cfn", "!f_cfn_calc"],
        ),
        step(
            "The errors alarm changes state",
            "The exception counts as a Lambda error, so alrm-useast2-oecalc-ws-calculate-errors-<env> goes to ALARM. No action is attached: someone has to look at the console.",
            nodes={"f_alarm": {"badge": "ALARM", "bk": "bad"}},
            flow=["f_cfn_alarm"],
            alarm=["f_alarm"],
        ),
        step(
            "Client mistakes also trip it",
            "INVALID_REQUEST and IDEMPOTENCY_CONFLICT are raised as exceptions too, so the alarm also goes to ALARM on client mistakes (open owner decision in technical.md).",
            pulse=["f_alarm"],
        ),
        step(
            "Over the WebSocket: an error reply",
            "ws-handler catches the same failure and replies INTERNAL_ERROR on the connection, which stays open. It does not raise, so there is no Lambda error; the new functions have no alarms anyway (ADR 0011).",
            flow=[
                "f_sess_apig",
                "f_apig_hdl",
                "!f_hdl_calc",
                "~f_apig_hdl",
                "~f_sess_apig",
            ],
        ),
        step(
            "A session event cannot be published",
            "The Events endpoint does not answer within 1 s: ws-handler logs session event not published and still accepts the connect. Monitoring never blocks a user.",
            nodes={
                "f_calc": {"mode": "normal", "badge": ""},
                "f_evt": {"badge": "TIMEOUT", "bk": "warn"},
            },
            flow=["f_sess_apig", "f_apig_hdl", "!f_hdl_evt", "~f_apig_hdl"],
        ),
        step(
            "Cognito keys unreachable",
            "The authorizer fetches the keys with a 3 s timeout and refetches them at most once a minute. When they cannot be fetched it denies (jwks_unavailable or jwks_cooldown) and logs the reason: fail closed, the user cannot connect.",
            nodes={"f_evt": {"badge": ""}, "f_cog": {"badge": "NO KEYS", "bk": "bad"}},
            flow=["f_sess_apig", "f_apig_auth", "!f_auth_cog", "~f_apig_auth"],
        ),
        step(
            "Where to look",
            "JSON logs of each function and of both AppSync APIs, and X-Ray traces of the functions and the GraphQL API. The WebSocket access log group stays empty today (open finding in architecture.md).",
            nodes={"f_cog": {"badge": ""}},
            flow=[["f_cfn_logs", "f_cfn_xray"]],
        ),
    ],
)

# =====================================================================================================
# 6. Retries and reconnects (resilience)
# =====================================================================================================
begin("resilience")
node("r_sess", OUT(1), "client", "client-light", "calc session", "user CLI", CLI_SESS)
node(
    "r_ops",
    OUT(6),
    "client",
    "authenticated-user-light",
    "calc-ops watch",
    "operator",
    OPS,
)
node("r_apig", E(1), "edge", "api-gateway", "WebSocket API", "stage <env>", APIG)
node("r_evt", E(6), "edge", "appsync", "AppSync Events", "namespace ops", EVT)
node("r_hdl", C(1), "compute", "lambda-function", "ws-handler", "Lambda", HDL)
node("r_idem", D(0), "data", "ddb-table", "Idempotency", "table, TTL 24 h", IDEM)
node("r_calc", D(2), "data", "ddb-table", "Calculations", "table", CALC)
node("r_strm", D(4), "data", "ddb-stream", "Table stream", "mapping, 3 retries", STRM)
node("r_pub", D(6), "compute", "lambda-function", "ops-publisher", "Lambda, 30 s", PUB)
node(
    "r_dlq",
    M(4),
    "data",
    "sqs-queue",
    "On-failure queue",
    "SQS, 14 days",
    "sqs-useast2-oecalc-ws-ops-publisher-dlq-<env>: on-failure destination of the stream mapping. Holds metadata of failed batches (not the events), SSE-SQS, 14 days. No consumer and no alarm (ADR 0011).",
)
node("r_logs", M(6), "ops", "cw-logs", "Publisher logs", "counts and txIds", LOGS)
edge("r_sess_apig", "r_sess", "r_apig", "call", "", fromSide="r", toSide="l")
edge("r_apig_hdl", "r_apig", "r_hdl", "call", "", fromSide="r", toSide="l")
edge(
    "r_hdl_idem",
    "r_hdl",
    "r_idem",
    "call",
    "same txId",
    fromSide="r",
    toSide="l",
    fromAt=0.3,
    labelAt=0.5,
)
edge("r_hdl_calc", "r_hdl", "r_calc", "call", "", fromSide="r", toSide="l", fromAt=0.7)
edge("r_calc_strm", "r_calc", "r_strm", "event", "NEW_IMAGE", fromSide="b", toSide="t")
edge("r_strm_pub", "r_strm", "r_pub", "event", "batch", fromSide="b", toSide="t")
edge("r_strm_dlq", "r_strm", "r_dlq", "event", "", fromSide="r", toSide="l")
edge(
    "r_pub_evt",
    "r_pub",
    "r_evt",
    "event",
    "publish, 3 tries",
    fromSide="l",
    toSide="r",
    labelAt=0.5,
)
edge("r_pub_logs", "r_pub", "r_logs", "data", "", fromSide="r", toSide="l")
edge("r_ops_evt", "r_ops", "r_evt", "call", "", fromSide="r", toSide="l")
scene(
    "6. Retries and reconnects",
    "How each path recovers. A calculation is never lost or repeated; a monitoring event may be lost, and the operator is told.",
    [
        step(
            "Publishing retries a little",
            "The publisher signs each request and tries up to 3 times on 429, 5xx or a network error, with a short backoff, inside a time budget of the 30 s timeout minus 3 s.",
            flow=["r_calc_strm", "r_strm_pub", "r_pub_evt"],
        ),
        step(
            "Still failing: logged, not replayed",
            "The batch is not failed. The publisher logs the channel, the counts and the txIds of the events it could not publish; those events never reach the operators.",
            nodes={"r_evt": {"badge": "DOWN", "bk": "bad"}},
            flow=["!r_pub_evt", "r_pub_logs"],
        ),
        step(
            "A record cannot be parsed",
            "The events before it are published; that record and the later ones are returned as batch item failures, so Lambda retries from there without repeating what was already sent.",
            nodes={"r_evt": {"badge": ""}, "r_pub": {"badge": "PARTIAL", "bk": "warn"}},
            flow=["r_strm_pub", "~r_strm_pub"],
        ),
        step(
            "Bisect, retry, then park",
            "The mapping bisects the batch on error and retries up to 3 times. A batch that still fails goes to the on-failure queue as metadata; nobody reads that queue automatically.",
            nodes={"r_pub": {"badge": ""}, "r_dlq": {"badge": "1", "bk": "warn"}},
            flow=["r_strm_dlq"],
        ),
        step(
            "The session reconnects",
            "If the connection was closed when a line is sent, calc session reconnects with a current token, prints reconnected and resends the same message with the same txId.",
            nodes={"r_dlq": {"badge": ""}},
            flow=["r_sess_apig", "r_apig_hdl"],
        ),
        step(
            "The same txId is safe",
            "If the first attempt was stored, idempotency returns that result; if not, the calculation is stored now. Nothing is written twice. No reply in 15 s: the CLI says the result may still appear in calc history.",
            flow=[
                "r_hdl_idem",
                "~r_hdl_idem",
                "r_hdl_calc",
                "~r_apig_hdl",
                "~r_sess_apig",
            ],
        ),
        step(
            "The monitor reconnects",
            "A closed socket, or no message or keep-alive for longer than the server's connectionTimeoutMs, makes calc-ops watch reconnect: up to 5 attempts with growing waits, then it stops with an error.",
            flow=["r_ops_evt", "~r_ops_evt"],
        ),
        step(
            "Gaps are announced",
            "After a reconnect the CLI prints reconnected; events may have been missed. Events are not replayed, and a txId seen twice (stream retries) is printed once.",
            pulse=["r_ops"],
        ),
    ],
)

# =====================================================================================================
# 7. Operations
# =====================================================================================================
begin("operations")
node(
    "o_owner",
    OUT(3),
    "client",
    "user-light",
    "owner",
    "workstation",
    "The owner on a workstation, with an AWS profile for the scripts and access to the Actions tab of the repository.",
)
node(
    "o_users",
    OUT(1),
    "ops",
    "client-light",
    "test users",
    "by hand",
    "Two test users and one operator with random passwords saved in .secrets/test-users-<env>.json (mode 600, never printed); the operator belongs to the group ops.",
)
node(
    "o_des",
    OUT(5),
    "ops",
    "git-repository-light",
    "destroy-dev.yml",
    "manual, dev only",
    "GitHub Actions workflow Destroy DEV." + GH,
)
node("o_cog", E(1), "auth", "cognito", "Cognito pool", "own pool (prod)", COG)
node(
    "o_cfn",
    M(4),
    "ops",
    "cloudformation",
    "CloudFormation",
    "stk-...-ws-dev",
    "CloudFormation stack stk-useast2-oecalc-ws-dev, created by SAM from template.yaml.",
)
node(
    "o_role",
    EXT("c"),
    "auth",
    "iam-temporary-security-credential",
    "deploy role",
    "secret ROLE_ARN",
    ROLE,
)
edge(
    "o_owner_users",
    "o_owner",
    "o_users",
    "control",
    "--env prod",
    fromSide="t",
    toSide="b",
    labelAt=0.5,
)
edge("o_users_cog", "o_users", "o_cog", "control", "", fromSide="r", toSide="l")
edge(
    "o_owner_des",
    "o_owner",
    "o_des",
    "control",
    "run",
    fromSide="b",
    toSide="t",
    labelAt=0.5,
)
edge(
    "o_des_role",
    "o_des",
    "o_role",
    "control",
    "OIDC",
    fromSide="r",
    toSide="t",
    fromAt=0.8,
    labelAt=0.3,
)
edge(
    "o_des_cfn",
    "o_des",
    "o_cfn",
    "control",
    "delete-stack",
    fromSide="r",
    toSide="b",
    fromAt=0.2,
    labelAt=0.5,
)
scene(
    "7. Operations",
    "What the owner does by hand: the test users (prod) and the teardown of dev. There are no schedules in this stack.",
    [
        step(
            "Create the test users",
            "With the owner's AWS profile, each missing user is created in the user pool of stk-useast2-oecalc-ws-prod with a random password. Nothing is created this way in dev: there the pool is the shared pool of the webpage repository (ADR 0013).",
            flow=["o_owner_users", "o_users_cog"],
        ),
        step(
            "The operator joins the group ops",
            "AdminAddUserToGroup puts the operator in ops, the only group the Events namespace admits. The operator cannot join until the group exists.",
            flow=["o_users_cog"],
            pulse=["o_cog"],
        ),
        step(
            "Destroy DEV, plan first",
            "Run from develop with mode plan (the default): the workflow logs in with OIDC and lists every resource of stk-useast2-oecalc-ws-dev in the run summary. Nothing is deleted.",
            flow=["o_owner_des", "o_des_role", "~o_des_role"],
        ),
        step(
            "Destroy DEV, for real",
            "mode destroy and the repository name typed in confirm: deletion protection must be off, then delete-stack and a wait until the stack is gone. The SAM bucket stays; there is no destroy workflow for prod.",
            nodes={"o_cfn": {"badge": "DELETED", "bk": "warn"}},
            flow=["o_owner_des", "o_des_role", "o_des_cfn"],
        ),
    ],
)

# =====================================================================================================
# 8. Deployment
# =====================================================================================================
begin("deploy")
node(
    "d_dev",
    OUT(0),
    "client",
    "user-light",
    "developer",
    "manual run",
    "A manual run of Deploy DEV (from develop) or Deploy PROD (from main). A push or merge to those branches runs only CI unless the repository variable DEPLOY_ON_PUSH is 'true'.",
)
node(
    "d_ci",
    OUT(1),
    "ops",
    "git-repository-light",
    "ci.yml",
    "3 parallel gates",
    "Called by deploy-dev.yml and deploy-prod.yml: pin-check, python (ruff, mypy, import contracts, pytest) and iac (cfn-lint, sam validate, handler copy, checkov)."
    + GH,
)
node(
    "d_dep",
    OUT(2),
    "ops",
    "git-repository-light",
    "deploy.yml",
    "one environment",
    "Reusable deployment of one environment: guards, OIDC login, sam build, sam deploy and the read-only smoke test. Concurrency deploy-<env>."
    + GH,
)
node("d_gql", E(1), "edge", "appsync", "AppSync GraphQL", "expects 401", GQL)
node("d_apig", E(2), "edge", "api-gateway", "WebSocket API", "expects 401 or 403", APIG)
node("d_evt", E(3), "edge", "appsync", "AppSync Events", "expects refusal", EVT)
node(
    "d_dom",
    D(2),
    "edge",
    "api-gateway",
    "ws custom domain",
    "wss.<web domain>, dev",
    "dev only: regional custom domain wss.<web domain> (TLS 1.2) mapped to the WebSocket stage without a path. Its certificate, DNS alias record and expiry alarms belong to the shared-resources repository; this stack publishes the regional target in SSM /oecalc/dev/api-backends/ws/dns-name and hosted-zone-id.",
)
node(
    "d_cfn",
    M(4),
    "ops",
    "cloudformation",
    "CloudFormation",
    "stk-...-ws-<env>",
    "Stack stk-useast2-oecalc-ws-<env>: one per environment, from template.yaml, tags from samconfig.toml, CAPABILITY_NAMED_IAM.",
)
node(
    "d_role",
    EXT("e"),
    "auth",
    "iam-temporary-security-credential",
    "deploy role",
    "secret ROLE_ARN",
    ROLE,
)
node(
    "d_bkt",
    EXT("c"),
    "data",
    "s3-bucket",
    "SAM bucket",
    "SAM CLI managed",
    "Artifact bucket of the SAM CLI (resolve_s3 = true in samconfig.toml): packaged function code, the layer, the GraphQL schema and history.js. Shared, and kept by Destroy DEV.",
)
edge("d_dev_ci", "d_dev", "d_ci", "control", "", fromSide="b", toSide="t")
edge("d_ci_dep", "d_ci", "d_dep", "control", "", fromSide="b", toSide="t")
edge(
    "d_dep_gql",
    "d_dep",
    "d_gql",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.2,
    toAt=0.8,
    via=[[226, 243], [226, 187]],
)
edge("d_dep_apig", "d_dep", "d_apig", "call", "", fromSide="r", toSide="l")
edge(
    "d_dep_evt",
    "d_dep",
    "d_evt",
    "call",
    "",
    fromSide="r",
    toSide="l",
    fromAt=0.8,
    toAt=0.2,
    via=[[226, 277], [226, 333]],
)
edge(
    "d_dep_role",
    "d_dep",
    "d_role",
    "control",
    "OIDC",
    fromSide="b",
    toSide="l",
    fromAt=0.25,
    labelAt=0.85,
)
edge(
    "d_dep_bkt",
    "d_dep",
    "d_bkt",
    "data",
    "upload",
    fromSide="b",
    toSide="t",
    fromAt=0.75,
    via=[[153, 640], [567, 640]],
    labelAt=0.75,
)
edge(
    "d_dep_cfn",
    "d_dep",
    "d_cfn",
    "control",
    "sam deploy",
    fromSide="b",
    toSide="l",
    labelAt=0.6,
)
edge(
    "d_dom_apig",
    "d_dom",
    "d_apig",
    "call",
    "API mapping",
    fromSide="l",
    toSide="r",
    labelAt=0.5,
)
edge(
    "d_cfn_bkt",
    "d_cfn",
    "d_bkt",
    "data",
    "packaged code",
    fromSide="b",
    toSide="r",
    labelAt=0.6,
)
scene(
    "8. Deployment",
    "A manual run of Deploy DEV (develop) or Deploy PROD (main) deploys through ci.yml and the reusable deploy.yml; a push runs only CI unless DEPLOY_ON_PUSH is 'true'. The deployment role and the SAM bucket are not created here.",
    [
        step(
            "A manual run starts the entry workflow",
            "Deploy DEV runs from develop, Deploy PROD from main. A push to those branches starts the same workflow, but its deploy job runs only when the repository variable DEPLOY_ON_PUSH is 'true' (today false: CI only). Pull requests run ci.yml; the separate custom-rules-scan.yml (its own job: the organization Checkov rules tool at a pinned commit, no AWS access) also runs on pull requests and pushes, and no deploy job waits for it.",
            flow=["d_dev_ci"],
        ),
        step(
            "CI gates the deployment",
            "pin-check, python and iac run in parallel; the deploy job needs all three. Red CI means AWS is never reached.",
            flow=["d_ci_dep"],
        ),
        step(
            "Guards before AWS",
            "The branch must match the environment, the settings must exist, and the override list is built from parameters/<env>.json (dev: CognitoMode shared, AcceptQueryToken true, WsBaseDomain). The prod guard refuses the shared pool, the query token or a custom domain outside dev.",
            pulse=["d_dep"],
        ),
        step(
            "OIDC login and account check",
            "configure-aws-credentials assumes ROLE_ARN; the account must equal AWS_ACCOUNT_ID. Then read-only prerequisites in dev: the shared pool and client of the webpage repository exist, and the ws certificate in SSM is ISSUED and covers wss.<web domain>.",
            flow=["d_dep_role", "~d_dep_role"],
        ),
        step(
            "Deletion protection is decided",
            "describe-stacks: a missing stack means false; ROLLBACK_COMPLETE or *_IN_PROGRESS stops the job; otherwise the variable ENABLE_DELETION_PROTECTION (default false). dev always gets false.",
            labels={"d_dep_cfn": "describe-stacks"},
            flow=["d_dep_cfn", "~d_dep_cfn"],
        ),
        step(
            "Build and upload",
            "sam build builds the four functions and the calc_core layer (Makefile). sam deploy packages them, with the schema and history.js, into the SAM bucket.",
            labels={"d_dep_cfn": "sam deploy"},
            flow=["d_dep_bkt"],
        ),
        step(
            "CloudFormation applies the change set",
            "sam deploy --config-env <env> with EnvType and DeletionProtection, the five stack tags and CAPABILITY_NAMED_IAM, without a confirmation. An empty change set is not an error.",
            flow=["d_dep_cfn", "d_cfn_bkt"],
            pulse=["d_cfn"],
        ),
        step(
            "Read-only smoke test",
            "dev: the authorizer must have no identity source, and an anonymous upgrade on wss://wss.<web domain> must get 401 or 403. Then outputs and the calculate function, and anonymous calls: GraphQL 401, WebSocket 401 or 403, unsigned Events publish 401 or 403, real-time refused.",
            nodes={
                "d_gql": {"badge": "401", "bk": "ok"},
                "d_apig": {"badge": "403", "bk": "ok"},
                "d_evt": {"badge": "REFUSED", "bk": "ok"},
                "d_dom": {"badge": "403", "bk": "ok"},
            },
            flow=["d_dom_apig", ["d_dep_gql", "d_dep_apig", "d_dep_evt"]],
        ),
        step(
            "When something fails",
            "The job turns red and nothing is rolled back by the workflow; a failed update is rolled back by CloudFormation. A failed first creation stays in ROLLBACK_COMPLETE until the owner deletes it.",
            nodes={
                "d_gql": {"badge": ""},
                "d_apig": {"badge": ""},
                "d_evt": {"badge": ""},
                "d_dom": {"badge": ""},
            },
            pulse=["d_dep"],
        ),
    ],
)
