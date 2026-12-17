"""Stacks scene and the "Stacks and resources" table.

This repository deploys one SAM template (template.yaml) as one stack per environment; the stack names come from the
[dev] and [prod] sections of samconfig.toml and build.py checks them. Each resource of template.yaml must have exactly
one entry in RESOURCES (its plain purpose and the node where the page shows it).
"""

from typing import Any

from layout import EXT, OUT

GH = " GitHub has no official AWS icon: the generic AWS Git repository icon is used."

# Nodes of the Stacks scene (built by build.py with scene "stacks").
STACK_NODES: dict[str, dict[str, Any]] = {
    "s_ghd": {
        **OUT(1),
        "kind": "ops",
        "icon": "git-repository-light",
        "title": "deploy-dev.yml",
        "sub": "manual, develop",
        "detail": "Deploys the dev stack through deploy.yml with environment dev." + GH,
    },
    "s_ghp": {
        **OUT(5),
        "kind": "ops",
        "icon": "git-repository-light",
        "title": "deploy-prod.yml",
        "sub": "manual, main",
        "detail": "Deploys the prod stack through deploy.yml with environment prod."
        + GH,
    },
    "s_dev": {
        "x": 500,
        "y": 322,
        "w": 240,
        "kind": "ops",
        "icon": "cfn-stack",
        "title": "dev stack",
        "sub": "stk-useast2-oecalc-ws-dev",
        "badge": "SAM",
        "bk": "info",
        "detail": "stk-useast2-oecalc-ws-dev: template.yaml with EnvType dev, CognitoMode shared (no own pool, client or ops group: the pool of the webpage repository), AcceptQueryToken true (token in the URL accepted, authorizer without identity source) and the ws custom domain wss.<web domain>. No point-in-time recovery, no deletion protection, logs kept 14 days. Can be removed by Destroy DEV.",
    },
    "s_prod": {
        "x": 820,
        "y": 322,
        "w": 240,
        "kind": "ops",
        "icon": "cfn-stack",
        "title": "prod stack",
        "sub": "stk-useast2-oecalc-ws-prod",
        "badge": "SAM",
        "bk": "info",
        "detail": "stk-useast2-oecalc-ws-prod: the same template with EnvType prod, CognitoMode own (its own pool, CLI client and ops group), token in the header only and no custom domain (template Rules and the prod guard). Point-in-time recovery on the calculations table, deletion protection once ENABLE_DELETION_PROTECTION is true, logs kept 90 days. No destroy workflow.",
    },
    "s_sam": {
        **EXT("c"),
        "kind": "client",
        "icon": "cfn-stack",
        "title": "SAM CLI stack",
        "sub": "artifact bucket",
        "detail": "Created and reused by the SAM CLI (resolve_s3 = true in samconfig.toml), not by this repository. Its bucket holds the packaged code, the layer, the GraphQL schema and history.js. Destroy DEV keeps it.",
    },
    "s_auth": {
        **EXT("e"),
        "kind": "client",
        "icon": "cfn-stack",
        "title": "webpage auth",
        "sub": "stk-...-auth-dev",
        "detail": "stk-useast2-oecalc-auth-dev of the webpage repository: the shared Cognito user pool and its app client. Its ids reach the dev stack through the variables COGNITO_USER_POOL_ID and COGNITO_APP_CLIENT_ID of the dev GitHub environment. Must be deployed before this stack (ADR 0013).",
    },
    "s_shared": {
        **EXT("d"),
        "kind": "client",
        "icon": "cfn-stack",
        "title": "shared-resources",
        "sub": "ws certificate, DNS",
        "detail": "Stacks of the shared-resources repository: the certificate of wss.<web domain> (ARN in SSM /oecalc/dev/ws-certificate-arn), the DNS alias record and the expiry alarms. It reads the regional target that the dev stack publishes in SSM /oecalc/dev/api-backends/ws/*. Must deploy the certificate first (ADR 0014).",
    },
}

STACK_EDGES: dict[str, dict[str, Any]] = {
    "s_ghd_dev": {
        "from": "s_ghd",
        "to": "s_dev",
        "kind": "control",
        "label": "sam deploy",
        "fromSide": "r",
        "toSide": "t",
        "labelAt": 0.4,
    },
    "s_ghp_prod": {
        "from": "s_ghp",
        "to": "s_prod",
        "kind": "control",
        "label": "sam deploy",
        "fromSide": "r",
        "toSide": "b",
        "labelAt": 0.2,
    },
    "s_sam_dev": {
        "from": "s_sam",
        "to": "s_dev",
        "kind": "data",
        "label": "packaged code",
        "fromSide": "t",
        "toSide": "b",
        "toAt": 0.279,
        "labelAt": 0.3,
    },
    "s_sam_prod": {
        "from": "s_sam",
        "to": "s_prod",
        "kind": "data",
        "label": "packaged code",
        "fromSide": "t",
        "fromAt": 0.8,
        "toSide": "b",
        "toAt": 0.75,
        "via": [[624, 460], [1000, 460]],
        "labelAt": 0.55,
    },
    "s_auth_dev": {
        "from": "s_auth",
        "to": "s_dev",
        "kind": "event",
        "label": "pool and client ids",
        "fromSide": "t",
        "fromAt": 0.95,
        "toSide": "l",
        "labelAt": 0.6,
    },
    "s_shared_dev": {
        "from": "s_shared",
        "to": "s_dev",
        "kind": "event",
        "label": "certificate ARN",
        "fromSide": "t",
        "toSide": "b",
        "toAt": 0.8,
        "via": [[803, 600], [692, 600]],
        "labelAt": 0.15,
    },
}

# Steps of the Stacks scene, in deployment order.
STEPS: list[dict[str, Any]] = [
    {
        "title": "Prerequisites of other repositories",
        "text": "For dev only: shared-resources publishes the ws certificate, then the webpage repository deploys its auth stack with the shared pool. sam deploy with resolve_s3 creates or reuses the SAM CLI stack and its bucket in each account.",
        "pulse": ["s_shared", "s_auth", "s_sam"],
    },
    {
        "title": "stk-useast2-oecalc-ws-dev",
        "text": "A manual run of Deploy DEV (or a push when DEPLOY_ON_PUSH is 'true') deploys template.yaml in shared Cognito mode with the ids of the webpage pool and the checked certificate ARN; the stack publishes its ws target in SSM for the DNS record of shared-resources.",
        "flow": ["s_ghd_dev", "s_sam_dev", "s_auth_dev", "s_shared_dev"],
    },
    {
        "title": "stk-useast2-oecalc-ws-prod",
        "text": "A manual run of Deploy PROD from main (or a push when DEPLOY_ON_PUSH is 'true') deploys the same template in own mode: own pool, header token only, no custom domain; point-in-time recovery, 90-day logs, deletion protection once ENABLE_DELETION_PROTECTION is set.",
        "flow": ["s_ghp_prod", "s_sam_prod"],
    },
    {
        "title": "The whole set",
        "text": "One stack per environment, no nested stacks, no exports: 46 resources in dev (no Cognito resources, the custom domain added) and 45 in prod (Cognito, no custom domain). List one with aws cloudformation list-stack-resources --stack-name stk-useast2-oecalc-ws-<env>.",
        "pulse": ["s_dev", "s_prod", "s_sam", "s_auth", "s_shared"],
        "all": True,
    },
]

STACK_DESC = "Everything of the calculator in one SAM template: identity (own mode only), tables, four functions and their layer, the GraphQL API, the WebSocket API with its custom domain (dev), the Events API, one alarm. One stack per environment; conditions decide what exists in each."


# Every resource of template.yaml: (plain purpose, node id where the page shows it, or "" when it is not drawn).
RESOURCES: dict[str, tuple[str, str]] = {
    "UserPool": (
        "User pool of this stack: email login, users created by an administrator only, 12-character passwords, no MFA.",
        "w_cog",
    ),
    "UserPoolClient": (
        "Public app client of the CLIs: password and refresh flows, no secret, ID token valid 60 minutes.",
        "w_cog",
    ),
    "OpsGroup": (
        "Group ops: the only users allowed to subscribe to the operations channels.",
        "m_ops",
    ),
    "CalculationsTable": (
        "History of every calculation (key userId, sort {createdAt}#{txId}); its stream feeds the publisher.",
        "w_calc",
    ),
    "IdempotencyTable": (
        "Powertools idempotency records, key {sub}:{txId}, expiring after 24 hours.",
        "w_idem",
    ),
    "CoreLayer": (
        "Layer with the calc_core package shared by calculate, ws-handler and ops-publisher; built by the Makefile.",
        "g_cfn",
    ),
    "CalculateFunctionLogGroup": ("JSON logs of the calculate function.", "f_logs"),
    "CalculateFunctionRole": (
        "Role of calculate: own logs, X-Ray, PutItem on calculations, read and write on idempotency.",
        "g_cfn",
    ),
    "CalculateFunction": ("Direct Lambda resolver of Mutation.calculate.", "g_cfn"),
    "CalculateErrorsAlarm": (
        "Goes to ALARM when calculate reports an error in 5 minutes; no action.",
        "f_alarm",
    ),
    "AppSyncLogsRole": ("Lets both AppSync APIs write their logs.", "f_logs"),
    "AppSyncServiceRole": (
        "Lets the GraphQL data sources query the calculations table and invoke calculate.",
        "g_gql",
    ),
    "GraphQlApi": (
        "GraphQL API of calc compute and calc history, Cognito authorization.",
        "g_gql",
    ),
    "AppSyncLogGroup": (
        "Field logs of the GraphQL API, with a retention instead of the default forever.",
        "f_logs",
    ),
    "GraphQlSchema": (
        "The schema from graphql/schema.graphql (uploaded by SAM).",
        "g_gql",
    ),
    "CalculationsDataSource": (
        "Data source ds_calculations: the calculations table for Query.history.",
        "g_res",
    ),
    "CalculateDataSource": (
        "Data source ds_calculate: the calculate function for Mutation.calculate.",
        "g_gql",
    ),
    "HistoryResolver": (
        "APPSYNC_JS resolver of Query.history (graphql/resolvers/history.js).",
        "g_res",
    ),
    "CalculateResolver": (
        "Direct Lambda resolver binding of Mutation.calculate, without mapping templates.",
        "g_gql",
    ),
    "WsAuthorizerLogGroup": (
        "JSON logs of the authorizer (decision and reason code, never the token).",
        "f_logs",
    ),
    "WsAuthorizerRole": ("Role of the authorizer: own logs and X-Ray only.", "w_auth"),
    "WsAuthorizerFunction": (
        "Verifies the Cognito ID token on $connect (header first; in dev also the token query parameter) and fails closed.",
        "w_auth",
    ),
    "WsHandlerLogGroup": ("JSON logs of ws-handler.", "f_logs"),
    "WsHandlerRole": (
        "Role of ws-handler: logs, X-Ray, PutItem on calculations, idempotency, publish on the ops namespace.",
        "w_hdl",
    ),
    "WsHandlerFunction": (
        "Handles every WebSocket route: session events and calculate.",
        "w_hdl",
    ),
    "WebSocketApi": (
        "WebSocket API of calc session; the action field of each message picks the route.",
        "w_apig",
    ),
    "WsAuthorizer": (
        "REQUEST authorizer of $connect: identity source the Authorization header, or none when AcceptQueryToken is true (dev), so the token may come in the URL.",
        "w_auth",
    ),
    "WsHandlerIntegration": (
        "One Lambda proxy integration to ws-handler, shared by every route.",
        "w_apig",
    ),
    "ConnectRoute": (
        "$connect: authorized by the Lambda authorizer, then handled by ws-handler (connected event).",
        "w_apig",
    ),
    "DisconnectRoute": (
        "$disconnect: publishes the disconnected session event.",
        "w_apig",
    ),
    "CalculateRoute": ("calculate: the calculation messages.", "w_apig"),
    "DefaultRoute": (
        "$default: any other action, answered with UNKNOWN_ACTION.",
        "w_apig",
    ),
    "CalculateRouteResponse": (
        "Sends the reply of calculate back on the connection.",
        "w_apig",
    ),
    "DefaultRouteResponse": (
        "Sends the reply of $default back on the connection.",
        "w_apig",
    ),
    "WebSocketAccessLogGroup": (
        "Access log destination of the stage; stays empty today (open finding).",
        "f_logs",
    ),
    "WsDomainName": (
        "Regional custom domain wss.<web domain>, TLS 1.2, with the certificate of shared-resources.",
        "d_dom",
    ),
    "WsApiMapping": (
        "Maps the custom domain to the WebSocket stage without a path, so the URL is wss://wss.<web domain>.",
        "d_dom",
    ),
    "WsDnsNameParameter": (
        "Publishes the regional domain name of the custom domain for the DNS alias record of shared-resources.",
        "d_dom",
    ),
    "WsHostedZoneIdParameter": (
        "Publishes the hosted zone id of that regional target, for the same alias record.",
        "d_dom",
    ),
    "WebSocketStage": (
        "Stage named after the environment: auto deploy, 10 requests per second, burst 20; $connect limited to 2 per second, burst 5.",
        "w_apig",
    ),
    "WsAuthorizerInvokePermission": (
        "Lets this API (only) invoke the authorizer.",
        "w_auth",
    ),
    "WsHandlerInvokePermission": ("Lets this API (only) invoke ws-handler.", "w_hdl"),
    "EventsApi": (
        "AppSync Events API of the live monitor: Cognito or IAM to connect, IAM to publish, Cognito to subscribe.",
        "m_evt",
    ),
    "EventsApiLogGroup": ("Logs of the Events API, with a retention.", "f_logs"),
    "EventsChannelNamespace": (
        "Namespace ops: publish IAM, subscribe Cognito, onSubscribe admits only the group ops.",
        "m_evt",
    ),
    "OpsPublisherDlq": (
        "On-failure queue of the stream mapping: metadata of batches that kept failing.",
        "r_dlq",
    ),
    "OpsPublisherLogGroup": (
        "JSON logs of the publisher: counts and txIds of events not published.",
        "r_logs",
    ),
    "OpsPublisherRole": (
        "Role of the publisher: logs, X-Ray, read the stream, publish on ops, send to its queue.",
        "m_pub",
    ),
    "OpsPublisherFunction": (
        "Publishes stored calculations to /ops/operations and /ops/errors; SAM also generates its stream event source mapping.",
        "m_pub",
    ),
}
