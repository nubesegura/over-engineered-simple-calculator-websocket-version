# ADR 0014: Custom domain `wss.<web domain>` for the WebSocket API (dev)

Status: accepted, 2026-10-27, owner decisions of 2026-10-26. Replaces, for the dev WebSocket API, the "no custom domain" part of ADR 0011.

## Context
The webpage opens the WebSocket on a stable host of the project domain. The host `api.<web domain>` already serves the REST backends
(sls and ecs) and must keep doing so, so the WebSocket gets its own host. The certificate, the DNS alias record and the expiry alarms
of that host belong to the shared-resources repository; this repository owns the API Gateway side, the same
split as in the sls backend.

## Decision
- A regional `AWS::ApiGatewayV2::DomainName` (`TLS_1_2`) for `wss.<WsBaseDomain>` and an `AWS::ApiGatewayV2::ApiMapping` to the
  WebSocket stage with an empty mapping key, so the URL is `wss://wss.<web domain>` without a stage segment (accepted by API Gateway in
  dev). The stack output `WebSocketCustomUrl` holds it; `WebSocketUrl` keeps the generated execute-api URL.
- The stack publishes the regional domain name and the hosted zone id in the SSM parameters
  `/oecalc/<env>/api-backends/ws/dns-name` and `/oecalc/<env>/api-backends/ws/hosted-zone-id` (Standard tier) for the alias record of
  shared-resources. It creates no DNS record, certificate or alarm.
- The certificate is a plain `String` parameter, `WsCertificateArn`, not an SSM-typed parameter (those are always resolved and would
  break the shared template in prod). The workflow reads `/oecalc/<env>/ws-certificate-arn` (published by shared-resources), checks
  with `acm describe-certificate` that it is a regional ARN of `us-east-2`, `ISSUED` and covers exactly `wss.<web domain>` (a wildcard
  certificate is rejected), and passes it to `sam deploy`; otherwise it fails naming shared-resources as the owner. `WsBaseDomain` comes from
  `parameters/dev.json`. A template rule requires both or neither and refuses them outside dev (`ProdNoCustomDomain`).
- After deployment the step "Check the ws custom domain" (`scripts/check_custom_domain.py`, in `deploy.yml` and `deploy.sh`) runs only
  when the stack has the output: the unauthenticated upgrade on the custom URL must return 401 or 403 (a 403 does not prove the
  authorizer answered, so the error type is shown as information only), DNS errors are retried, and a read-only request to
  `api.<web domain>` prints its status. `scripts/e2e/ws_shared_smoke.py --use-custom-url` repeats the authenticated check with the
  custom URL.
- GraphQL and Events keep their generated AWS endpoints (no custom domain for them).
- The default execute-api endpoint of the WebSocket API stays enabled. Disabling it (`DisableExecuteApiEndpoint`)
  is an open owner decision, for dev and for prod; it is not part of this change. Checked on 2026-10-27 with
  `aws apigatewayv2 get-api`: the field is `false`.

## Consequences
The browser uses a stable name that survives re-creation of the API. Deployment depends on the shared-resources repository: its
certificate and, for the name to resolve, its alias record, which it must remove before this stack is deleted (the SSM parameters
disappear with the stack). The host name is create-only: changing it replaces the domain. Prod is unchanged (no custom domain, header
authorization only); AWS WAF still cannot attach to a WebSocket API (ADR 0011). The custom domain adds no fixed fee. Until the default
endpoint is disabled, a client can still reach the API through it. The webpage calculation check changing from informational to
required is work of the webpage repository.

## Update 2026-12-17
The dev host is renamed from `ws.<web domain>` to `wss.<web domain>`: the `ws.` name was unavailable in API Gateway (the domain
name already existed and could not be reused), so the host was changed. The certificate (reissued for `wss.<web domain>`), the SSM
parameter `/oecalc/dev/ws-certificate-arn` and the alias record remain responsibilities of the shared-resources repository. The stack,
the SSM paths `/oecalc/<env>/api-backends/ws/...` and the `WsDomainName*` resource ids keep their names. This change must not be
deployed before shared-resources points the parameter to the new certificate. Prod is unchanged.
