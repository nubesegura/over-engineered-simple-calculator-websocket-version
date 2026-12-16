"""GraphQL access to AppSync through an injectable transport."""

from collections.abc import Callable
from typing import Any, Protocol

import requests

from calc_cli.common.config import CliError

CALCULATE_MUTATION = """
mutation Calculate($input: CalculateInput!) {
  calculate(input: $input) {
    txId a b op result status errorCode source createdAt
  }
}
"""

HISTORY_QUERY = """
query History($limit: Int, $nextToken: String, $since: AWSDateTime) {
  history(limit: $limit, nextToken: $nextToken, since: $since) {
    items { txId a b op result status errorCode source createdAt }
    nextToken
  }
}
"""

_TIMEOUT_SECONDS = 15


class GraphQlTransport(Protocol):
    def post(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        """Send a GraphQL request and return the decoded JSON body."""


class RequestsTransport:
    def post(self, url: str, headers: dict[str, str], payload: dict[str, Any]) -> dict[str, Any]:
        try:
            response = requests.post(url, headers=headers, json=payload, timeout=_TIMEOUT_SECONDS)
            response.raise_for_status()
            body: dict[str, Any] = response.json()
        except (requests.RequestException, ValueError):
            raise CliError("the service is unreachable or returned an invalid response") from None
        return body


class GraphQlClient:
    def __init__(
        self,
        transport: GraphQlTransport,
        url: str,
        id_token: str,
        correlation_id: str,
        trace: Callable[[str, Any], None] | None = None,
    ) -> None:
        self._transport = transport
        self._url = url
        self._headers = {
            "Authorization": id_token,
            "Content-Type": "application/json",
            "x-correlation-id": correlation_id,
        }
        self._trace = trace

    def calculate(self, tx_id: str, a: float, b: float, op: str) -> dict[str, Any]:
        variables = {"input": {"txId": tx_id, "a": a, "b": b, "op": op}}
        data = self._execute(CALCULATE_MUTATION, variables)
        calculation: dict[str, Any] = data["calculate"]
        return calculation

    def history(self, limit: int | None, since: str | None) -> list[dict[str, Any]]:
        data = self._execute(HISTORY_QUERY, {"limit": limit, "since": since})
        items: list[dict[str, Any]] = data["history"]["items"]
        return items

    def _execute(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        payload = {"query": query, "variables": variables}
        if self._trace:
            self._trace("request", {"headers": self._headers, "payload": payload})
        body = self._transport.post(self._url, self._headers, payload)
        if self._trace:
            self._trace("response", body)
        if body.get("errors"):
            message = body["errors"][0].get("message", "unknown error")
            raise CliError(f"the service rejected the request: {message}")
        data: dict[str, Any] | None = body.get("data")
        if data is None:
            raise CliError("the service returned an empty response")
        return data
