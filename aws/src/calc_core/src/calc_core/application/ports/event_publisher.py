"""Outbound port for publishing live events (best effort, never raises)."""

from dataclasses import dataclass
from typing import Any, Protocol


@dataclass(frozen=True)
class PublishResult:
    """Outcome of one publish call: how many events were sent, failed or skipped."""

    published: int = 0
    failed: int = 0
    skipped: int = 0


class EventPublisher(Protocol):
    def publish(self, channel: str, events: list[dict[str, Any]], deadline: float | None = None) -> PublishResult:
        """Publish events to a channel; failures are counted in the result, never raised.

        `deadline` is an optional time.monotonic() value after which no new attempt starts.
        """
        ...
