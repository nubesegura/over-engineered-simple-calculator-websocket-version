"""Composition root: the only place where adapters are wired to use cases."""

import logging
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import boto3

from calc_core.adapters.outbound.appsync_events_publisher import (
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_TIMEOUT_SECONDS,
    AppSyncEventsPublisher,
)
from calc_core.adapters.outbound.dynamodb_calculation_repository import (
    DynamoDbCalculationRepository,
)
from calc_core.application.ports.event_publisher import EventPublisher
from calc_core.application.use_cases.calculate import CalculateUseCase
from calc_core.domain.errors import ValidationError

if TYPE_CHECKING:
    from mypy_boto3_dynamodb.service_resource import DynamoDBServiceResource


@dataclass(frozen=True)
class Settings:
    table_calculations: str
    table_idempotency: str
    events_http_domain: str = ""
    aws_region: str = ""

    @classmethod
    def from_env(cls) -> "Settings":
        """Read and validate the environment once, at cold start."""
        events_http_domain = os.environ.get("EVENTS_HTTP_DOMAIN", "")
        if events_http_domain and not _HOSTNAME.fullmatch(events_http_domain):
            raise ValidationError("environment variable EVENTS_HTTP_DOMAIN must be a host name")
        return cls(
            table_calculations=_required("TABLE_CALCULATIONS"),
            table_idempotency=_required("TABLE_IDEMPOTENCY"),
            events_http_domain=events_http_domain,
            aws_region=os.environ.get("AWS_REGION", ""),
        )


_HOSTNAME = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9-]{1,63})*")


def _required(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise ValidationError(f"environment variable {name} is required")
    return value


def build_calculate_use_case(settings: Settings, resource: "DynamoDBServiceResource | None" = None) -> CalculateUseCase:
    dynamodb = resource or boto3.resource("dynamodb")
    repository = DynamoDbCalculationRepository(dynamodb.Table(settings.table_calculations))
    return CalculateUseCase(repository, clock=lambda: datetime.now(UTC))


def build_event_publisher(
    settings: Settings,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
) -> EventPublisher:
    """Build the events publisher; an empty EVENTS_HTTP_DOMAIN disables publishing."""
    for noisy in ("botocore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return AppSyncEventsPublisher(
        settings.events_http_domain,
        settings.aws_region,
        max_attempts=max_attempts,
        timeout_seconds=timeout_seconds,
    )
