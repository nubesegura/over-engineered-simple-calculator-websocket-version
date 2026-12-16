"""Outbound port for storing calculations."""

from typing import Protocol

from calc_core.domain.models import Calculation


class CalculationRepository(Protocol):
    def save(self, calculation: Calculation) -> None: ...
