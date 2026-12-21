"""Abstract base class interface for threat intelligence and context enrichment."""

from abc import ABC, abstractmethod
from aegis.schemas.alert import Alert


class BaseEnricher(ABC):
    """Base abstract interface for threat intelligence enrichers and MITRE mappers."""

    def __init__(self, name: str = "base_enricher"):
        self._name = name

    @property
    def name(self) -> str:
        """Name of the enricher module."""
        return self._name

    @abstractmethod
    def enrich(self, alert: Alert) -> Alert:
        """Enrich an alert with additional intelligence (IP reputation, MITRE mapping, IOCs).

        Args:
            alert: The input Alert object.

        Returns:
            The enriched Alert object.
        """
        pass
