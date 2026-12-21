"""Abstract base class interface for SOAR playbooks and mitigation actions."""

from abc import ABC, abstractmethod
from aegis.schemas.alert import Alert, MitigationAction


class BaseResponseAction(ABC):
    """Base abstract interface for SOAR mitigation and response actions."""

    def __init__(self, name: str = "base_response_action"):
        self._name = name

    @property
    def name(self) -> str:
        """Name of the response action."""
        return self._name

    @abstractmethod
    def can_handle(self, alert: Alert) -> bool:
        """Evaluate whether this response action applies to the given alert.

        Args:
            alert: The input Alert object.

        Returns:
            True if action can handle alert, False otherwise.
        """
        pass

    @abstractmethod
    def execute(self, alert: Alert) -> MitigationAction:
        """Execute the response action against the entity or infrastructure in the alert.

        Args:
            alert: The input Alert object.

        Returns:
            MitigationAction containing execution status, timestamp, and details.
        """
        pass
