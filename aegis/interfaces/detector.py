"""Abstract base class interface for AEGIS anomaly & threat detectors."""

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from aegis.schemas.alert import Alert


class BaseDetector(ABC):
    """Base abstract interface for all detection engines (Network, Fraud, Anomaly)."""

    def __init__(self, name: str = "base_detector"):
        self._name = name

    @property
    def name(self) -> str:
        """Name of the detector module."""
        return self._name

    @abstractmethod
    def detect(self, event: Dict[str, Any]) -> Optional[Alert]:
        """Analyze a single raw telemetry event and return an Alert if suspicious, else None.

        Args:
            event: Raw event telemetry dictionary (network packet, log entry, transaction, etc.)

        Returns:
            Alert if malicious or anomalous pattern detected, None otherwise.
        """
        pass

    def detect_batch(self, events: List[Dict[str, Any]]) -> List[Alert]:
        """Analyze a batch of raw telemetry events.

        Args:
            events: List of raw telemetry event dictionaries.

        Returns:
            List of generated alerts.
        """
        alerts: List[Alert] = []
        for event in events:
            alert = self.detect(event)
            if alert is not None:
                alerts.append(alert)
        return alerts
