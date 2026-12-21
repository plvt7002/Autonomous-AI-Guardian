"""Kafka Topic names and topic configuration for AEGIS."""

from aegis.config.settings import get_settings


def get_events_topic() -> str:
    """Return the configured topic for raw network telemetry events."""
    return get_settings().KAFKA_EVENTS_TOPIC


def get_alerts_topic() -> str:
    """Return the configured topic for generated threat & anomaly alerts."""
    return get_settings().KAFKA_ALERTS_TOPIC


# Standard topic constants
DEFAULT_EVENTS_TOPIC = "aegis.events"
DEFAULT_ALERTS_TOPIC = "aegis.alerts"
