"""Real-time streaming package for AEGIS."""

from aegis.streaming.config import get_active_streaming_backend, is_kafka_available
from aegis.streaming.consumer import AegisDetectionConsumer
from aegis.streaming.local_broker import InMemoryStreamingBroker
from aegis.streaming.producer import AegisEventProducer
from aegis.streaming.serializers import (
    StreamEvent,
    calculate_detection_latency_ms,
    deserialize_bytes_to_event,
    deserialize_dict_to_event,
    serialize_event_to_bytes,
    serialize_event_to_json,
)
from aegis.streaming.topics import get_alerts_topic, get_events_topic

__all__ = [
    "AegisDetectionConsumer",
    "AegisEventProducer",
    "InMemoryStreamingBroker",
    "StreamEvent",
    "calculate_detection_latency_ms",
    "deserialize_bytes_to_event",
    "deserialize_dict_to_event",
    "get_active_streaming_backend",
    "get_alerts_topic",
    "get_events_topic",
    "is_kafka_available",
    "serialize_event_to_bytes",
    "serialize_event_to_json",
]
