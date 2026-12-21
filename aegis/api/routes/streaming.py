"""FastAPI routes for Streaming pipeline monitoring and telemetry injection."""

from typing import Any, Dict, Optional
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.streaming.config import get_active_streaming_backend, is_kafka_available
from aegis.streaming.local_broker import InMemoryStreamingBroker
from aegis.streaming.producer import AegisEventProducer
from aegis.streaming.serializers import StreamEvent

logger = get_logger("api.routes.streaming")
router = APIRouter(prefix="/streaming", tags=["Streaming Pipeline"])

# Singleton producer instance for API
_API_PRODUCER: Optional[AegisEventProducer] = None


def get_api_producer() -> AegisEventProducer:
    """Retrieve or lazily initialize the AegisEventProducer singleton."""
    global _API_PRODUCER
    if _API_PRODUCER is None:
        _API_PRODUCER = AegisEventProducer()
    return _API_PRODUCER


class IngestStreamEventRequest(BaseModel):
    """Payload for publishing telemetry event to the stream."""
    event_id: Optional[str] = None
    source: Optional[str] = "api_gateway"
    features: Dict[str, Any]
    metadata: Optional[Dict[str, Any]] = None


@router.get("/status", summary="Streaming Pipeline Status")
async def get_streaming_status() -> Dict[str, Any]:
    """Retrieve operational status, active broker backend, and topic metrics."""
    settings = get_settings()
    active_backend = get_active_streaming_backend()
    kafka_reachable = is_kafka_available(settings.KAFKA_BOOTSTRAP_SERVERS, timeout=0.5)

    local_broker = InMemoryStreamingBroker.get_instance()

    return {
        "status": "operational",
        "active_backend": active_backend,
        "is_kafka_reachable": kafka_reachable,
        "configuration": {
            "streaming_mode_setting": settings.STREAMING_MODE,
            "kafka_bootstrap_servers": settings.KAFKA_BOOTSTRAP_SERVERS,
            "events_topic": settings.KAFKA_EVENTS_TOPIC,
            "alerts_topic": settings.KAFKA_ALERTS_TOPIC,
            "consumer_group_id": settings.KAFKA_CONSUMER_GROUP_ID,
        },
        "queue_metrics": {
            "events_topic_queued": local_broker.topic_size(settings.KAFKA_EVENTS_TOPIC),
            "alerts_topic_queued": local_broker.topic_size(settings.KAFKA_ALERTS_TOPIC),
        },
    }


@router.post("/publish-event", response_model=StreamEvent, status_code=status.HTTP_201_CREATED, summary="Publish Event to Stream")
async def publish_stream_event(payload: IngestStreamEventRequest) -> StreamEvent:
    """Publish a single network flow event into the streaming pipeline."""
    producer = get_api_producer()
    try:
        event = producer.send_event(
            features=payload.features,
            metadata=payload.metadata,
            source=payload.source or "api_gateway",
            event_id=payload.event_id,
        )
        return event
    except Exception as e:
        logger.error(f"Failed to publish event to stream: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Streaming publish failed: {e}",
        )
