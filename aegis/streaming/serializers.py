"""Event Envelope models, JSON serialization, and latency calculation for streaming."""

from datetime import datetime, timezone
import json
from typing import Any, Dict, Optional
import uuid
import numpy as np
from pydantic import BaseModel, Field

from aegis.config.logging import get_logger

logger = get_logger("streaming.serializers")


class StreamEvent(BaseModel):
    """Versioned event envelope for network telemetry streams."""
    schema_version: str = Field(default="1.0", description="Envelope schema version")
    event_id: str = Field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:8]}", description="Unique event identifier")
    event_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Original event generation timestamp (UTC)"
    )
    ingest_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when event entered the streaming pipeline (UTC)"
    )
    source: str = Field(default="cicids2017_replay", description="Event source or generator identifier")
    features: Dict[str, Any] = Field(default_factory=dict, description="Numerical network telemetry features")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Metadata such as IPs, ports, and protocols")


def calculate_detection_latency_ms(t_ingest: datetime, t_detect: Optional[datetime] = None) -> float:
    """Calculate detection latency in milliseconds (t_detect - t_ingest)."""
    if t_detect is None:
        t_detect = datetime.now(timezone.utc)
    if t_ingest.tzinfo is None:
        t_ingest = t_ingest.replace(tzinfo=timezone.utc)
    if t_detect.tzinfo is None:
        t_detect = t_detect.replace(tzinfo=timezone.utc)

    diff = (t_detect - t_ingest).total_seconds() * 1000.0
    return max(0.0, round(diff, 3))


class CustomJSONEncoder(json.JSONEncoder):
    """JSON Encoder that gracefully handles datetime, numpy types, and special floats."""

    def default(self, obj: Any) -> Any:
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, (np.integer, int)):
            return int(obj)
        if isinstance(obj, (np.floating, float)):
            if np.isnan(obj) or np.isinf(obj):
                return None
            return float(obj)
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        if hasattr(obj, "model_dump"):
            return obj.model_dump()
        return super().default(obj)


def serialize_event_to_json(event: StreamEvent) -> str:
    """Serialize StreamEvent into JSON string."""
    return json.dumps(event.model_dump(), cls=CustomJSONEncoder)


def serialize_event_to_bytes(event: StreamEvent) -> bytes:
    """Serialize StreamEvent into UTF-8 encoded bytes for Kafka payload."""
    return serialize_event_to_json(event).encode("utf-8")


def deserialize_bytes_to_event(data: bytes) -> StreamEvent:
    """Deserialize raw bytes into a validated StreamEvent envelope."""
    text = data.decode("utf-8")
    payload = json.loads(text)
    return StreamEvent.model_validate(payload)


def deserialize_dict_to_event(data: Dict[str, Any]) -> StreamEvent:
    """Deserialize a dictionary into a validated StreamEvent envelope."""
    return StreamEvent.model_validate(data)
