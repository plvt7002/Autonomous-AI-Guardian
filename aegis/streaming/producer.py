"""Event Replay Producer for publishing telemetry streams to Kafka or Local Broker."""

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
import uuid
import numpy as np
import pandas as pd

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.streaming.config import get_active_streaming_backend
from aegis.streaming.local_broker import InMemoryStreamingBroker
from aegis.streaming.serializers import StreamEvent, serialize_event_to_bytes
from aegis.streaming.topics import get_events_topic

logger = get_logger("streaming.producer")


class AegisEventProducer:
    """Producer responsible for streaming raw network telemetry events into Kafka or Local Broker."""

    def __init__(
        self,
        bootstrap_servers: Optional[str] = None,
        topic: Optional[str] = None,
        backend: Optional[str] = None,
    ):
        settings = get_settings()
        self.bootstrap_servers = bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS
        self.topic = topic or get_events_topic()
        self.backend = backend or get_active_streaming_backend()

        self._kafka_producer = None
        self._local_broker = None
        self._is_running = False
        self._init_backend()

    def _init_backend(self) -> None:
        """Initialize connection to Kafka or Local Broker."""
        if self.backend == "kafka":
            try:
                from kafka import KafkaProducer
                self._kafka_producer = KafkaProducer(
                    bootstrap_servers=self.bootstrap_servers,
                    retries=3,
                    acks="all",
                    max_block_ms=3000,
                    request_timeout_ms=5000,
                )
                self._is_running = True
                logger.info(f"[PRODUCER_STARTED] Connected to Kafka at {self.bootstrap_servers} on topic '{self.topic}'")
            except Exception as e:
                logger.warning(
                    f"Failed to connect to Kafka at {self.bootstrap_servers} ({e}). "
                    "Falling back to Local InMemory Broker."
                )
                self.backend = "local"
                self._local_broker = InMemoryStreamingBroker.get_instance()
                self._is_running = True
                logger.info(f"[PRODUCER_STARTED] Initialized Local InMemory Broker on topic '{self.topic}'")
        else:
            self._local_broker = InMemoryStreamingBroker.get_instance()
            self._is_running = True
            logger.info(f"[PRODUCER_STARTED] Initialized Local InMemory Broker on topic '{self.topic}'")

    def send_event(
        self,
        features: Dict[str, Any],
        metadata: Optional[Dict[str, Any]] = None,
        source: str = "cicids2017_replay",
        event_id: Optional[str] = None,
        event_timestamp: Optional[datetime] = None,
    ) -> StreamEvent:
        """Construct a validated StreamEvent envelope and publish to the events topic.

        Args:
            features: Dictionary of numeric flow telemetry features.
            metadata: Contextual metadata (IPs, ports, protocols).
            source: Identifier of the source sensor/dataset.
            event_id: Optional custom event identifier.
            event_timestamp: Optional original telemetry timestamp.

        Returns:
            The published StreamEvent envelope.
        """
        eid = event_id or f"evt-{uuid.uuid4().hex[:8]}"
        t_event = event_timestamp or datetime.now(timezone.utc)
        t_ingest = datetime.now(timezone.utc)

        event = StreamEvent(
            schema_version="1.0",
            event_id=eid,
            event_timestamp=t_event,
            ingest_timestamp=t_ingest,
            source=source,
            features=features,
            metadata=metadata or {},
        )

        payload_bytes = serialize_event_to_bytes(event)

        if self.backend == "kafka" and self._kafka_producer:
            try:
                future = self._kafka_producer.send(self.topic, value=payload_bytes, key=eid.encode("utf-8"))
                self._kafka_producer.flush(timeout=2.0)
                logger.debug(f"[EVENT_SENT] Published event '{eid}' to Kafka topic '{self.topic}'")
            except Exception as e:
                logger.error(f"[PRODUCER_ERROR] Kafka publish failed for event '{eid}': {e}")
                # Fallback to local queue on transient Kafka drop
                if self._local_broker is None:
                    self._local_broker = InMemoryStreamingBroker.get_instance()
                self._local_broker.publish(self.topic, payload_bytes)
        else:
            if self._local_broker is None:
                self._local_broker = InMemoryStreamingBroker.get_instance()
            self._local_broker.publish(self.topic, payload_bytes)
            logger.debug(f"[EVENT_SENT] Published event '{eid}' to local topic '{self.topic}'")

        return event

    def replay_dataset(
        self,
        data_source: Optional[Union[pd.DataFrame, str, Path]] = None,
        count: Optional[int] = 50,
        rate_events_per_sec: float = 10.0,
        deterministic: bool = True,
    ) -> int:
        """Replay network flow records from a DataFrame or Parquet file at a controlled rate.

        Args:
            data_source: Path to parquet/csv or DataFrame. If None, uses processed test set or synthetic.
            count: Maximum number of events to replay.
            rate_events_per_sec: Replay throughput rate (events per second).
            deterministic: If True, uses sequential iteration without random shuffling.

        Returns:
            Total number of events published.
        """
        df = self._load_replay_dataframe(data_source)
        if df.empty:
            logger.warning("Replay dataframe is empty. No events published.")
            return 0

        total_to_send = min(len(df), count) if count else len(df)
        delay_sec = 1.0 / max(rate_events_per_sec, 0.1)

        logger.info(f"Starting replay of {total_to_send} events at {rate_events_per_sec:.1f} events/sec...")

        published_count = 0
        for i in range(total_to_send):
            row_dict = df.iloc[i].to_dict()

            # Separate metadata from ML features
            meta = {}
            for col in ["source_ip", "src_ip", "destination_ip", "dst_ip", "label", "protocol"]:
                if col in row_dict:
                    meta[col] = row_dict.pop(col)

            eid = f"replay-{i+1:04d}-{uuid.uuid4().hex[:4]}"
            self.send_event(features=row_dict, metadata=meta, event_id=eid, source="cicids2017_replay")
            published_count += 1

            if delay_sec > 0.001:
                time.sleep(delay_sec)

        logger.info(f"[PRODUCER_COMPLETED] Replayed {published_count} events to topic '{self.topic}'")
        return published_count

    def _load_replay_dataframe(self, data_source: Optional[Union[pd.DataFrame, str, Path]]) -> pd.DataFrame:
        """Helper to resolve replay data source."""
        if isinstance(data_source, pd.DataFrame):
            return data_source

        if data_source is not None:
            p = Path(data_source)
            if p.suffix == ".parquet" and p.exists():
                return pd.read_parquet(p)
            elif p.suffix == ".csv" and p.exists():
                return pd.read_csv(p)

        # Check default processed test set
        default_test_file = Path("data/processed/cicids2017_X_test.parquet")
        if default_test_file.exists():
            return pd.read_parquet(default_test_file)

        # Fallback to generating small synthetic dataset
        from aegis.detection.preprocessing import generate_synthetic_cicids_dataframe
        return generate_synthetic_cicids_dataframe(n_samples=100)

    def flush(self) -> None:
        """Flush pending producer buffers."""
        if self._kafka_producer:
            try:
                self._kafka_producer.flush(timeout=2.0)
            except Exception:
                pass

    def close(self) -> None:
        """Gracefully close the producer connection."""
        self._is_running = False
        if self._kafka_producer:
            try:
                self._kafka_producer.close(timeout=2.0)
                logger.info("[PRODUCER_STOPPED] Closed Kafka producer connection.")
            except Exception as e:
                logger.debug(f"Error closing Kafka producer: {e}")
        self._kafka_producer = None
