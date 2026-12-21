from datetime import datetime, timezone
import json
from typing import Any, Callable, Dict, List, Optional, Tuple

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.detection.inference import AegisDetectionEngine
from aegis.detection.schemas import DetectionResult, DetectionVerdict
from aegis.intelligence.enrich import ThreatIntelEnricher
from aegis.interfaces.enricher import BaseEnricher
from aegis.schemas.alert import Alert
from aegis.soar.engine import SOAREngine
from aegis.streaming.config import get_active_streaming_backend
from aegis.streaming.local_broker import InMemoryStreamingBroker
from aegis.streaming.serializers import (
    CustomJSONEncoder,
    StreamEvent,
    calculate_detection_latency_ms,
    deserialize_bytes_to_event,
)
from aegis.streaming.topics import get_alerts_topic, get_events_topic

logger = get_logger("streaming.consumer")


class AegisDetectionConsumer:
    """Consumer that ingests network flow events, executes detection, enriches threats, triggers SOAR playbooks, and emits structured alerts."""

    def __init__(
        self,
        detection_engine: Optional[AegisDetectionEngine] = None,
        enricher: Optional[BaseEnricher] = None,
        soar_engine: Optional[SOAREngine] = None,
        bootstrap_servers: Optional[str] = None,
        events_topic: Optional[str] = None,
        alerts_topic: Optional[str] = None,
        group_id: Optional[str] = None,
        backend: Optional[str] = None,
        on_alert_callback: Optional[Callable[[Alert], None]] = None,
    ):
        settings = get_settings()
        self.bootstrap_servers = bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS
        self.events_topic = events_topic or get_events_topic()
        self.alerts_topic = alerts_topic or get_alerts_topic()
        self.group_id = group_id or settings.KAFKA_CONSUMER_GROUP_ID
        self.backend = backend or get_active_streaming_backend()

        self.engine = detection_engine or AegisDetectionEngine.load_from_models_dir()
        self.enricher = enricher or ThreatIntelEnricher()
        self.soar_engine = soar_engine or SOAREngine()
        self.on_alert_callback = on_alert_callback

        self._kafka_consumer = None
        self._kafka_producer = None
        self._local_broker = None
        self._is_running = False
        self._init_backend()

    def _init_backend(self) -> None:
        """Initialize connection to Kafka or Local Broker."""
        if self.backend == "kafka":
            try:
                from kafka import KafkaConsumer, KafkaProducer
                self._kafka_consumer = KafkaConsumer(
                    self.events_topic,
                    bootstrap_servers=self.bootstrap_servers,
                    group_id=self.group_id,
                    auto_offset_reset="earliest",
                    enable_auto_commit=True,
                    consumer_timeout_ms=1000,
                )
                self._kafka_producer = KafkaProducer(
                    bootstrap_servers=self.bootstrap_servers,
                    retries=3,
                    acks="all",
                    max_block_ms=3000,
                )
                self._is_running = True
                logger.info(
                    f"[CONSUMER_STARTED] Listening to Kafka topic '{self.events_topic}' "
                    f"at {self.bootstrap_servers} [Group: {self.group_id}]"
                )
            except Exception as e:
                logger.warning(
                    f"Failed to connect to Kafka consumer ({e}). "
                    "Falling back to Local InMemory Broker."
                )
                self.backend = "local"
                self._local_broker = InMemoryStreamingBroker.get_instance()
                self._is_running = True
                logger.info(f"[CONSUMER_STARTED] Listening to Local InMemory Broker on topic '{self.events_topic}'")
        else:
            self._local_broker = InMemoryStreamingBroker.get_instance()
            self._is_running = True
            logger.info(f"[CONSUMER_STARTED] Listening to Local InMemory Broker on topic '{self.events_topic}'")

    def process_single_message_bytes(self, raw_bytes: bytes) -> Tuple[Optional[DetectionResult], Optional[Alert]]:
        """Process a raw byte payload: deserialize, detect, enrich with threat intel, trigger SOAR mitigation, and emit alert if malicious."""
        t_detect = datetime.now(timezone.utc)

        # 1. Deserialization with error resilience
        try:
            event = deserialize_bytes_to_event(raw_bytes)
            logger.debug(f"[EVENT_RECEIVED] event_id={event.event_id} source={event.source}")
        except Exception as e:
            logger.error(f"[STREAM_ERROR] Malformed event payload rejected: {e}")
            return None, None

        # 2. Execute Detection Engine
        logger.debug(f"[DETECTION_STARTED] event_id={event.event_id}")
        try:
            det_result = self.engine.detect_event(event.features, event_id=event.event_id)
        except Exception as e:
            logger.error(f"[STREAM_ERROR] Detection failed for event_id={event.event_id}: {e}")
            return None, None

        # 3. Compute Detection Latency
        latency_ms = calculate_detection_latency_ms(t_ingest=event.ingest_timestamp, t_detect=t_detect)
        logger.debug(
            f"[DETECTION_COMPLETED] event_id={event.event_id} verdict={det_result.verdict} "
            f"latency={latency_ms:.2f}ms"
        )

        # 4. Generate Alert if non-benign
        alert = None
        if det_result.verdict != DetectionVerdict.BENIGN.value:
            alert = det_result.to_alert()
            if alert is not None:
                # Ensure event_id is explicitly preserved
                alert.event_id = event.event_id
                # Preserve network identifiers from event metadata
                if event.metadata:
                    alert.metadata["network_context"] = event.metadata
                    for k, v in event.metadata.items():
                        if k not in alert.metadata:
                            alert.metadata[k] = v

                # Attach timing and latency metadata
                alert.metadata["streaming"] = {
                    "event_id": event.event_id,
                    "schema_version": event.schema_version,
                    "event_source": event.source,
                    "t_event": event.event_timestamp.isoformat(),
                    "t_ingest": event.ingest_timestamp.isoformat(),
                    "t_detect": t_detect.isoformat(),
                    "detection_latency_ms": latency_ms,
                }

                # 5. Enrich Alert (Threat Intel + MITRE ATT&CK + Severity Calculation)
                if self.enricher:
                    try:
                        alert = self.enricher.enrich(alert)
                    except Exception as enrich_err:
                        logger.error(f"[STREAM_ERROR] Enrichment failed for event_id={event.event_id}: {enrich_err}")

                # 6. Trigger SOAR Playbooks and Sandboxed Mitigation Actions
                if self.soar_engine:
                    try:
                        alert, _ = self.soar_engine.evaluate_and_execute(alert)
                    except Exception as soar_err:
                        logger.error(f"[STREAM_ERROR] SOAR execution failed for event_id={event.event_id}: {soar_err}")

                enrichment_latency = alert.metadata.get("enrichment", {}).get("enrichment_latency_ms", 0.0)
                action_latency = alert.metadata.get("soar", {}).get("action_latency_ms", 0.0)
                logger.info(
                    f"[ALERT_CREATED] event_id={event.event_id} alert_id={alert.id} "
                    f"title='{alert.title}' severity={alert.severity} "
                    f"det_latency={latency_ms:.2f}ms enrich_latency={enrichment_latency:.2f}ms "
                    f"action_latency={action_latency:.2f}ms"
                )

                # 7. Publish Alert to alerts topic
                self._publish_alert(alert)

                # Execute optional in-memory callback (e.g. for API/SOC sync)
                if self.on_alert_callback:
                    try:
                        self.on_alert_callback(alert)
                    except Exception as cb_err:
                        logger.warning(f"Alert callback error: {cb_err}")

        return det_result, alert

    def _publish_alert(self, alert: Alert) -> None:
        """Serialize and publish alert to the alerts topic."""
        alert_json = json.dumps(alert.model_dump(), cls=CustomJSONEncoder)
        alert_bytes = alert_json.encode("utf-8")

        if self.backend == "kafka" and self._kafka_producer:
            try:
                self._kafka_producer.send(self.alerts_topic, value=alert_bytes, key=alert.id.encode("utf-8"))
                self._kafka_producer.flush(timeout=2.0)
                logger.debug(f"[ALERT_PUBLISHED] Published alert {alert.id} to Kafka topic '{self.alerts_topic}'")
            except Exception as e:
                logger.error(f"[STREAM_ERROR] Failed to publish alert {alert.id} to Kafka: {e}")
                if self._local_broker is None:
                    self._local_broker = InMemoryStreamingBroker.get_instance()
                self._local_broker.publish(self.alerts_topic, alert_bytes)
        else:
            if self._local_broker is None:
                self._local_broker = InMemoryStreamingBroker.get_instance()
            self._local_broker.publish(self.alerts_topic, alert_bytes)
            logger.debug(f"[ALERT_PUBLISHED] Published alert {alert.id} to local topic '{self.alerts_topic}'")

    def poll_messages(self, max_records: int = 10, timeout_sec: float = 1.0) -> List[Tuple[DetectionResult, Optional[Alert]]]:
        """Poll and process a batch of available messages from the events topic."""
        results: List[Tuple[DetectionResult, Optional[Alert]]] = []

        if self.backend == "kafka" and self._kafka_consumer:
            try:
                raw_msgs = self._kafka_consumer.poll(timeout_ms=int(timeout_sec * 1000), max_records=max_records)
                for tp, messages in raw_msgs.items():
                    for msg in messages:
                        det, alert = self.process_single_message_bytes(msg.value)
                        if det is not None:
                            results.append((det, alert))
            except Exception as e:
                logger.error(f"[STREAM_ERROR] Kafka poll error: {e}")
        else:
            if self._local_broker is None:
                self._local_broker = InMemoryStreamingBroker.get_instance()

            for _ in range(max_records):
                raw_bytes = self._local_broker.consume_one(self.events_topic, timeout=timeout_sec / max_records)
                if raw_bytes is None:
                    break
                det, alert = self.process_single_message_bytes(raw_bytes)
                if det is not None:
                    results.append((det, alert))

        return results

    def close(self) -> None:
        """Gracefully close Kafka consumer and producer connections."""
        self._is_running = False
        if self._kafka_consumer:
            try:
                self._kafka_consumer.close()
                logger.info("[CONSUMER_STOPPED] Closed Kafka consumer connection.")
            except Exception as e:
                logger.debug(f"Error closing consumer: {e}")
        if self._kafka_producer:
            try:
                self._kafka_producer.close()
            except Exception:
                pass
        self._kafka_consumer = None
        self._kafka_producer = None
