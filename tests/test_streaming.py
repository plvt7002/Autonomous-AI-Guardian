"""Unit and integration tests for AEGIS Real-Time Streaming Pipeline."""

from datetime import datetime, timezone
import json
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.detection.inference import AegisDetectionEngine
from aegis.schemas.alert import Alert
from aegis.streaming.config import is_kafka_available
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
from aegis.streaming.topics import DEFAULT_ALERTS_TOPIC, DEFAULT_EVENTS_TOPIC, get_alerts_topic, get_events_topic


def test_stream_event_envelope_validation():
    """Verify StreamEvent schema validation and default timestamp attachments."""
    features = {"destination_port": 443, "flow_duration": 15000}
    meta = {"src_ip": "10.0.0.1", "dst_ip": "192.168.1.5"}
    event = StreamEvent(
        source="sensor_unit_test",
        features=features,
        metadata=meta,
    )
    assert event.schema_version == "1.0"
    assert event.event_id.startswith("evt-")
    assert isinstance(event.event_timestamp, datetime)
    assert isinstance(event.ingest_timestamp, datetime)
    assert event.features == features
    assert event.metadata == meta


def test_stream_event_serialization_and_deserialization():
    """Verify JSON and byte roundtrip serialization preserves types and datetimes."""
    event = StreamEvent(
        event_id="test-evt-roundtrip",
        source="test_source",
        features={"packet_length": 500.5, "packets_count": 10},
        metadata={"proto": "TCP"},
    )

    # 1. JSON String roundtrip
    json_str = serialize_event_to_json(event)
    assert isinstance(json_str, str)
    parsed_dict = json.loads(json_str)
    reconstructed_from_dict = deserialize_dict_to_event(parsed_dict)
    assert reconstructed_from_dict.event_id == event.event_id
    assert reconstructed_from_dict.features == event.features

    # 2. Bytes roundtrip
    payload_bytes = serialize_event_to_bytes(event)
    assert isinstance(payload_bytes, bytes)
    reconstructed_from_bytes = deserialize_bytes_to_event(payload_bytes)
    assert reconstructed_from_bytes.event_id == event.event_id
    assert reconstructed_from_bytes.features == event.features


def test_detection_latency_calculation():
    """Verify detection latency calculation (t_detect - t_ingest in ms)."""
    t_ingest = datetime(2026, 10, 8, 12, 0, 0, 0, tzinfo=timezone.utc)
    t_detect = datetime(2026, 10, 8, 12, 0, 0, 50000, tzinfo=timezone.utc)  # +50ms

    latency_ms = calculate_detection_latency_ms(t_ingest=t_ingest, t_detect=t_detect)
    assert latency_ms == 50.0

    # Negative / out of order clock guard
    t_early = datetime(2026, 10, 8, 11, 59, 59, 0, tzinfo=timezone.utc)
    assert calculate_detection_latency_ms(t_ingest=t_ingest, t_detect=t_early) == 0.0


def test_in_memory_broker_pub_sub():
    """Verify thread-safe in-memory broker queue operations."""
    broker = InMemoryStreamingBroker.get_instance()
    broker.clear()

    test_topic = "test.queue.topic"
    test_msg = b"hello_aegis_stream"

    broker.publish(test_topic, test_msg)
    assert broker.topic_size(test_topic) == 1

    received = broker.consume_one(test_topic, timeout=0.1)
    assert received == test_msg
    assert broker.topic_size(test_topic) == 0

    # Empty consume timeout
    empty_result = broker.consume_one(test_topic, timeout=0.01)
    assert empty_result is None


def test_local_streaming_pipeline_end_to_end():
    """Verify full producer -> in-memory broker -> consumer -> alert emission pipeline."""
    broker = InMemoryStreamingBroker.get_instance()
    broker.clear()

    events_topic = "test.aegis.events"
    alerts_topic = "test.aegis.alerts"

    producer = AegisEventProducer(topic=events_topic, backend="local")
    consumer = AegisDetectionConsumer(
        events_topic=events_topic,
        alerts_topic=alerts_topic,
        backend="local",
    )

    # 1. Publish Benign event (standard in-distribution HTTP flow)
    benign_features = {
        "destination_port": 443,
        "flow_duration": 18000,
        "total_fwd_packets": 7,
        "total_backward_packets": 8,
        "total_length_of_fwd_packets": 700,
        "total_length_of_bwd_packets": 3200,
        "fwd_packet_length_max": 250.0,
        "fwd_packet_length_min": 35.0,
        "fwd_packet_length_mean": 100.0,
        "bwd_packet_length_max": 1200.0,
        "bwd_packet_length_min": 35.0,
        "bwd_packet_length_mean": 400.0,
        "flow_bytes_per_s": 210000.0,
        "flow_packets_per_s": 850.0,
        "flow_iat_mean": 1100.0,
        "packet_length_mean": 260.0,
        "average_packet_size": 260.0,
    }
    producer.send_event(
        features=benign_features,
        source="sensor_test_benign",
        event_id="evt-test-benign-001",
    )

    # 2. Publish Known PortScan attack event
    producer.send_event(
        features={"destination_port": 4444, "flow_duration": 40, "total_fwd_packets": 2, "syn_flag_count": 1, "rst_flag_count": 1},
        source="sensor_test_attack",
        event_id="evt-test-attack-002",
    )

    assert broker.topic_size(events_topic) == 2

    # 3. Consumer polls and processes messages
    processed = consumer.poll_messages(max_records=5, timeout_sec=0.5)
    assert len(processed) == 2

    res1, alert1 = processed[0]
    assert res1.event_id == "evt-test-benign-001"
    # Benign event should produce no alert
    assert alert1 is None

    res2, alert2 = processed[1]
    assert res2.event_id == "evt-test-attack-002"
    # Attack event should produce Alert
    assert alert2 is not None
    assert isinstance(alert2, Alert)
    assert "streaming" in alert2.metadata
    assert alert2.metadata["streaming"]["detection_latency_ms"] >= 0.0

    # Verify alert was published to alerts topic
    assert broker.topic_size(alerts_topic) == 1
    published_alert_bytes = broker.consume_one(alerts_topic, timeout=0.1)
    assert published_alert_bytes is not None
    assert b"alert-" in published_alert_bytes

    producer.close()
    consumer.close()


def test_malformed_event_resilience():
    """Verify consumer skips corrupted byte messages without raising unhandled exceptions."""
    broker = InMemoryStreamingBroker.get_instance()
    broker.clear()

    events_topic = "test.malformed.events"
    consumer = AegisDetectionConsumer(events_topic=events_topic, backend="local")

    # Publish invalid bytes
    broker.publish(events_topic, b"corrupted_non_json_garbage_data{{{")

    # Consumer should handle gracefully
    processed = consumer.poll_messages(max_records=1, timeout_sec=0.2)
    assert len(processed) == 0
    consumer.close()


def test_streaming_api_routes():
    """Test FastAPI streaming endpoints (/status, /publish-event)."""
    with TestClient(app) as client:
        # 1. GET /api/v1/streaming/status
        status_resp = client.get("/api/v1/streaming/status")
        assert status_resp.status_code == 200
        data = status_resp.json()
        assert data["status"] == "operational"
        assert "active_backend" in data
        assert "configuration" in data
        assert "events_topic" in data["configuration"]

        # 2. POST /api/v1/streaming/publish-event
        payload = {
            "event_id": "api-stream-evt-001",
            "source": "api_test",
            "features": {"destination_port": 80, "flow_duration": 2000},
            "metadata": {"src_ip": "10.0.0.25"},
        }
        pub_resp = client.post("/api/v1/streaming/publish-event", json=payload)
        assert pub_resp.status_code == 201
        event_data = pub_resp.json()
        assert event_data["event_id"] == "api-stream-evt-001"
        assert event_data["source"] == "api_test"
        assert event_data["features"]["destination_port"] == 80


def test_kafka_probe_behavior():
    """Verify Kafka probe returns boolean without raising exceptions."""
    available = is_kafka_available("127.0.0.1:9092", timeout=0.2)
    assert isinstance(available, bool)


def test_topics_configuration():
    """Verify topic names configuration resolution."""
    assert get_events_topic() == "aegis.events"
    assert get_alerts_topic() == "aegis.alerts"


def test_alert_id_uniqueness_and_event_id_preservation():
    """Verify that different events always generate distinct, non-truncated alert IDs."""
    from aegis.detection.schemas import DetectionResult, DetectionVerdict

    # Event 1: PortScan event
    res1 = DetectionResult(
        event_id="stream-evt-002-portscan",
        verdict=DetectionVerdict.KNOWN_ATTACK.value,
        attack_type="PortScan",
        confidence=0.95,
        anomaly_score=0.71,
    )
    alert1 = res1.to_alert()

    # Event 2: Behavioral anomaly event with similar prefix
    res2 = DetectionResult(
        event_id="stream-evt-003-anomaly",
        verdict=DetectionVerdict.UNKNOWN_ANOMALY.value,
        attack_type="Previously Unseen Attack Behavior",
        confidence=0.80,
        anomaly_score=0.80,
    )
    alert2 = res2.to_alert()

    # Both alerts must be valid
    assert alert1 is not None
    assert alert2 is not None

    # CRITICAL CHECK: Alert IDs must be unique and NOT truncated to 'alert-stream-e'
    assert alert1.id != alert2.id
    assert alert1.id != "alert-stream-e"
    assert alert2.id != "alert-stream-e"
    assert alert1.id.startswith("alert-")
    assert alert2.id.startswith("alert-")

    # CRITICAL CHECK: Original event_ids must be preserved separately in alert fields & metadata
    assert alert1.event_id == "stream-evt-002-portscan"
    assert alert2.event_id == "stream-evt-003-anomaly"
    assert alert1.metadata["event_id"] == "stream-evt-002-portscan"
    assert alert2.metadata["event_id"] == "stream-evt-003-anomaly"


def test_streaming_consumer_alert_schema_consistency():
    """Verify generated alerts from streaming consumer preserve all fields and match Alert schema."""
    from aegis.schemas.alert import AlertSeverity, AlertStatus

    broker = InMemoryStreamingBroker.get_instance()
    broker.clear()

    events_topic = "test.schema.events"
    alerts_topic = "test.schema.alerts"

    producer = AegisEventProducer(topic=events_topic, backend="local")
    consumer = AegisDetectionConsumer(events_topic=events_topic, alerts_topic=alerts_topic, backend="local")

    # Send attack event
    event = producer.send_event(
        features={"destination_port": 4444, "flow_duration": 40, "total_fwd_packets": 2, "syn_flag_count": 1, "rst_flag_count": 1},
        source="sensor_schema_test",
        metadata={"src_ip": "192.168.1.100", "dst_ip": "10.0.0.1"},
        event_id="evt-schema-test-999",
    )

    processed = consumer.poll_messages(max_records=1, timeout_sec=0.5)
    assert len(processed) == 1
    det_res, alert = processed[0]

    assert alert is not None
    assert alert.event_id == "evt-schema-test-999"
    assert alert.id.startswith("alert-")
    assert alert.status == AlertStatus.ENRICHED
    assert alert.severity in [AlertSeverity.HIGH, AlertSeverity.MEDIUM, AlertSeverity.CRITICAL]
    assert alert.timestamp.tzinfo is not None  # Timezone-aware UTC timestamp

    # Streaming metadata checks
    assert "streaming" in alert.metadata
    sm = alert.metadata["streaming"]
    assert sm["event_id"] == "evt-schema-test-999"
    assert "t_event" in sm
    assert "t_ingest" in sm
    assert "t_detect" in sm
    assert sm["detection_latency_ms"] >= 0.0

    # Network context preserved
    assert alert.metadata.get("network_context") == {"src_ip": "192.168.1.100", "dst_ip": "10.0.0.1"}

    producer.close()
    consumer.close()


def test_in_memory_broker_singleton_and_semantics():
    """Verify InMemoryStreamingBroker singleton behavior and queue clearing."""
    broker1 = InMemoryStreamingBroker.get_instance()
    broker2 = InMemoryStreamingBroker.get_instance()
    assert broker1 is broker2

    test_topic = "test.semantics.topic"
    broker1.clear()
    assert broker1.topic_size(test_topic) == 0

    broker1.publish(test_topic, b"msg_1")
    broker1.publish(test_topic, b"msg_2")
    assert broker1.topic_size(test_topic) == 2

    # Clear should purge all messages
    broker1.clear()
    assert broker1.topic_size(test_topic) == 0
    assert broker1.consume_one(test_topic, timeout=0.01) is None


def test_kafka_graceful_fallback_when_unreachable():
    """Verify consumer and producer gracefully fall back to local broker if Kafka host is unavailable."""
    # Force a non-routable bootstrap server
    bad_server = "127.0.0.1:59999"
    consumer = AegisDetectionConsumer(
        bootstrap_servers=bad_server,
        backend="kafka",
    )
    # Consumer should have gracefully fallen back to local backend without raising unhandled exception
    assert consumer.backend == "local"
    assert consumer._is_running is True
    consumer.close()


@pytest.mark.skipif(not is_kafka_available(), reason="Live Kafka broker not reachable on host")
def test_live_kafka_producer_consumer_integration():
    """Integration test executed ONLY when a live Kafka broker is reachable."""
    producer = AegisEventProducer(backend="kafka", topic="aegis.test.live.events")
    consumer = AegisDetectionConsumer(backend="kafka", events_topic="aegis.test.live.events", alerts_topic="aegis.test.live.alerts")

    event = producer.send_event(
        features={"destination_port": 80, "flow_duration": 100},
        source="live_kafka_test",
        event_id="evt-live-kafka-001",
    )
    producer.flush()

    processed = consumer.poll_messages(max_records=1, timeout_sec=3.0)
    assert len(processed) >= 1
    producer.close()
    consumer.close()

