#!/usr/bin/env python3
"""End-to-End Real-Time Streaming Demonstration for AEGIS.

Demonstrates:
  Producer → Events Topic → AegisDetectionConsumer → Alert JSON → Alerts Topic

Events demonstrated:
  1. Benign Web Flow Telemetry → Detection → No Alert Generated
  2. Known Intrusion (PortScan) → Supervised Detection → Alert Created
  3. Previously Unseen Behavioral Anomaly → Behavioral Engine → Alert Created
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.config.settings import get_settings
from aegis.detection.inference import AegisDetectionEngine
from aegis.streaming.consumer import AegisDetectionConsumer
from aegis.streaming.producer import AegisEventProducer


def main():
    parser = argparse.ArgumentParser(description="Run AEGIS Real-Time Streaming Demonstration.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--local", action="store_true", help="Force Local In-Process Streaming Fallback mode")
    group.add_argument("--kafka", action="store_true", help="Force Real Kafka Broker Streaming mode")
    args = parser.parse_args()

    setup_logging()
    settings = get_settings()

    backend = "local" if args.local else ("kafka" if args.kafka else None)

    print("================================================================================")
    print("🛡️ AEGIS REAL-TIME STREAMING PIPELINE DEMONSTRATION")
    print("   Architecture: Telemetry Stream → Kafka/LocalBroker → Consumer → Alert Topic")
    print("================================================================================")

    # 1. Initialize Detection Engine
    engine = AegisDetectionEngine.load_from_models_dir()
    if not engine.is_ready:
        print("❌ Detection models not loaded. Run scripts/train_detection_models.py first.")
        sys.exit(1)

    # 2. Initialize Producer & Consumer
    producer = AegisEventProducer(
        bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
        topic=settings.KAFKA_EVENTS_TOPIC,
        backend=backend,
    )
    consumer = AegisDetectionConsumer(
        detection_engine=engine,
        bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
        events_topic=settings.KAFKA_EVENTS_TOPIC,
        alerts_topic=settings.KAFKA_ALERTS_TOPIC,
        backend=producer.backend,
    )

    print(f"📡 Active Streaming Backend: {producer.backend.upper()}")
    print(f"📥 Input Events Topic:      {producer.topic}")
    print(f"📤 Output Alerts Topic:     {consumer.alerts_topic}")
    print("--------------------------------------------------------------------------------")

    # Define 3 Deterministic Test Events
    # Event 1: Normal Benign HTTP Web Flow
    benign_event = {
        "event_id": "stream-evt-001-benign",
        "features": {
            "destination_port": 443,
            "flow_duration": 18000,
            "total_fwd_packets": 7,
            "total_backward_packets": 8,
            "total_length_of_fwd_packets": 700,
            "total_length_of_bwd_packets": 3200,
            "fwd_packet_length_max": 250.0,
            "fwd_packet_length_min": 40.0,
            "fwd_packet_length_mean": 100.0,
            "bwd_packet_length_max": 1200.0,
            "bwd_packet_length_min": 40.0,
            "bwd_packet_length_mean": 400.0,
            "flow_bytes_per_s": 210000.0,
            "flow_packets_per_s": 850.0,
            "flow_iat_mean": 1100.0,
            "syn_flag_count": 0,
            "fin_flag_count": 0,
            "rst_flag_count": 0,
            "packet_length_mean": 260.0,
            "average_packet_size": 260.0,
        },
        "metadata": {
            "src_ip": "10.0.1.45",
            "dst_ip": "172.217.16.206",
            "protocol": "TCP",
            "description": "Standard HTTPS Web Session",
        },
        "source": "sensor-edge-01",
    }

    # Event 2: Known Attack (PortScan)
    portscan_event = {
        "event_id": "stream-evt-002-portscan",
        "features": {
            "destination_port": 4444,
            "flow_duration": 45,
            "total_fwd_packets": 2,
            "total_backward_packets": 0,
            "total_length_of_fwd_packets": 80,
            "total_length_of_bwd_packets": 0,
            "syn_flag_count": 1,
            "rst_flag_count": 1,
            "packet_length_mean": 44.0,
            "average_packet_size": 44.0,
        },
        "metadata": {
            "src_ip": "192.168.1.105",
            "dst_ip": "10.0.0.15",
            "protocol": "TCP",
            "description": "Syn-Rst Scan Probe on Ephemeral Port",
        },
        "source": "sensor-internal-02",
    }

    # Event 3: Previously Unseen Behavioral Anomaly
    anomaly_event = {
        "event_id": "stream-evt-003-anomaly",
        "features": {
            "destination_port": 31337,
            "flow_duration": 999999,
            "total_fwd_packets": 500,
            "total_backward_packets": 450,
            "total_length_of_fwd_packets": 950000,
            "total_length_of_bwd_packets": 1200000,
            "flow_bytes_per_s": 2500000.0,
            "flow_packets_per_s": 950.0,
            "syn_flag_count": 0,
            "fin_flag_count": 1,
            "rst_flag_count": 0,
            "packet_length_mean": 1400.0,
            "average_packet_size": 1400.0,
        },
        "metadata": {
            "src_ip": "10.0.4.99",
            "dst_ip": "198.51.100.77",
            "protocol": "TCP",
            "description": "High-Volume Unseen Protocol Tunneling",
        },
        "source": "sensor-dmz-03",
    }

    events = [
        ("EVENT 1: Normal Benign Web Flow", benign_event),
        ("EVENT 2: Known Network Intrusion (PortScan)", portscan_event),
        ("EVENT 3: Previously Unseen Behavioral Anomaly", anomaly_event),
    ]

    for title, evt_payload in events:
        print(f"\n🚀 [PRODUCER] Publishing {title}...")
        # Step 1: Producer publishes event envelope
        published_envelope = producer.send_event(
            features=evt_payload["features"],
            metadata=evt_payload["metadata"],
            source=evt_payload["source"],
            event_id=evt_payload["event_id"],
        )
        print(f"   Published Envelope: ID='{published_envelope.event_id}' | Ingest Timestamp='{published_envelope.ingest_timestamp.isoformat()}'")

        # Step 2: Consumer polls and processes message
        time.sleep(0.05)  # slight delay to simulate network transit
        processed_batch = consumer.poll_messages(max_records=1, timeout_sec=1.0)

        if processed_batch:
            det_result, alert = processed_batch[0]
            print(f"🔍 [CONSUMER] Processed Event '{det_result.event_id}':")
            print(f"   • Verdict:             {det_result.verdict.upper()}")
            print(f"   • Attack Type:         {det_result.attack_type or 'None (Benign)'}")
            print(f"   • Confidence:          {det_result.confidence * 100:.1f}%")
            print(f"   • Anomaly Score:       {det_result.anomaly_score * 100:.1f}%")
            print(f"   • Model Used:          {det_result.model_used}")
            print(f"   • Detection Timestamp: {det_result.timestamp.isoformat()}")

            if alert:
                streaming_meta = alert.metadata.get("streaming", {})
                latency_ms = streaming_meta.get("detection_latency_ms", 0.0)
                print(f"🚨 [ALERT PUBLISHED] Alert ID: {alert.id}")
                print(f"   • Title:               {alert.title}")
                print(f"   • Severity:            {alert.severity}")
                print(f"   • Category:            {alert.category}")
                print(f"   • Detection Latency:   {latency_ms:.2f} ms")
                if alert.mitre_attack:
                    for m in alert.mitre_attack:
                        print(f"   • MITRE ATT&CK:        [{m.technique_id}] {m.technique_name} ({m.tactic_name})")
            else:
                print("   • Status:              BENIGN — Flow cleared without generating an alert.")
        else:
            print("   ⚠️ No message retrieved by consumer.")

    # Cleanup
    producer.flush()
    producer.close()
    consumer.close()

    print("\n================================================================================")
    print("✅ STREAMING DEMONSTRATION COMPLETE")
    print("================================================================================")


if __name__ == "__main__":
    main()
