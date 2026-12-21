#!/usr/bin/env python3
"""Dataset and Synthetic Event Replay Producer CLI for AEGIS."""

import argparse
import sys
from pathlib import Path

# Add project root to sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.config.settings import get_settings
from aegis.streaming.producer import AegisEventProducer


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Replay network flow telemetry events to streaming topics.\n"
            "NOTE: The 'local' backend uses an in-process memory queue designed for "
            "single-process tests/demos and does not share memory across separate OS processes."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--count", type=int, default=50, help="Number of events to publish (default: 50)")
    parser.add_argument("--rate", type=float, default=10.0, help="Replay rate in events/sec (default: 10.0)")
    parser.add_argument("--source", type=str, default=None, help="Path to Parquet or CSV dataset file")
    parser.add_argument("--backend", type=str, default=None, choices=["auto", "local", "kafka"], help="Streaming backend (default: auto)")
    parser.add_argument("--topic", type=str, default=None, help="Kafka topic name (default: aegis.events)")
    parser.add_argument("--consume", action="store_true", help="Also consume and detect events in the same process (recommended for local mode)")
    args = parser.parse_args()

    setup_logging()
    settings = get_settings()

    print("================================================================================")
    print("🚀 AEGIS EVENT REPLAY PRODUCER")
    print(f"   Target Topic:  {args.topic or settings.KAFKA_EVENTS_TOPIC}")
    print(f"   Replay Count:  {args.count} events")
    print(f"   Throughput:    {args.rate:.1f} events/sec")
    print("================================================================================")

    producer = AegisEventProducer(
        bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
        topic=args.topic or settings.KAFKA_EVENTS_TOPIC,
        backend=args.backend if args.backend != "auto" else None,
    )

    print(f"📡 Active Streaming Backend: {producer.backend.upper()}")
    if producer.backend == "local":
        print("ℹ️  [LOCAL BROKER SEMANTICS] Running in-process memory queue mode.")
        print("   In-memory queues are process-local and do NOT cross separate OS processes.")
        if not args.consume:
            print("   Tip: Pass '--consume' or use 'scripts/run_stream_demo.py --local' for full in-process E2E detection.")

    consumer = None
    if args.consume:
        from aegis.detection.inference import AegisDetectionEngine
        from aegis.streaming.consumer import AegisDetectionConsumer

        engine = AegisDetectionEngine.load_from_models_dir()
        consumer = AegisDetectionConsumer(
            detection_engine=engine,
            bootstrap_servers=settings.KAFKA_BOOTSTRAP_SERVERS,
            events_topic=producer.topic,
            alerts_topic=settings.KAFKA_ALERTS_TOPIC,
            backend=producer.backend,
        )
        print("🔍 In-process Detection Consumer initialized alongside replay producer.")

    published = producer.replay_dataset(
        data_source=args.source,
        count=args.count,
        rate_events_per_sec=args.rate,
        deterministic=True,
    )

    producer.flush()
    producer.close()
    print(f"✅ Successfully published {published} events to topic '{producer.topic}'.")

    if consumer is not None:
        print("\n🔍 Consuming and detecting replayed events...")
        results = consumer.poll_messages(max_records=published, timeout_sec=2.0)
        alerts_emitted = sum(1 for _, a in results if a is not None)
        print(f"🎯 Ingested and analyzed {len(results)} events | Emitted {alerts_emitted} alerts.")
        consumer.close()
    elif producer.backend == "local":
        print("\nℹ️  Events remain buffered in local process memory for this execution.")
        print("   Use 'scripts/run_stream_demo.py --local' for interactive end-to-end evaluation.")


if __name__ == "__main__":
    main()
