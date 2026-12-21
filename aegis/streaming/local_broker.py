"""In-memory streaming broker for local development, unit tests, and zero-dependency fallback.

IMPORTANT SEMANTIC NOTE:
This broker implementation is strictly process-local (in-memory queue within Python runtime).
It is intended for:
  - Fast, deterministic unit and integration test execution.
  - Single-process end-to-end demonstrations (e.g. `scripts/run_stream_demo.py --local`).

It does NOT provide cross-process IPC and is NOT a replacement for a multi-process or distributed
Kafka broker. For multi-process streaming across independent services, run a Kafka broker (via Docker Compose)
and configure KAFKA_BOOTSTRAP_SERVERS.
"""

import queue
import threading
from typing import Any, Dict, List, Optional
from aegis.config.logging import get_logger

logger = get_logger("streaming.local_broker")


class InMemoryStreamingBroker:
    """Thread-safe in-memory message broker simulating Kafka topics within a single Python process."""

    _instance: Optional["InMemoryStreamingBroker"] = None
    _lock = threading.Lock()

    def __init__(self):
        self._topics: Dict[str, queue.Queue] = {}
        self._topic_lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> "InMemoryStreamingBroker":
        """Singleton accessor for in-memory broker."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _get_queue(self, topic: str) -> queue.Queue:
        """Retrieve or create queue for a topic."""
        with self._topic_lock:
            if topic not in self._topics:
                self._topics[topic] = queue.Queue(maxsize=10000)
            return self._topics[topic]

    def publish(self, topic: str, message: bytes) -> None:
        """Publish a byte message to a topic."""
        q = self._get_queue(topic)
        try:
            q.put_nowait(message)
        except queue.Full:
            logger.warning(f"In-memory topic '{topic}' queue is full. Dropping oldest message.")
            try:
                q.get_nowait()
                q.put_nowait(message)
            except Exception:
                pass

    def consume_one(self, topic: str, timeout: float = 0.5) -> Optional[bytes]:
        """Consume a single message from topic, blocking up to timeout seconds."""
        q = self._get_queue(topic)
        try:
            return q.get(block=True, timeout=timeout)
        except queue.Empty:
            return None

    def topic_size(self, topic: str) -> int:
        """Get approximate number of queued messages in topic."""
        with self._topic_lock:
            if topic in self._topics:
                return self._topics[topic].qsize()
            return 0

    def clear(self) -> None:
        """Clear all queued messages across topics."""
        with self._topic_lock:
            for topic in self._topics:
                while not self._topics[topic].empty():
                    try:
                        self._topics[topic].get_nowait()
                    except Exception:
                        break
