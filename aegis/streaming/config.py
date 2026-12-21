"""Streaming configuration and broker connectivity probes."""

import socket
from typing import Optional, Tuple
from aegis.config.logging import get_logger
from aegis.config.settings import get_settings

logger = get_logger("streaming.config")


def is_kafka_available(bootstrap_servers: Optional[str] = None, timeout: float = 1.0) -> bool:
    """Non-blocking TCP probe to verify if Kafka broker is reachable."""
    settings = get_settings()
    servers = bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS

    # Parse first host:port
    primary_server = servers.split(",")[0].strip()
    if ":" in primary_server:
        host, port_str = primary_server.split(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return False
    else:
        host = primary_server
        port = 9092

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception as e:
        logger.debug(f"Kafka connectivity probe failed for {host}:{port}: {e}")
        return False


def get_active_streaming_backend() -> str:
    """Determine the active streaming backend based on environment and connectivity.

    Returns:
        'kafka' if Kafka is reachable or explicitly enforced, else 'local'.
    """
    settings = get_settings()
    mode = settings.STREAMING_MODE.lower()

    if mode == "local":
        return "local"
    elif mode == "kafka":
        return "kafka"

    # Auto mode: probe Kafka
    if is_kafka_available(settings.KAFKA_BOOTSTRAP_SERVERS, timeout=0.8):
        logger.info(f"Kafka broker detected at {settings.KAFKA_BOOTSTRAP_SERVERS}. Using 'kafka' backend.")
        return "kafka"
    else:
        logger.info(f"Kafka broker not reachable at {settings.KAFKA_BOOTSTRAP_SERVERS}. Using 'local' in-process fallback backend.")
        return "local"
