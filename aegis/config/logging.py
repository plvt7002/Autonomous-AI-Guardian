"""Structured logging configuration for AEGIS."""

import logging
import sys
from aegis.config.settings import get_settings


class StructuredFormatter(logging.Formatter):
    """Clean structured log formatter with timestamp and context."""

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        timestamp = self.formatTime(record, self.datefmt)
        log_line = f"[{timestamp}] [{record.levelname:^8}] [{record.name}] {record.message}"
        if record.exc_info:
            log_line += "\n" + self.formatException(record.exc_info)
        return log_line


def setup_logging() -> logging.Logger:
    """Configures application-wide structured logging."""
    settings = get_settings()
    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

    root_logger = logging.getLogger("aegis")
    root_logger.setLevel(log_level)

    # Avoid duplicate handlers if setup_logging is called multiple times
    if not root_logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(log_level)
        formatter = StructuredFormatter(
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)

    return root_logger


def get_logger(name: str) -> logging.Logger:
    """Returns a logger instance for a given module name under the 'aegis' namespace."""
    if name.startswith("aegis"):
        return logging.getLogger(name)
    return logging.getLogger(f"aegis.{name}")
