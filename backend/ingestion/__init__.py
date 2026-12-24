"""Ingestion pipeline package."""

from backend.ingestion.pipeline import IngestionPipeline, PARSER_REGISTRY

__all__ = ["IngestionPipeline", "PARSER_REGISTRY"]
