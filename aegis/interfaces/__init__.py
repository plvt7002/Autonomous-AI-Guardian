"""Interfaces package for AEGIS modular components."""

from aegis.interfaces.detector import BaseDetector
from aegis.interfaces.enricher import BaseEnricher
from aegis.interfaces.response import BaseResponseAction

__all__ = ["BaseDetector", "BaseEnricher", "BaseResponseAction"]
