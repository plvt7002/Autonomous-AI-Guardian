"""Routes package for AEGIS API."""

from aegis.api.routes.health import router as health_router
from aegis.api.routes.alerts import router as alerts_router
from aegis.api.routes.detection import router as detection_router
from aegis.api.routes.streaming import router as streaming_router
from aegis.api.routes.intelligence import router as intelligence_router
from aegis.api.routes.soar import router as soar_router
from aegis.api.routes.fraud import router as fraud_router
from aegis.api.routes.copilot import router as copilot_router

__all__ = [
    "health_router",
    "alerts_router",
    "detection_router",
    "streaming_router",
    "intelligence_router",
    "soar_router",
    "fraud_router",
    "copilot_router",
]

