"""Backend API routes package."""

from backend.routes.copilot import router as copilot_router
from backend.routes.correlation import router as correlation_router
from backend.routes.events import router as events_router
from backend.routes.health import router as health_router
from backend.routes.mitre import router as mitre_router
from backend.routes.soar import router as soar_router

__all__ = [
    "health_router",
    "correlation_router",
    "events_router",
    "mitre_router",
    "soar_router",
    "copilot_router",
]
