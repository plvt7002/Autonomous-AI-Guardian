"""Main FastAPI Application Entrypoint for AEGIS."""

from contextlib import asynccontextmanager
from typing import AsyncGenerator, Dict, Any
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from aegis import __version__
from aegis.api.routes import (
    health_router,
    alerts_router,
    detection_router,
    streaming_router,
    intelligence_router,
    soar_router,
    fraud_router,
    copilot_router,
)
from aegis.config.logging import get_logger, setup_logging
from aegis.config.settings import get_settings

logger = get_logger("api.main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan context manager for startup and shutdown hooks."""
    setup_logging()
    settings = get_settings()
    logger.info(f"Starting {settings.APP_NAME} v{__version__} [{settings.APP_ENV}]")
    logger.info(f"Streaming mode: {settings.STREAMING_MODE} | Kafka: {settings.KAFKA_BOOTSTRAP_SERVERS}")
    logger.info(f"Detection thresholds: Known Attack >= {settings.DETECTION_KNOWN_ATTACK_THRESHOLD}, Anomaly >= {settings.DETECTION_ANOMALY_THRESHOLD}")
    logger.info(f"Threat Intelligence: OTX={settings.OTX_ENABLED} | SQLite Cache={settings.IOC_CACHE_DB_PATH}")
    logger.info(f"SOAR Engine: Auto-Mitigation={settings.ENABLE_SOAR_AUTO_RESPONSE} | Sandbox Mode=True")
    logger.info(f"Copilot Subsystem: Enabled={settings.COPILOT_ENABLED} | Provider={settings.COPILOT_PROVIDER}")
    yield
    logger.info(f"Shutting down {settings.APP_NAME}...")


def create_app() -> FastAPI:
    """Factory function to build and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="AEGIS API",
        description=(
            "Autonomous AI Guardian for Threat Intelligence, "
            "Anomaly Detection, Fraud Mitigation & Network Defense."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # CORS configuration
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include Routers
    # Direct health checks
    app.include_router(health_router)
    # Versioned API routes
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(alerts_router, prefix="/api/v1")
    app.include_router(detection_router, prefix="/api/v1")
    app.include_router(streaming_router, prefix="/api/v1")
    app.include_router(intelligence_router, prefix="/api/v1")
    app.include_router(soar_router, prefix="/api/v1")
    app.include_router(fraud_router, prefix="/api/v1")
    app.include_router(copilot_router, prefix="/api/v1")

    @app.get("/", summary="Root Status Endpoint")
    async def root() -> Dict[str, Any]:
        """Root endpoint returning system overview and documentation links."""
        return {
            "app": settings.APP_NAME,
            "tagline": "Autonomous AI Guardian for Threat Intelligence & Network Defense",
            "version": __version__,
            "status": "operational",
            "docs_url": "/docs",
            "health_url": "/health",
            "api_v1_base": "/api/v1",
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "aegis.api.main:app",
        host=settings.API_HOST,
        port=settings.API_PORT,
        reload=settings.DEBUG,
    )
