"""Main FastAPI application entrypoint for the TRACE SOC Correlation Backend."""

from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Dict
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend import __version__
from backend.config import get_backend_settings
from backend.routes import (
    copilot_router,
    correlation_router,
    events_router,
    health_router,
    mitre_router,
    soar_router,
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    yield


def create_app() -> FastAPI:
    settings = get_backend_settings()

    app = FastAPI(
        title="TRACE — Telemetry Reconstruction & Autonomous Correlation Engine",
        description=(
            "Telemetry Reconstruction & Autonomous Correlation Engine (TRACE). "
            "Normalizes heterogeneous firewall, auth, DNS, and endpoint telemetry into "
            "NormalizedSecurityEvent records, integrated with MITRE ATT&CK mapping, "
            "human-approvable SOAR playbooks, and evidence-bounded incident summarization."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(health_router)
    app.include_router(correlation_router)
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(events_router, prefix="/api/v1")
    app.include_router(mitre_router, prefix="/api/v1")
    app.include_router(soar_router, prefix="/api/v1")
    app.include_router(copilot_router, prefix="/api/v1")

    @app.get("/", summary="Backend Root")
    async def root() -> Dict[str, Any]:
        return {
            "app": settings.APP_NAME,
            "version": __version__,
            "status": "operational",
            "docs_url": "/docs",
            "api_v1_base": "/api/v1",
        }

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    cfg = get_backend_settings()
    uvicorn.run("backend.main:app", host=cfg.API_HOST, port=cfg.API_PORT, reload=cfg.DEBUG)
