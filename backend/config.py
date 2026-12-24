"""Configuration settings for the AEGIS FastAPI backend."""

from functools import lru_cache
from pathlib import Path
from typing import List
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class BackendSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = Field(default="AEGIS SOC Correlation Backend")
    APP_VERSION: str = Field(default="1.0.0")
    APP_ENV: str = Field(default="development")
    DEBUG: bool = Field(default=True)
    API_HOST: str = Field(default="0.0.0.0")
    API_PORT: int = Field(default=8000)
    CORS_ORIGINS: List[str] = Field(default=["*"])

    # Dataset paths
    DATA_RAW_DIR: str = Field(default=str(PROJECT_ROOT / "data" / "raw"))
    DATA_REPLAY_DIR: str = Field(default=str(PROJECT_ROOT / "data" / "replay"))
    REPLAY_DATASET_PATH: str = Field(
        default=str(PROJECT_ROOT / "data" / "replay" / "multistage_attack_burst.jsonl")
    )
    REPLAY_GROUND_TRUTH_PATH: str = Field(
        default=str(PROJECT_ROOT / "data" / "replay" / "multistage_attack_ground_truth.json")
    )

    # Reused AEGIS subsystem defaults
    SOAR_SANDBOX_DB_PATH: str = Field(default=str(PROJECT_ROOT / "data" / "soar_sandbox.db"))
    COPILOT_CACHE_DB_PATH: str = Field(default=str(PROJECT_ROOT / "data" / "copilot_reports.db"))


@lru_cache()
def get_backend_settings() -> BackendSettings:
    """Return cached backend settings singleton."""
    return BackendSettings()
