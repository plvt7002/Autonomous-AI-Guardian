"""Tests for AEGIS configuration and settings."""

from aegis.config.settings import Settings, get_settings
from aegis.config.logging import get_logger, setup_logging


def test_default_settings():
    """Verify default settings initialization."""
    settings = Settings()
    assert settings.APP_NAME == "AEGIS"
    assert settings.API_PORT == 8000
    assert settings.DASHBOARD_PORT == 8501
    assert settings.MOCK_ENRICHMENT_MODE is True
    assert "sqlite" in settings.DATABASE_URL


def test_settings_env_override(monkeypatch):
    """Verify settings can be overridden with environment variables."""
    monkeypatch.setenv("APP_NAME", "AEGIS_CUSTOM")
    monkeypatch.setenv("API_PORT", "9000")
    monkeypatch.setenv("ENABLE_SOAR_AUTO_RESPONSE", "True")

    custom_settings = Settings()
    assert custom_settings.APP_NAME == "AEGIS_CUSTOM"
    assert custom_settings.API_PORT == 9000
    assert custom_settings.ENABLE_SOAR_AUTO_RESPONSE is True


def test_logger_creation():
    """Verify logger setup and naming namespace."""
    root_logger = setup_logging()
    assert root_logger.name == "aegis"

    mod_logger = get_logger("detector")
    assert mod_logger.name == "aegis.detector"
