"""Pytest configuration and shared test fixtures for AEGIS."""

import os
import pytest
from fastapi.testclient import TestClient

from aegis.api.main import app
from aegis.config.settings import Settings, get_settings


@pytest.fixture(autouse=True)
def mock_env_settings(monkeypatch):
    """Ensure test runs use consistent testing settings."""
    monkeypatch.setenv("APP_ENV", "testing")
    monkeypatch.setenv("DEBUG", "False")
    monkeypatch.setenv("MOCK_ENRICHMENT_MODE", "True")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def client():
    """FastAPI TestClient fixture."""
    with TestClient(app) as test_client:
        yield test_client
