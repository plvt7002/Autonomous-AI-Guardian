"""Tests for AEGIS FastAPI endpoints."""

from fastapi.testclient import TestClient


def test_root_endpoint(client: TestClient):
    """Verify root GET / endpoint returns system info and 200 OK."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["app"] == "AEGIS"
    assert data["status"] == "operational"
    assert "version" in data
    assert "docs_url" in data


def test_health_endpoints(client: TestClient):
    """Verify /health and /api/v1/health endpoints."""
    for path in ["/health", "/status", "/api/v1/health"]:
        response = client.get(path)
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["app_name"] == "AEGIS"
        assert "components" in data


def test_list_alerts(client: TestClient):
    """Verify /api/v1/alerts returns alerts list."""
    response = client.get("/api/v1/alerts")
    assert response.status_code == 200
    alerts = response.json()
    assert isinstance(alerts, list)


def test_create_and_get_alert(client: TestClient):
    """Verify alert creation and retrieval by ID."""
    payload = {
        "title": "API Test Anomaly Alert",
        "description": "Triggered via unit test suite.",
        "category": "NETWORK_INTRUSION",
        "severity": "HIGH",
        "confidence_score": 0.85,
        "raw_event": {"test_key": "test_val"},
    }

    # POST create
    create_resp = client.post("/api/v1/alerts", json=payload)
    assert create_resp.status_code == 201
    created_alert = create_resp.json()
    alert_id = created_alert["id"]
    assert created_alert["title"] == "API Test Anomaly Alert"
    assert created_alert["severity"] == "HIGH"

    # GET by ID
    get_resp = client.get(f"/api/v1/alerts/{alert_id}")
    assert get_resp.status_code == 200
    fetched_alert = get_resp.json()
    assert fetched_alert["id"] == alert_id
    assert fetched_alert["title"] == "API Test Anomaly Alert"


def test_get_nonexistent_alert(client: TestClient):
    """Verify 404 response for non-existent alert ID."""
    response = client.get("/api/v1/alerts/nonexistent-id-9999")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()
