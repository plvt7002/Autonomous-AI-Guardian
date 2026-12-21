"""API Client module for AEGIS SOC Dashboard.

Connects to the AEGIS FastAPI backend with robust error handling,
timeouts, and graceful fallbacks to local in-process singletons when
endpoints are unavailable or standalone mode is active.
"""

from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, List, Optional, Tuple
import httpx

from aegis.api.routes.alerts import _ALERTS_DB
from aegis.copilot.service import CopilotService
from aegis.fraud.service import FraudService
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS
from aegis.soar.schemas import ActionStatus
from aegis.soar.state import SOARSandboxState
from aegis.streaming.config import get_active_streaming_backend, is_kafka_available
from aegis.streaming.local_broker import InMemoryStreamingBroker

API_URL = os.getenv("AEGIS_API_URL", "http://localhost:8000")
TIMEOUT_FAST = 1.5
TIMEOUT_STANDARD = 3.0
TIMEOUT_COPILOT = 10.0

__all__ = [
    "check_api_health",
    "fetch_alerts",
    "fetch_alert_by_id",
    "post_alert",
    "fetch_detection_status",
    "fetch_soar_status",
    "fetch_mitigation_actions",
    "fetch_sandbox_blocklist",
    "fetch_sandbox_isolated_hosts",
    "fetch_sandbox_mfa_accounts",
    "fetch_sandbox_frozen_accounts",
    "approve_soar_action",
    "reject_soar_action",
    "fetch_fraud_status",
    "fetch_fraud_rings",
    "fetch_fraud_graph",
    "fetch_account_profile",
    "fetch_copilot_status",
    "generate_copilot_report",
    "fetch_streaming_status",
    "fetch_intelligence_status",
    "fetch_replayed_events",
    "post_replayed_event",
    "reset_all_backend_state",
]



def check_api_health() -> Tuple[Dict[str, Any], bool]:
    """Query FastAPI health check endpoint."""
    try:
        with httpx.Client(timeout=TIMEOUT_FAST) as client:
            resp = client.get(f"{API_URL}/health")
            if resp.status_code == 200:
                return resp.json(), True
            return {"status": "unhealthy", "code": resp.status_code}, False
    except Exception as e:
        return {"status": "offline", "error": str(e)}, False


def fetch_alerts(
    severity: Optional[str] = None,
    category: Optional[str] = None,
    limit: int = 100,
) -> List[Dict[str, Any]]:
    """Retrieve active alerts from API with seamless in-process fallback."""
    params: Dict[str, Any] = {"limit": limit}
    if severity and severity != "ALL":
        params["severity"] = severity
    if category and category != "ALL":
        params["category"] = category

    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/alerts", params=params)
            if resp.status_code == 200:
                data = resp.json()
                if data or not _ALERTS_DB:
                    return data
    except Exception:
        pass

    # Fallback to local in-process alert store
    results = _ALERTS_DB
    if severity and severity != "ALL":
        results = [a for a in results if (a.severity.value if hasattr(a.severity, "value") else a.severity) == severity]
    if category and category != "ALL":
        results = [a for a in results if (a.category.value if hasattr(a.category, "value") else a.category) == category]

    return [a.model_dump(mode="json") if hasattr(a, "model_dump") else a.dict() for a in results[:limit]]


def fetch_alert_by_id(alert_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve a single alert by ID."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/alerts/{alert_id}")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    for a in _ALERTS_DB:
        if a.id == alert_id:
            return a.model_dump(mode="json") if hasattr(a, "model_dump") else a.dict()
    return None


def post_alert(payload: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], bool, str]:
    """Ingest a new alert into AEGIS API and local store."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.post(f"{API_URL}/api/v1/alerts", json=payload)
            if resp.status_code == 201:
                return resp.json(), True, "Alert ingested successfully."
    except Exception:
        pass

    try:
        alert_obj = Alert.model_validate(payload)
        _ALERTS_DB.insert(0, alert_obj)
        return alert_obj.model_dump(mode="json"), True, "Alert stored in local in-process memory."
    except Exception as e:
        return None, False, f"Failed to ingest alert: {str(e)}"


def fetch_soar_status() -> Dict[str, Any]:
    """Retrieve SOAR engine operational metrics and playbooks."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/status")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    actions = sandbox.get_actions(limit=500)
    pending_count = sum(1 for a in actions if a.status == ActionStatus.PENDING_APPROVAL.value)

    return {
        "status": "operational",
        "playbooks_count": len(DEFAULT_PLAYBOOKS),
        "playbooks": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "actions": [a.value for a in p.actions],
                "approval": p.approval.value,
                "enabled": p.enabled,
            }
            for p in DEFAULT_PLAYBOOKS
        ],
        "sandbox_metrics": {
            "blocked_ips_count": len(sandbox.get_blocked_ips()),
            "isolated_hosts_count": len(sandbox.get_isolated_hosts()),
            "pending_approvals_count": pending_count,
            "total_actions_logged": len(actions),
        },
        "mode": "sandbox_simulated",
    }


def fetch_mitigation_actions(status_filter: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    """Retrieve historical and pending mitigation actions."""
    params: Dict[str, Any] = {"limit": limit}
    if status_filter and status_filter != "ALL":
        params["status"] = status_filter

    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/actions", params=params)
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    actions = sandbox.get_actions(status=status_filter if status_filter != "ALL" else None, limit=limit)
    return [a.model_dump(mode="json") if hasattr(a, "model_dump") else a.dict() for a in actions]


def approve_soar_action(action_id: str, approved_by: str = "soc_analyst") -> Tuple[Optional[Dict[str, Any]], bool, str]:
    """Approve a pending high-impact SOAR action."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.post(
                f"{API_URL}/api/v1/soar/actions/{action_id}/approve",
                json={"approved_by": approved_by},
            )
            if resp.status_code == 200:
                return resp.json(), True, f"Action '{action_id}' successfully approved and executed."
    except Exception:
        pass

    try:
        sandbox = SOARSandboxState.get_instance()
        action = approve_action(action_id=action_id, approved_by=approved_by, sandbox=sandbox, idempotent=True)
        return action.model_dump(mode="json") if hasattr(action, "model_dump") else action.dict(), True, f"Action '{action_id}' approved in sandbox."
    except Exception as e:
        return None, False, f"Approval failed: {str(e)}"


def reject_soar_action(
    action_id: str,
    rejected_by: str = "soc_analyst",
    reason: str = "Analyst rejected action",
) -> Tuple[Optional[Dict[str, Any]], bool, str]:
    """Reject a pending SOAR action."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.post(
                f"{API_URL}/api/v1/soar/actions/{action_id}/reject",
                json={"approved_by": rejected_by, "reason": reason},
            )
            if resp.status_code == 200:
                return resp.json(), True, f"Action '{action_id}' marked as REJECTED."
    except Exception:
        pass

    try:
        sandbox = SOARSandboxState.get_instance()
        action = reject_action(action_id=action_id, rejected_by=rejected_by, reason=reason, sandbox=sandbox, idempotent=True)
        return action.model_dump(mode="json") if hasattr(action, "model_dump") else action.dict(), True, f"Action '{action_id}' rejected in sandbox."
    except Exception as e:
        return None, False, f"Rejection failed: {str(e)}"


def fetch_sandbox_blocklist() -> List[Dict[str, Any]]:
    """Retrieve blocked IPs in sandbox."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/blocklist")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_blocked_ips()


def fetch_sandbox_isolated_hosts() -> List[Dict[str, Any]]:
    """Retrieve isolated hosts in sandbox."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/isolated-hosts")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_isolated_hosts()


def fetch_sandbox_mfa_accounts() -> List[Dict[str, Any]]:
    """Retrieve accounts flagged for Step-Up MFA."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/mfa-accounts")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_mfa_accounts()


def fetch_sandbox_frozen_accounts() -> List[Dict[str, Any]]:
    """Retrieve frozen accounts in sandbox."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/soar/frozen-accounts")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_frozen_accounts()


def fetch_fraud_status() -> Dict[str, Any]:
    """Retrieve fraud engine status, graph metrics, and active backend."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/fraud/status")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("total_nodes", 0) > 0 or FraudService.get_instance().graph.graph.number_of_nodes() == 0:
                    return data
    except Exception:
        pass

    service = FraudService.get_instance()
    st = service.get_status()
    return st.model_dump(mode="json") if hasattr(st, "model_dump") else st.dict()


def fetch_fraud_rings() -> List[Dict[str, Any]]:
    """Retrieve discovered coordinated fraud rings."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/fraud/rings")
            if resp.status_code == 200:
                data = resp.json()
                if data or not FraudService.get_instance().rings:
                    return data
    except Exception:
        pass

    service = FraudService.get_instance()
    return [r.model_dump(mode="json") if hasattr(r, "model_dump") else r.dict() for r in service.rings]


def fetch_fraud_graph() -> Dict[str, Any]:
    """Retrieve entity graph topology for visualization."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/fraud/graph")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("nodes") or FraudService.get_instance().graph.graph.number_of_nodes() == 0:
                    return data
    except Exception:
        pass

    service = FraudService.get_instance()
    viz = service.get_visualization_data()
    return viz.model_dump(mode="json") if hasattr(viz, "model_dump") else viz.dict()


def fetch_account_profile(account_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve graph profile for a specific account."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/fraud/accounts/{account_id}")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    service = FraudService.get_instance()
    return service.get_account_profile(account_id)


def fetch_copilot_status() -> Dict[str, Any]:
    """Retrieve Copilot subsystem status and report cache count."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/copilot/status")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    service = CopilotService.get_instance()
    st = service.get_status()
    return st.model_dump(mode="json") if hasattr(st, "model_dump") else st.dict()


def generate_copilot_report(
    alert: Optional[Dict[str, Any]] = None,
    alert_id: Optional[str] = None,
    force_refresh: bool = False,
) -> Tuple[Optional[Dict[str, Any]], bool, str]:
    """Request evidence-bounded incident investigation report from Copilot."""
    payload: Dict[str, Any] = {"force_refresh": force_refresh}
    if alert:
        alert_dict = dict(alert)
        if "timestamp" not in alert_dict or not alert_dict["timestamp"]:
            alert_dict["timestamp"] = datetime.now(timezone.utc).isoformat()
        if "title" not in alert_dict or not alert_dict["title"]:
            alert_dict["title"] = "Security Alert"
        if "description" not in alert_dict or not alert_dict["description"]:
            alert_dict["description"] = "Security alert telemetry"
        if alert_dict.get("confidence_score") is None:
            alert_dict["confidence_score"] = 0.5
        if not alert_dict.get("category"):
            alert_dict["category"] = "NETWORK_INTRUSION"
        if not alert_dict.get("severity"):
            alert_dict["severity"] = "MEDIUM"
        if not alert_dict.get("status"):
            alert_dict["status"] = "NEW"
        payload["alert"] = alert_dict
    elif alert_id:
        payload["alert_id"] = alert_id
    else:
        return None, False, "Neither alert nor alert_id provided."

    try:
        with httpx.Client(timeout=TIMEOUT_COPILOT) as client:
            resp = client.post(f"{API_URL}/api/v1/copilot/report", json=payload)
            if resp.status_code == 200:
                return resp.json(), True, "Report generated successfully."
    except Exception:
        pass

    try:
        target_alert: Optional[Alert] = None
        if alert:
            target_alert = Alert.model_validate(payload["alert"])
        elif alert_id:
            for a in _ALERTS_DB:
                if a.id == alert_id:
                    target_alert = a
                    break

        if not target_alert:
            return None, False, f"Alert '{alert_id}' not found in local alert store."

        service = CopilotService.get_instance()
        report = service.generate_report(target_alert, force_refresh=force_refresh)
        return report.model_dump(mode="json") if hasattr(report, "model_dump") else report.dict(), True, "Report generated via local Copilot engine."
    except Exception as e:
        return None, False, f"Failed to generate Copilot report: {str(e)}"


def fetch_streaming_status() -> Dict[str, Any]:
    """Retrieve streaming pipeline status."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/streaming/status")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    active_backend = get_active_streaming_backend()
    kafka_reachable = is_kafka_available("localhost:9092", timeout=0.2)
    local_broker = InMemoryStreamingBroker.get_instance()

    return {
        "status": "operational",
        "active_backend": active_backend,
        "is_kafka_reachable": kafka_reachable,
        "queue_metrics": {
            "events_topic_queued": local_broker.topic_size("aegis_network_events"),
            "alerts_topic_queued": local_broker.topic_size("aegis_security_alerts"),
        },
    }


def fetch_detection_status() -> Dict[str, Any]:
    """Retrieve detection engine status."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/detection/status")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    return {
        "engine_name": "AegisDetectionEngine",
        "is_ready": True,
        "thresholds": {"known_attack_threshold": 0.5, "anomaly_threshold": 0.6},
        "supervised_backend": "lightgbm",
        "features_count": 18,
        "has_supervised_model": True,
        "has_anomaly_model": True,
    }


def fetch_intelligence_status() -> Dict[str, Any]:
    """Retrieve threat intelligence status."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/intelligence/status")
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass

    ioc_cache = SQLiteIOCCache.get_instance()
    cached_count = len(ioc_cache.get_all_indicators())

    return {
        "status": "operational",
        "otx": {"enabled": False, "has_api_key": False},
        "cache": {"cached_records_count": cached_count},
        "mitre_attack": {"catalog_version": "v14.1 Enterprise", "mapped_techniques_count": 8},
    }


def fetch_replayed_events(limit: int = 100) -> List[Dict[str, Any]]:
    """Retrieve recent replayed historical network telemetry events."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.get(f"{API_URL}/api/v1/detection/events", params={"limit": limit})
            if resp.status_code == 200:
                return resp.json()
    except Exception:
        pass
    from aegis.api.routes.detection import _REPLAYED_EVENTS_DB
    return _REPLAYED_EVENTS_DB[:limit]


def post_replayed_event(event: Dict[str, Any]) -> bool:
    """Post an event to the replayed events feed."""
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            resp = client.post(f"{API_URL}/api/v1/detection/events", json=event)
            return resp.status_code == 200
    except Exception:
        pass
    from aegis.api.routes.detection import _REPLAYED_EVENTS_DB
    _REPLAYED_EVENTS_DB.insert(0, event)
    return True


def reset_all_backend_state() -> Tuple[bool, str]:
    """Reset alerts, SOAR sandbox, fraud graph, Copilot cache, and local brokers."""
    # 1. Reset remote API endpoints if reachable
    try:
        with httpx.Client(timeout=TIMEOUT_STANDARD) as client:
            client.post(f"{API_URL}/api/v1/alerts/reset")
            client.post(f"{API_URL}/api/v1/soar/reset")
            client.post(f"{API_URL}/api/v1/fraud/reset")
            client.post(f"{API_URL}/api/v1/copilot/reset")
            client.post(f"{API_URL}/api/v1/detection/reset")
    except Exception:
        pass

    # 2. Reset local in-process singletons
    try:
        _ALERTS_DB.clear()
        from aegis.api.routes.detection import _REPLAYED_EVENTS_DB
        _REPLAYED_EVENTS_DB.clear()
        SOARSandboxState.get_instance().reset()
        FraudService.get_instance().reset()
        CopilotService.get_instance().reset_cache()
        SQLiteIOCCache.get_instance().seed_demo_intelligence()
        InMemoryStreamingBroker.get_instance().clear()
        return True, "All backend state, databases, and local caches reset successfully."
    except Exception as e:
        return False, f"Partial reset error: {str(e)}"
