"""Safe sandboxed SOAR mitigation and response actions implementing BaseResponseAction."""

from datetime import datetime, timezone
import time
from typing import Any, Dict, Optional
import uuid

from aegis.config.logging import get_logger
from aegis.interfaces.response import BaseResponseAction
from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.schemas import ActionStatus, ActionType
from aegis.soar.state import SOARSandboxState

logger = get_logger("soar.actions")


def _resolve_target_ip(alert: Alert) -> str:
    """Extract the primary malicious/attacker IP target from an Alert."""
    if alert.threat_intel and alert.threat_intel.source_ip:
        return alert.threat_intel.source_ip
    if alert.metadata and alert.metadata.get("src_ip"):
        return str(alert.metadata["src_ip"])
    if alert.raw_event and alert.raw_event.get("src_ip"):
        return str(alert.raw_event["src_ip"])
    return "unknown_ip"


def _resolve_target_host(alert: Alert) -> str:
    """Extract the primary compromised host / victim IP target from an Alert."""
    if alert.threat_intel and alert.threat_intel.destination_ip:
        return alert.threat_intel.destination_ip
    if alert.metadata and alert.metadata.get("dst_ip"):
        return str(alert.metadata["dst_ip"])
    if alert.metadata and alert.metadata.get("host"):
        return str(alert.metadata["host"])
    if alert.raw_event and alert.raw_event.get("dst_ip"):
        return str(alert.raw_event["dst_ip"])
    return "host-dmz-01"


def _resolve_target_account(alert: Alert) -> str:
    """Extract account / user identifier from alert."""
    if alert.fraud_context and alert.fraud_context.account_id:
        return alert.fraud_context.account_id
    if alert.metadata and alert.metadata.get("account_id"):
        return str(alert.metadata["account_id"])
    if alert.metadata and alert.metadata.get("user_id"):
        return str(alert.metadata["user_id"])
    return "user-corp-account"


class BlockIPAction(BaseResponseAction):
    """Safely adds target IP to internal sandbox blocklist."""

    def __init__(self, sandbox: Optional[SOARSandboxState] = None):
        super().__init__(name="block_ip_action")
        self.sandbox = sandbox or SOARSandboxState.get_instance()

    def can_handle(self, alert: Alert) -> bool:
        target_ip = _resolve_target_ip(alert)
        return target_ip != "unknown_ip"

    def execute(self, alert: Alert, action_id: Optional[str] = None) -> MitigationAction:
        target_ip = _resolve_target_ip(alert)
        act_id = action_id or f"act-{uuid.uuid4().hex[:12]}"
        t_start = datetime.now(timezone.utc)
        start_perf = time.perf_counter()

        # Execute safe sandbox state change
        self.sandbox.block_ip(
            ip=target_ip,
            alert_id=alert.id,
            reason=f"SOAR Auto-Mitigation: {alert.title}",
        )

        end_perf = time.perf_counter()
        t_end = datetime.now(timezone.utc)
        latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

        action = MitigationAction(
            action_id=act_id,
            alert_id=alert.id,
            event_id=alert.event_id,
            action_type=ActionType.BLOCK_IP.value,
            target=target_ip,
            status=ActionStatus.SUCCESS.value,
            approval_required=False,
            approved=True,
            approved_by="system_auto",
            requested_at=t_start,
            started_at=t_start,
            completed_at=t_end,
            latency_ms=latency_ms,
            result=f"IP {target_ip} added to simulated perimeter blocklist.",
            details={"action_scope": "sandbox_firewall", "blocked_ip": target_ip},
        )
        self.sandbox.save_action(action)
        return action


class IsolateHostAction(BaseResponseAction):
    """Safely isolates a compromised endpoint host in sandbox state store."""

    def __init__(self, sandbox: Optional[SOARSandboxState] = None):
        super().__init__(name="isolate_host_action")
        self.sandbox = sandbox or SOARSandboxState.get_instance()

    def can_handle(self, alert: Alert) -> bool:
        target_host = _resolve_target_host(alert)
        return bool(target_host)

    def execute(self, alert: Alert, action_id: Optional[str] = None, approved_by: str = "soc_analyst") -> MitigationAction:
        target_host = _resolve_target_host(alert)
        act_id = action_id or f"act-{uuid.uuid4().hex[:12]}"
        t_start = datetime.now(timezone.utc)
        start_perf = time.perf_counter()

        # Execute safe sandbox isolation
        self.sandbox.isolate_host(
            host=target_host,
            alert_id=alert.id,
            reason=f"SOAR Response: {alert.title}",
        )

        end_perf = time.perf_counter()
        t_end = datetime.now(timezone.utc)
        latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

        action = MitigationAction(
            action_id=act_id,
            alert_id=alert.id,
            event_id=alert.event_id,
            action_type=ActionType.ISOLATE_HOST.value,
            target=target_host,
            status=ActionStatus.SUCCESS.value,
            approval_required=True,
            approved=True,
            approved_by=approved_by,
            requested_at=t_start,
            started_at=t_start,
            completed_at=t_end,
            latency_ms=latency_ms,
            result=f"Host {target_host} network traffic isolated in sandbox.",
            details={"action_scope": "sandbox_edr", "isolated_host": target_host},
        )
        self.sandbox.save_action(action)
        return action


class MFARequiredAction(BaseResponseAction):
    """Flags account for Step-Up MFA authentication."""

    def __init__(self, sandbox: Optional[SOARSandboxState] = None):
        super().__init__(name="mfa_required_action")
        self.sandbox = sandbox or SOARSandboxState.get_instance()

    def can_handle(self, alert: Alert) -> bool:
        return True

    def execute(self, alert: Alert, action_id: Optional[str] = None) -> MitigationAction:
        target_account = _resolve_target_account(alert)
        act_id = action_id or f"act-{uuid.uuid4().hex[:12]}"
        t_start = datetime.now(timezone.utc)
        start_perf = time.perf_counter()

        self.sandbox.set_mfa_required(target_account, alert_id=alert.id)

        end_perf = time.perf_counter()
        t_end = datetime.now(timezone.utc)
        latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

        action = MitigationAction(
            action_id=act_id,
            alert_id=alert.id,
            event_id=alert.event_id,
            action_type=ActionType.MFA_REQUIRED.value,
            target=target_account,
            status=ActionStatus.SUCCESS.value,
            approval_required=False,
            approved=True,
            approved_by="system_auto",
            requested_at=t_start,
            started_at=t_start,
            completed_at=t_end,
            latency_ms=latency_ms,
            result=f"Step-Up MFA enforced for account {target_account}.",
            details={"action_scope": "sandbox_iam", "account": target_account},
        )
        self.sandbox.save_action(action)
        return action


class FreezeAccountAction(BaseResponseAction):
    """Freezes financial/identity account in sandbox store."""

    def __init__(self, sandbox: Optional[SOARSandboxState] = None):
        super().__init__(name="freeze_account_action")
        self.sandbox = sandbox or SOARSandboxState.get_instance()

    def can_handle(self, alert: Alert) -> bool:
        return True

    def execute(self, alert: Alert, action_id: Optional[str] = None, approved_by: str = "soc_analyst") -> MitigationAction:
        target_account = _resolve_target_account(alert)
        act_id = action_id or f"act-{uuid.uuid4().hex[:12]}"
        t_start = datetime.now(timezone.utc)
        start_perf = time.perf_counter()

        self.sandbox.freeze_account(target_account, alert_id=alert.id, reason=alert.title)

        end_perf = time.perf_counter()
        t_end = datetime.now(timezone.utc)
        latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

        action = MitigationAction(
            action_id=act_id,
            alert_id=alert.id,
            event_id=alert.event_id,
            action_type=ActionType.FREEZE_ACCOUNT.value,
            target=target_account,
            status=ActionStatus.SUCCESS.value,
            approval_required=True,
            approved=True,
            approved_by=approved_by,
            requested_at=t_start,
            started_at=t_start,
            completed_at=t_end,
            latency_ms=latency_ms,
            result=f"Account {target_account} temporarily FROZEN.",
            details={"action_scope": "sandbox_core_banking", "account": target_account},
        )
        self.sandbox.save_action(action)
        return action


class NotifyAction(BaseResponseAction):
    """Dispatches a structured notification to the SOC alerting channel."""

    def __init__(self, sandbox: Optional[SOARSandboxState] = None):
        super().__init__(name="notify_action")
        self.sandbox = sandbox or SOARSandboxState.get_instance()

    def can_handle(self, alert: Alert) -> bool:
        return True

    def execute(self, alert: Alert, action_id: Optional[str] = None) -> MitigationAction:
        act_id = action_id or f"act-{uuid.uuid4().hex[:12]}"
        t_start = datetime.now(timezone.utc)
        start_perf = time.perf_counter()

        msg = f"🚨 [{alert.severity.value}] {alert.title} | Source: {alert.source} | ID: {alert.id}"
        notif_id = self.sandbox.record_notification(
            channel="soc_slack_simulated",
            message=msg,
            alert_id=alert.id,
            recipient="soc_tier1_analysts",
        )

        end_perf = time.perf_counter()
        t_end = datetime.now(timezone.utc)
        latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

        action = MitigationAction(
            action_id=act_id,
            alert_id=alert.id,
            event_id=alert.event_id,
            action_type=ActionType.NOTIFY.value,
            target="soc_tier1_analysts",
            status=ActionStatus.SUCCESS.value,
            approval_required=False,
            approved=True,
            approved_by="system_auto",
            requested_at=t_start,
            started_at=t_start,
            completed_at=t_end,
            latency_ms=latency_ms,
            result=f"Notification dispatched to SOC channel (Notif ID: {notif_id}).",
            details={"notification_id": notif_id, "channel": "soc_slack_simulated"},
        )
        self.sandbox.save_action(action)
        return action
