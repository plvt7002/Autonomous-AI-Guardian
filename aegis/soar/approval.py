"""Human-in-the-loop analyst approval and rejection workflows for SOAR actions."""

from datetime import datetime, timezone
import time
from typing import Optional

from aegis.config.logging import get_logger
from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.actions import (
    BlockIPAction,
    DisableUserAction,
    IsolateHostAction,
    MFARequiredAction,
    NotifyAction,
)
from aegis.soar.schemas import ActionStatus, ActionType
from aegis.soar.state import SOARSandboxState

logger = get_logger("soar.approval")


def approve_action(
    action_id: str,
    approved_by: str = "soc_analyst",
    sandbox: Optional[SOARSandboxState] = None,
    idempotent: bool = False,
) -> MitigationAction:
    """Approve and immediately execute a pending high-impact SOAR mitigation action.

    Args:
        action_id: The unique ID of the pending action.
        approved_by: The username of the approving analyst.
        sandbox: Optional sandbox state store instance.
        idempotent: If True, returns existing action without error if already in SUCCESS status.

    Returns:
        The updated MitigationAction record with status SUCCESS and measured latency.

    Raises:
        ValueError: If action does not exist or is not in PENDING_APPROVAL status.
    """
    store = sandbox or SOARSandboxState.get_instance()
    action = store.get_action(action_id)

    if not action:
        raise ValueError(f"Mitigation action '{action_id}' not found.")

    if action.status == ActionStatus.SUCCESS.value:
        if idempotent:
            logger.info(f"[ACTION_ALREADY_APPROVED] action_id={action_id} is already in SUCCESS status.")
            return action
        raise ValueError(
            f"Action '{action_id}' cannot be approved because status is '{action.status}' (expected PENDING_APPROVAL)."
        )

    if action.status != ActionStatus.PENDING_APPROVAL.value:
        raise ValueError(
            f"Action '{action_id}' cannot be approved because status is '{action.status}' (expected PENDING_APPROVAL)."
        )

    logger.info(f"[ACTION_APPROVED] action_id={action_id} type={action.action_type} target={action.target} by={approved_by}")

    t_start = datetime.now(timezone.utc)
    start_perf = time.perf_counter()

    # Synthetic / sandboxed execution based on action type
    result_msg = ""
    if action.action_type == ActionType.ISOLATE_HOST.value:
        store.isolate_host(action.target, alert_id=action.alert_id, reason=f"Analyst approved isolation by {approved_by}")
        result_msg = f"Host {action.target} successfully isolated in sandbox by {approved_by}."
    elif action.action_type == ActionType.DISABLE_USER.value:
        store.disable_user(action.target, alert_id=action.alert_id, reason=f"Analyst approved user disable by {approved_by}")
        result_msg = f"User account {action.target} successfully disabled by {approved_by}."
    elif action.action_type == ActionType.BLOCK_IP.value:
        store.block_ip(action.target, alert_id=action.alert_id, reason=f"Approved block by {approved_by}")
        result_msg = f"IP {action.target} blocked by {approved_by}."
    elif action.action_type == ActionType.MFA_REQUIRED.value:
        store.set_mfa_required(action.target, alert_id=action.alert_id)
        result_msg = f"MFA challenge set on {action.target} by {approved_by}."
    else:
        store.record_notification("soc_approval", f"Action {action.action_type} on {action.target} approved by {approved_by}")
        result_msg = f"Action {action.action_type} completed by {approved_by}."

    end_perf = time.perf_counter()
    t_end = datetime.now(timezone.utc)
    latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

    # Update Action Record
    action.status = ActionStatus.SUCCESS.value
    action.approved = True
    action.approved_by = approved_by
    action.started_at = t_start
    action.completed_at = t_end
    action.latency_ms = latency_ms
    action.result = result_msg
    action.details["approval_timestamp"] = t_start.isoformat()

    store.save_action(action)
    logger.info(f"[ACTION_EXECUTED] action_id={action_id} status=SUCCESS latency={latency_ms:.2f}ms")
    return action


def reject_action(
    action_id: str,
    rejected_by: str = "soc_analyst",
    reason: str = "Analyst rejected proposed action",
    sandbox: Optional[SOARSandboxState] = None,
    idempotent: bool = False,
) -> MitigationAction:
    """Reject a pending SOAR mitigation action without executing any changes.

    Args:
        action_id: The unique ID of the pending action.
        rejected_by: The username of the rejecting analyst.
        reason: Justification for rejection.
        sandbox: Optional sandbox state store instance.
        idempotent: If True, returns existing action without error if already in REJECTED status.

    Returns:
        The updated MitigationAction record with status REJECTED.

    Raises:
        ValueError: If action does not exist or is not in PENDING_APPROVAL status.
    """
    store = sandbox or SOARSandboxState.get_instance()
    action = store.get_action(action_id)

    if not action:
        raise ValueError(f"Mitigation action '{action_id}' not found.")

    if action.status == ActionStatus.REJECTED.value:
        if idempotent:
            logger.info(f"[ACTION_ALREADY_REJECTED] action_id={action_id} is already in REJECTED status.")
            return action
        raise ValueError(
            f"Action '{action_id}' cannot be rejected because status is '{action.status}' (expected PENDING_APPROVAL)."
        )

    if action.status != ActionStatus.PENDING_APPROVAL.value:
        raise ValueError(
            f"Action '{action_id}' cannot be rejected because status is '{action.status}' (expected PENDING_APPROVAL)."
        )

    logger.info(f"[ACTION_REJECTED] action_id={action_id} type={action.action_type} target={action.target} by={rejected_by}")

    now = datetime.now(timezone.utc)
    action.status = ActionStatus.REJECTED.value
    action.approved = False
    action.approved_by = rejected_by
    action.completed_at = now
    action.latency_ms = 0.0
    action.result = f"Rejected by {rejected_by}: {reason}"
    action.details["rejection_reason"] = reason
    action.details["rejection_timestamp"] = now.isoformat()

    store.save_action(action)
    return action
