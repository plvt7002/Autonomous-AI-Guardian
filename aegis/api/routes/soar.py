"""FastAPI routes for SOAR Playbooks, Mitigation Actions, and Analyst Approvals."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from aegis.config.logging import get_logger
from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.engine import SOAREngine
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS
from aegis.soar.schemas import ActionApprovalRequest, ActionStatus
from aegis.soar.state import SOARSandboxState

logger = get_logger("api.routes.soar")
router = APIRouter(prefix="/soar", tags=["SOAR & Automated Mitigation"])

_SOAR_ENGINE: SOAREngine = SOAREngine()


@router.get("/status", summary="SOAR Engine Status")
async def get_soar_status() -> Dict[str, Any]:
    """Retrieve operational status for SOAR playbooks, action handlers, and sandbox stores."""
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


@router.post("/evaluate", response_model=Alert, summary="Evaluate SOAR Playbooks on Alert")
async def evaluate_soar_alert(alert: Alert) -> Alert:
    """Evaluate applicable playbooks on an Alert, trigger auto-mitigation, and record pending actions."""
    try:
        updated_alert, _ = _SOAR_ENGINE.evaluate_and_execute(alert)
        return updated_alert
    except Exception as e:
        logger.error(f"SOAR evaluation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SOAR evaluation failed: {e}",
        )


@router.get("/actions", response_model=List[MitigationAction], summary="List Mitigation Actions")
async def list_mitigation_actions(
    action_status: Optional[str] = Query(None, alias="status", description="Filter by action status e.g. PENDING_APPROVAL, SUCCESS"),
    limit: int = Query(50, ge=1, le=200, description="Max records to return"),
) -> List[MitigationAction]:
    """List historical and pending SOAR mitigation actions."""
    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_actions(status=action_status, limit=limit)


@router.post("/actions/{action_id}/approve", response_model=MitigationAction, summary="Approve Pending Action")
async def approve_mitigation_action(
    action_id: str,
    payload: Optional[ActionApprovalRequest] = None,
) -> MitigationAction:
    """Human-in-the-loop analyst approval for a high-impact mitigation action."""
    approved_by = payload.approved_by if payload and payload.approved_by else "soc_analyst"
    try:
        action = approve_action(action_id=action_id, approved_by=approved_by, idempotent=True)
        return action
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed to approve action {action_id}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@router.post("/actions/{action_id}/reject", response_model=MitigationAction, summary="Reject Pending Action")
async def reject_mitigation_action(
    action_id: str,
    payload: Optional[ActionApprovalRequest] = None,
) -> MitigationAction:
    """Human-in-the-loop analyst rejection for a proposed mitigation action."""
    rejected_by = payload.approved_by if payload and payload.approved_by else "soc_analyst"
    reason = payload.reason if payload and payload.reason else "Analyst rejected action"
    try:
        action = reject_action(action_id=action_id, rejected_by=rejected_by, reason=reason, idempotent=True)
        return action
    except ValueError as val_err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(val_err))
    except Exception as e:
        logger.error(f"Failed to reject action {action_id}: {e}")
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))


@router.get("/blocklist", summary="List Blocked IPs")
async def get_sandbox_blocklist() -> List[Dict[str, Any]]:
    """Retrieve all IP addresses currently blocked in the sandbox."""
    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_blocked_ips()


@router.get("/isolated-hosts", summary="List Isolated Hosts")
async def get_sandbox_isolated_hosts() -> List[Dict[str, Any]]:
    """Retrieve all endpoint hosts currently isolated in the sandbox."""
    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_isolated_hosts()


@router.get("/mfa-accounts", summary="List MFA Flagged Accounts")
async def get_sandbox_mfa_accounts() -> List[Dict[str, Any]]:
    """Retrieve all accounts currently requiring Step-Up MFA in the sandbox."""
    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_mfa_accounts()


@router.get("/frozen-accounts", summary="List Frozen Accounts")
async def get_sandbox_frozen_accounts() -> List[Dict[str, Any]]:
    """Retrieve all accounts currently marked as FROZEN in the sandbox."""
    sandbox = SOARSandboxState.get_instance()
    return sandbox.get_frozen_accounts()


@router.post("/reset", summary="Reset SOAR Sandbox State")
async def reset_soar_sandbox() -> Dict[str, Any]:
    """Purge all blocked IPs, isolated hosts, MFA flags, frozen accounts, and action logs."""
    sandbox = SOARSandboxState.get_instance()
    sandbox.reset()
    return {"status": "reset", "message": "SOAR sandbox state purged successfully."}

