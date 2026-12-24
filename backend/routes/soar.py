"""SOAR playbook & analyst approval routes backed by retained aegis/soar/."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query, status

from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.approval import approve_action, reject_action
from aegis.soar.engine import SOAREngine
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS
from aegis.soar.schemas import ActionApprovalRequest, ActionStatus
from aegis.soar.state import SOARSandboxState

router = APIRouter(prefix="/soar", tags=["SOAR Playbooks & Response"])
_SOAR_ENGINE = SOAREngine()


@router.get("/status", summary="SOAR Engine Status")
async def soar_status() -> Dict[str, Any]:
    sandbox = SOARSandboxState.get_instance()
    actions = sandbox.get_actions(limit=500)
    pending = sum(1 for a in actions if a.status == ActionStatus.PENDING_APPROVAL.value)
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
            "pending_approvals_count": pending,
            "total_actions_logged": len(actions),
        },
    }


@router.post("/evaluate", response_model=Alert, summary="Evaluate Playbooks on Alert")
async def evaluate_alert(alert: Alert) -> Alert:
    updated_alert, _ = _SOAR_ENGINE.evaluate_and_execute(alert)
    return updated_alert


@router.get("/actions", response_model=List[MitigationAction], summary="List SOAR Actions")
async def list_actions(
    action_status: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
) -> List[MitigationAction]:
    return SOARSandboxState.get_instance().get_actions(status=action_status, limit=limit)


@router.post("/actions/{action_id}/approve", response_model=MitigationAction, summary="Approve Action")
async def approve(action_id: str, payload: Optional[ActionApprovalRequest] = None) -> MitigationAction:
    try:
        approved_by = payload.approved_by if payload and payload.approved_by else "soc_analyst"
        return approve_action(action_id=action_id, approved_by=approved_by, idempotent=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.post("/actions/{action_id}/reject", response_model=MitigationAction, summary="Reject Action")
async def reject(action_id: str, payload: Optional[ActionApprovalRequest] = None) -> MitigationAction:
    try:
        rejected_by = payload.approved_by if payload and payload.approved_by else "soc_analyst"
        reason = payload.reason if payload and payload.reason else "Analyst rejected action"
        return reject_action(action_id=action_id, rejected_by=rejected_by, reason=reason, idempotent=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
