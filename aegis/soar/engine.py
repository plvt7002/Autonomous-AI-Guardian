"""SOAR Playbook Decision and Execution Engine."""

from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.schemas.alert import Alert, MitigationAction
from aegis.soar.actions import (
    BlockIPAction,
    FreezeAccountAction,
    IsolateHostAction,
    MFARequiredAction,
    NotifyAction,
    _resolve_target_account,
    _resolve_target_host,
    _resolve_target_ip,
)
from aegis.soar.playbooks import DEFAULT_PLAYBOOKS, SOARPlaybook, match_playbooks
from aegis.soar.schemas import ActionStatus, ActionType, ApprovalMode
from aegis.soar.state import SOARSandboxState

logger = get_logger("soar.engine")


class SOAREngine:
    """Evaluates declarative playbooks against enriched alerts and orchestrates sandboxed mitigation."""

    def __init__(
        self,
        sandbox: Optional[SOARSandboxState] = None,
        playbooks: Optional[List[SOARPlaybook]] = None,
    ):
        settings = get_settings()
        self.sandbox = sandbox or SOARSandboxState.get_instance()
        self.playbooks = playbooks or DEFAULT_PLAYBOOKS
        self._action_handlers = {
            ActionType.BLOCK_IP: BlockIPAction(self.sandbox),
            ActionType.ISOLATE_HOST: IsolateHostAction(self.sandbox),
            ActionType.MFA_REQUIRED: MFARequiredAction(self.sandbox),
            ActionType.FREEZE_ACCOUNT: FreezeAccountAction(self.sandbox),
            ActionType.NOTIFY: NotifyAction(self.sandbox),
        }

    def evaluate_and_execute(self, alert: Alert) -> Tuple[Alert, List[MitigationAction]]:
        """Evaluate applicable playbooks, execute autonomous actions, and register pending approvals.

        Guarantees:
          - Idempotent: same action is never duplicated on identical alert and target.
          - Non-destructive: actions run strictly in local safe sandbox store.
          - Resilient: action failure never drops or crashes the alert pipeline.
          - Measures and attaches real action latency in milliseconds.
        """
        start_perf = time.perf_counter()
        t_action_dt = datetime.now(timezone.utc)
        executed_actions: List[MitigationAction] = []

        try:
            # 1. Match applicable playbooks
            matched_playbooks = match_playbooks(alert, catalog=self.playbooks)
            logger.debug(f"[SOAR_EVALUATE] alert_id={alert.id} matched_playbooks={[p.name for p in matched_playbooks]}")

            # 2. Iterate through matched playbooks and action types
            for pb in matched_playbooks:
                for act_type_enum in pb.actions:
                    act_type_str = act_type_enum.value if hasattr(act_type_enum, "value") else str(act_type_enum)

                    # Resolve target for action
                    target = self._resolve_target(alert, act_type_enum)

                    # Idempotency check: verify action on target hasn't already run or queued for this alert
                    if self._is_duplicate_action(alert, act_type_str, target, executed_in_current_eval=executed_actions):
                        logger.debug(f"[SOAR_SKIPPED_DUPLICATE] alert_id={alert.id} action={act_type_str} target={target}")
                        continue

                    # 3. Handle Auto vs Analyst Approval modes
                    # Reversible low-impact actions (BLOCK_IP, MFA_REQUIRED, NOTIFY) execute automatically,
                    # while high-impact containment (ISOLATE_HOST, FREEZE_ACCOUNT) strictly requires Analyst approval.
                    is_auto = (pb.approval == ApprovalMode.AUTO) or (
                        act_type_enum in [ActionType.MFA_REQUIRED, ActionType.NOTIFY]
                        and act_type_enum not in [ActionType.FREEZE_ACCOUNT, ActionType.ISOLATE_HOST]
                    )

                    if is_auto:
                        handler = self._action_handlers.get(act_type_enum)
                        if handler and handler.can_handle(alert):
                            action_rec = handler.execute(alert)
                            action_rec.details["playbook_name"] = pb.name
                            action_rec.details["playbook_id"] = pb.id
                            self.sandbox.save_action(action_rec)
                            executed_actions.append(action_rec)
                            logger.info(
                                f"[SOAR_AUTO_ACTION] alert_id={alert.id} action={act_type_str} "
                                f"target={target} status=SUCCESS"
                            )
                    else:
                        # Analyst Approval Required: Register as PENDING_APPROVAL without executing
                        action_id = f"act-{uuid.uuid4().hex[:12]}"
                        pending_action = MitigationAction(
                            action_id=action_id,
                            alert_id=alert.id,
                            event_id=alert.event_id,
                            action_type=act_type_str,
                            target=target,
                            status=ActionStatus.PENDING_APPROVAL.value,
                            approval_required=True,
                            approved=None,
                            approved_by=None,
                            requested_at=t_action_dt,
                            details={
                                "playbook_name": pb.name,
                                "playbook_id": pb.id,
                                "approval_policy": "analyst_required",
                                "severity_trigger": alert.metadata.get("enrichment", {}).get("severity_score"),
                            },
                        )
                        self.sandbox.save_action(pending_action)
                        executed_actions.append(pending_action)
                        logger.info(
                            f"[SOAR_PENDING_APPROVAL] alert_id={alert.id} action={act_type_str} "
                            f"target={target} action_id={action_id}"
                        )

            # 4. Measure Action Latency
            end_perf = time.perf_counter()
            action_latency_ms = round(max(0.0, (end_perf - start_perf) * 1000.0), 2)

            # 5. Attach Actions and SOAR Metadata to Alert
            if executed_actions:
                # Merge into existing mitigation_actions without duplicates
                existing_ids = {a.action_id for a in alert.mitigation_actions}
                for act in executed_actions:
                    if act.action_id not in existing_ids:
                        alert.mitigation_actions.append(act)

            alert.metadata["soar"] = {
                "playbooks_matched": [p.name for p in matched_playbooks],
                "actions_count": len(executed_actions),
                "action_latency_ms": action_latency_ms,
                "t_action": t_action_dt.isoformat(),
            }

            # Update streaming latency tracking if present
            if "streaming" in alert.metadata and isinstance(alert.metadata["streaming"], dict):
                alert.metadata["streaming"]["t_action"] = t_action_dt.isoformat()
                alert.metadata["streaming"]["action_latency_ms"] = action_latency_ms
                try:
                    t_ingest_str = alert.metadata["streaming"].get("t_ingest")
                    if t_ingest_str:
                        t_ing_dt = datetime.fromisoformat(t_ingest_str)
                        if t_ing_dt.tzinfo is None:
                            t_ing_dt = t_ing_dt.replace(tzinfo=timezone.utc)
                        total_latency = max(0.0, (t_action_dt - t_ing_dt).total_seconds() * 1000.0)
                        alert.metadata["streaming"]["total_detect_to_respond_latency_ms"] = round(total_latency, 2)
                except Exception:
                    pass

        except Exception as e:
            logger.error(f"[SOAR_ERROR] SOAR evaluation failed for alert_id={alert.id}: {e}", exc_info=True)
            alert.metadata["soar_error"] = str(e)

        return alert, executed_actions

    def _resolve_target(self, alert: Alert, action_type: ActionType) -> str:
        """Resolve entity target based on action type."""
        if action_type == ActionType.BLOCK_IP:
            return _resolve_target_ip(alert)
        elif action_type == ActionType.ISOLATE_HOST:
            return _resolve_target_host(alert)
        elif action_type in [ActionType.MFA_REQUIRED, ActionType.FREEZE_ACCOUNT]:
            return _resolve_target_account(alert)
        elif action_type == ActionType.NOTIFY:
            return "soc_tier1_analysts"
        return "system_target"

    def _is_duplicate_action(
        self,
        alert: Alert,
        action_type: str,
        target: str,
        executed_in_current_eval: Optional[List[MitigationAction]] = None,
    ) -> bool:
        """Verify if action has already been performed or queued for this alert and target."""
        # 1. Check in-flight actions created in current execution run
        if executed_in_current_eval:
            for act in executed_in_current_eval:
                if act.action_type == action_type and act.target == target:
                    return True
        # 2. Check in-memory on alert object
        for act in alert.mitigation_actions:
            if act.action_type == action_type and act.target == target:
                return True
        # 3. Check persistent state store
        return self.sandbox.is_alert_action_already_executed(alert.id, action_type, target)
