"""Tests for retained AEGIS base response action interface."""

from aegis.interfaces.response import BaseResponseAction
from aegis.schemas.alert import Alert, AlertSeverity, MitigationAction


class DummyResponseAction(BaseResponseAction):
    """Test concrete implementation of BaseResponseAction."""

    def can_handle(self, alert: Alert) -> bool:
        return alert.severity in [AlertSeverity.HIGH, AlertSeverity.CRITICAL]

    def execute(self, alert: Alert) -> MitigationAction:
        return MitigationAction(
            action_type="TEST_ACTION",
            target="test_target",
            status="EXECUTED",
            details={"executed_by": self.name},
        )


def test_response_action_interface():
    """Verify BaseResponseAction execution and handling predicates."""
    action = DummyResponseAction(name="dummy_action")
    assert action.name == "dummy_action"

    low_alert = Alert(title="Low Sev", description="Desc", severity=AlertSeverity.LOW)
    crit_alert = Alert(title="Crit Sev", description="Desc", severity=AlertSeverity.CRITICAL)

    assert action.can_handle(low_alert) is False
    assert action.can_handle(crit_alert) is True

    result = action.execute(crit_alert)
    assert result.action_type == "TEST_ACTION"
    assert result.status == "EXECUTED"
    assert result.details["executed_by"] == "dummy_action"
