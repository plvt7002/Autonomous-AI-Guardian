"""SQLite-backed safe local sandbox state store for SOAR actions and approvals."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional
import uuid

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.schemas.alert import MitigationAction

logger = get_logger("soar.state")


class SOARSandboxState:
    """Thread-safe SQLite store maintaining simulated sandbox state (blocked IPs, isolated hosts, etc.)."""

    _instance: Optional["SOARSandboxState"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: Optional[str] = None):
        settings = get_settings()
        # Default to data/soar_sandbox.db or in-memory
        self.db_path = db_path or "data/soar_sandbox.db"
        self._db_lock = threading.Lock()

        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @classmethod
    def get_instance(cls, db_path: Optional[str] = None) -> "SOARSandboxState":
        """Singleton accessor for SOAR sandbox state."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls(db_path=db_path)
            return cls._instance

    def _get_connection(self) -> sqlite3.Connection:
        """Create a SQLite connection with autocommit / WAL mode."""
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Initialize SQLite tables for safe sandbox state."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    alert_id TEXT,
                    reason TEXT,
                    blocked_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS isolated_hosts (
                    host TEXT PRIMARY KEY,
                    alert_id TEXT,
                    reason TEXT,
                    isolated_at TEXT NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mfa_required_accounts (
                    account_id TEXT PRIMARY KEY,
                    alert_id TEXT,
                    flagged_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS disabled_users (
                    user_id TEXT PRIMARY KEY,
                    alert_id TEXT,
                    reason TEXT,
                    disabled_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS notifications (
                    id TEXT PRIMARY KEY,
                    channel TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    message TEXT NOT NULL,
                    alert_id TEXT,
                    timestamp TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mitigation_actions (
                    action_id TEXT PRIMARY KEY,
                    alert_id TEXT,
                    event_id TEXT,
                    action_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    approval_required INTEGER NOT NULL,
                    approved INTEGER,
                    approved_by TEXT,
                    requested_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    latency_ms REAL,
                    result TEXT,
                    error TEXT,
                    details_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_actions_alert ON mitigation_actions(alert_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_actions_status ON mitigation_actions(status);")
            conn.commit()

    # --- Blocklist Operations ---
    def is_ip_blocked(self, ip: str) -> bool:
        """Check if an IP address is in the simulated sandbox blocklist."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT 1 FROM blocked_ips WHERE ip = ?", (ip.strip(),))
            return cursor.fetchone() is not None

    def block_ip(self, ip: str, alert_id: Optional[str] = None, reason: str = "") -> None:
        """Add an IP address to the simulated sandbox blocklist."""
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO blocked_ips (ip, alert_id, reason, blocked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET alert_id=excluded.alert_id, reason=excluded.reason, blocked_at=excluded.blocked_at
                """,
                (ip.strip(), alert_id, reason, now),
            )
            conn.commit()
            logger.info(f"[SANDBOX_BLOCK_IP] Blocked IP: {ip} (Alert: {alert_id})")

    def unblock_ip(self, ip: str) -> bool:
        """Remove an IP from the simulated blocklist."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip.strip(),))
            conn.commit()
            return cursor.rowcount > 0

    def get_blocked_ips(self) -> List[Dict[str, Any]]:
        """Retrieve all currently blocked IPs in the sandbox."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    # --- Host Isolation Operations ---
    def is_host_isolated(self, host: str) -> bool:
        """Check if a host is currently marked as ISOLATED."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT 1 FROM isolated_hosts WHERE host = ? AND status = 'ISOLATED'", (host.strip(),))
            return cursor.fetchone() is not None

    def isolate_host(self, host: str, alert_id: Optional[str] = None, reason: str = "") -> None:
        """Mark a host as ISOLATED in the sandbox state store."""
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO isolated_hosts (host, alert_id, reason, isolated_at, status)
                VALUES (?, ?, ?, ?, 'ISOLATED')
                ON CONFLICT(host) DO UPDATE SET alert_id=excluded.alert_id, reason=excluded.reason, isolated_at=excluded.isolated_at, status='ISOLATED'
                """,
                (host.strip(), alert_id, reason, now),
            )
            conn.commit()
            logger.info(f"[SANDBOX_ISOLATE_HOST] Host ISOLATED: {host} (Alert: {alert_id})")

    def unisolate_host(self, host: str) -> bool:
        """Restore host to normal active state."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("DELETE FROM isolated_hosts WHERE host = ?", (host.strip(),))
            conn.commit()
            return cursor.rowcount > 0

    def get_isolated_hosts(self) -> List[Dict[str, Any]]:
        """Retrieve all currently isolated hosts in the sandbox."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM isolated_hosts WHERE status = 'ISOLATED' ORDER BY isolated_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    # --- Account & MFA Operations ---
    def is_mfa_required(self, account: str) -> bool:
        """Check if an account is flagged for Step-Up MFA."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT 1 FROM mfa_required_accounts WHERE account_id = ?", (account.strip(),))
            return cursor.fetchone() is not None

    def set_mfa_required(self, account: str, alert_id: Optional[str] = None) -> None:
        """Flag an account for Step-Up MFA."""
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO mfa_required_accounts (account_id, alert_id, flagged_at)
                VALUES (?, ?, ?)
                ON CONFLICT(account_id) DO UPDATE SET alert_id=excluded.alert_id, flagged_at=excluded.flagged_at
                """,
                (account.strip(), alert_id, now),
            )
            conn.commit()

    def is_user_disabled(self, user_id: str) -> bool:
        """Check if a user account is marked DISABLED."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT 1 FROM disabled_users WHERE user_id = ?", (user_id.strip(),))
            return cursor.fetchone() is not None

    def disable_user(self, user_id: str, alert_id: Optional[str] = None, reason: str = "") -> None:
        """Mark a user account as DISABLED."""
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO disabled_users (user_id, alert_id, reason, disabled_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET alert_id=excluded.alert_id, reason=excluded.reason, disabled_at=excluded.disabled_at
                """,
                (user_id.strip(), alert_id, reason, now),
            )
            conn.commit()

    def get_mfa_accounts(self) -> List[Dict[str, Any]]:
        """Retrieve all accounts currently flagged for Step-Up MFA in the sandbox."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM mfa_required_accounts ORDER BY flagged_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    def get_disabled_users(self) -> List[Dict[str, Any]]:
        """Retrieve all user accounts currently disabled in the sandbox."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM disabled_users ORDER BY disabled_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    # --- Notification Operations ---
    def record_notification(
        self,
        channel: str,
        message: str,
        alert_id: Optional[str] = None,
        recipient: str = "soc_team",
    ) -> str:
        """Record a simulated notification event in the sandbox."""
        notif_id = f"notif-{uuid.uuid4().hex[:8]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO notifications (id, channel, recipient, message, alert_id, timestamp)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (notif_id, channel, recipient, message, alert_id, now),
            )
            conn.commit()
            logger.info(f"[SANDBOX_NOTIFY] Channel: {channel} | Target: {recipient} | Msg: {message[:60]}...")
            return notif_id

    def get_notifications(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent sandbox notifications."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM notifications ORDER BY timestamp DESC LIMIT ?", (limit,))
            return [dict(row) for row in cursor.fetchall()]

    # --- Mitigation Action Audit Log & Idempotency ---
    def save_action(self, action: MitigationAction) -> None:
        """Persist or update a MitigationAction record."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO mitigation_actions (
                    action_id, alert_id, event_id, action_type, target, status,
                    approval_required, approved, approved_by, requested_at,
                    started_at, completed_at, latency_ms, result, error, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(action_id) DO UPDATE SET
                    status=excluded.status,
                    approved=excluded.approved,
                    approved_by=excluded.approved_by,
                    started_at=excluded.started_at,
                    completed_at=excluded.completed_at,
                    latency_ms=excluded.latency_ms,
                    result=excluded.result,
                    error=excluded.error,
                    details_json=excluded.details_json
                """,
                (
                    action.action_id,
                    action.alert_id,
                    action.event_id,
                    action.action_type,
                    action.target,
                    action.status,
                    1 if action.approval_required else 0,
                    1 if action.approved is True else (0 if action.approved is False else None),
                    action.approved_by,
                    action.requested_at.isoformat() if action.requested_at else datetime.now(timezone.utc).isoformat(),
                    action.started_at.isoformat() if action.started_at else None,
                    action.completed_at.isoformat() if action.completed_at else None,
                    action.latency_ms,
                    action.result,
                    action.error,
                    json.dumps(action.details),
                ),
            )
            conn.commit()

    def get_action(self, action_id: str) -> Optional[MitigationAction]:
        """Retrieve a specific action by ID."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM mitigation_actions WHERE action_id = ?", (action_id.strip(),))
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_action(row)

    def get_actions(self, status: Optional[str] = None, limit: int = 100) -> List[MitigationAction]:
        """Retrieve mitigation actions optionally filtered by status."""
        with self._db_lock, self._get_connection() as conn:
            if status:
                cursor = conn.execute(
                    "SELECT * FROM mitigation_actions WHERE status = ? ORDER BY requested_at DESC LIMIT ?",
                    (status.upper(), limit),
                )
            else:
                cursor = conn.execute("SELECT * FROM mitigation_actions ORDER BY requested_at DESC LIMIT ?", (limit,))
            return [self._row_to_action(r) for r in cursor.fetchall()]

    def is_alert_action_already_executed(self, alert_id: str, action_type: str, target: str) -> bool:
        """Check whether an action of action_type on target has already been executed or queued for alert_id."""
        if not alert_id:
            return False
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute(
                """
                SELECT 1 FROM mitigation_actions
                WHERE alert_id = ? AND action_type = ? AND target = ? AND status IN ('SUCCESS', 'EXECUTING', 'APPROVED', 'PENDING_APPROVAL')
                """,
                (alert_id, action_type, target),
            )
            return cursor.fetchone() is not None

    def _row_to_action(self, row: sqlite3.Row) -> MitigationAction:
        """Convert a SQLite row into a MitigationAction instance."""
        details = json.loads(row["details_json"]) if row["details_json"] else {}
        approved_val = None
        if row["approved"] == 1:
            approved_val = True
        elif row["approved"] == 0:
            approved_val = False

        return MitigationAction(
            action_id=row["action_id"],
            alert_id=row["alert_id"],
            event_id=row["event_id"],
            action_type=row["action_type"],
            target=row["target"],
            status=row["status"],
            approval_required=bool(row["approval_required"]),
            approved=approved_val,
            approved_by=row["approved_by"],
            requested_at=datetime.fromisoformat(row["requested_at"]) if row["requested_at"] else datetime.now(timezone.utc),
            started_at=datetime.fromisoformat(row["started_at"]) if row["started_at"] else None,
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            latency_ms=row["latency_ms"],
            result=row["result"],
            error=row["error"],
            details=details,
        )

    def reset(self) -> None:
        """Reset all sandbox state and logs for clean test and demo execution."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute("DELETE FROM blocked_ips;")
            conn.execute("DELETE FROM isolated_hosts;")
            conn.execute("DELETE FROM mfa_required_accounts;")
            conn.execute("DELETE FROM disabled_users;")
            conn.execute("DELETE FROM notifications;")
            conn.execute("DELETE FROM mitigation_actions;")
            conn.commit()
            logger.info("[SANDBOX_RESET] Sandbox state and action logs purged.")
