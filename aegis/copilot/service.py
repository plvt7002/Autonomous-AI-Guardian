"""Copilot Orchestration Service with SQLite-backed report caching and lifecycle management."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.copilot.context import build_incident_context
from aegis.copilot.prompt import build_copilot_prompt
from aegis.copilot.providers import (
    BaseLLMProvider,
    HttpLLMProvider,
    MockLLMProvider,
    OfflineTemplateProvider,
)
from aegis.copilot.schemas import CopilotStatus, IncidentContext, IncidentReport
from aegis.schemas.alert import Alert

logger = get_logger("copilot.service")


class CopilotService:
    """Core service for AI analyst copilot investigation and report generation."""

    _instance: Optional["CopilotService"] = None
    _lock = threading.Lock()

    def __init__(
        self,
        provider: Optional[BaseLLMProvider] = None,
        db_path: Optional[str] = None,
    ):
        settings = get_settings()
        self.db_path = db_path or settings.COPILOT_CACHE_DB_PATH
        self._db_lock = threading.Lock()

        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

        # Initialize Provider
        if provider:
            self.provider = provider
        elif settings.COPILOT_ENABLED and settings.COPILOT_PROVIDER == "openai":
            self.provider = HttpLLMProvider()
        elif settings.COPILOT_PROVIDER == "mock_llm":
            self.provider = MockLLMProvider()
        else:
            self.provider = OfflineTemplateProvider()

    @classmethod
    def get_instance(cls, db_path: Optional[str] = None) -> "CopilotService":
        """Singleton accessor for CopilotService."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls(db_path=db_path)
            return cls._instance

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Initialize SQLite cache table for copilot reports."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS copilot_reports (
                    alert_id TEXT PRIMARY KEY,
                    context_hash TEXT NOT NULL,
                    report_id TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    generated_at TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_copilot_hash ON copilot_reports(alert_id, context_hash);")
            conn.commit()

    def generate_report(
        self,
        alert: Alert,
        force_refresh: bool = False,
    ) -> IncidentReport:
        """Generate an evidence-bounded investigation report for an Alert, utilizing cached results if unchanged."""
        # 1. Extract ground-truth IncidentContext
        context = build_incident_context(alert)

        # 2. Check Cache
        if not force_refresh:
            cached_report = self._get_cached_report(alert.id, context.context_hash)
            if cached_report:
                logger.debug(f"[COPILOT_CACHE_HIT] Serving cached report for alert_id={alert.id}")
                return cached_report

        # 3. Construct Prompt with Security Boundaries
        prompt = build_copilot_prompt(context)

        # 4. Generate Report via Active Provider
        logger.info(f"[COPILOT_GENERATE] Generating report for alert_id={alert.id} using {self.provider.provider_name}")
        report = self.provider.generate_report(context, prompt)

        # 5. Persist to Cache
        self._save_report(report, context.context_hash)
        return report

    def _get_cached_report(self, alert_id: str, context_hash: str) -> Optional[IncidentReport]:
        """Retrieve cached report if context hash matches (ensures automatic invalidation on alert updates)."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT report_json FROM copilot_reports WHERE alert_id = ? AND context_hash = ?",
                (alert_id.strip(), context_hash.strip()),
            )
            row = cursor.fetchone()
            if not row:
                return None
            try:
                data = json.loads(row["report_json"])
                return IncidentReport.model_validate(data)
            except Exception as e:
                logger.warning(f"[COPILOT_CACHE_DECODE_ERR] Failed to decode cached report for {alert_id}: {e}")
                return None

    def _save_report(self, report: IncidentReport, context_hash: str) -> None:
        """Save generated report in SQLite store."""
        now = datetime.now(timezone.utc).isoformat()
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO copilot_reports (alert_id, context_hash, report_id, report_json, provider, generated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    context_hash=excluded.context_hash,
                    report_id=excluded.report_id,
                    report_json=excluded.report_json,
                    provider=excluded.provider,
                    generated_at=excluded.generated_at
                """,
                (
                    report.alert_id,
                    context_hash,
                    report.report_id,
                    report.model_dump_json(),
                    report.provider,
                    now,
                ),
            )
            conn.commit()

    def invalidate_report(self, alert_id: str) -> bool:
        """Purge cached report for an alert."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("DELETE FROM copilot_reports WHERE alert_id = ?", (alert_id.strip(),))
            conn.commit()
            return cursor.rowcount > 0

    def get_cached_reports_count(self) -> int:
        """Return total number of cached reports in SQLite store."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT COUNT(*) FROM copilot_reports")
            row = cursor.fetchone()
            return int(row[0]) if row else 0

    def get_status(self) -> CopilotStatus:
        """Retrieve operational status without exposing secrets or API keys."""
        settings = get_settings()
        api_key_configured = bool(settings.COPILOT_API_KEY and settings.COPILOT_API_KEY.strip())
        cache_count = self.get_cached_reports_count()

        return CopilotStatus(
            enabled=settings.COPILOT_ENABLED,
            active_provider=self.provider.provider_name,
            model=settings.COPILOT_MODEL if settings.COPILOT_ENABLED else None,
            api_key_configured=api_key_configured,
            cached_reports_count=cache_count,
            timeout_seconds=settings.COPILOT_TIMEOUT_SECONDS,
            mode="advisory_analyst_assistance",
        )

    def reset_cache(self) -> None:
        """Purge all cached reports for test/demo isolation."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute("DELETE FROM copilot_reports;")
            conn.commit()
            logger.info("[COPILOT_CACHE_RESET] Report cache purged.")
