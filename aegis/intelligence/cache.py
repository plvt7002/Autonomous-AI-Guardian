"""SQLite-backed local Indicator of Compromise (IOC) Threat Intelligence Cache."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional

from aegis.config.logging import get_logger
from aegis.config.settings import get_settings
from aegis.intelligence.schemas import ThreatIntelResult, ThreatVerdict

logger = get_logger("intelligence.cache")


class SQLiteIOCCache:
    """Thread-safe SQLite persistent cache for Threat Intelligence IOC lookups."""

    _instance: Optional["SQLiteIOCCache"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: Optional[str] = None):
        settings = get_settings()
        self.db_path = db_path or settings.IOC_CACHE_DB_PATH
        self.ttl_seconds = settings.THREAT_INTEL_CACHE_TTL_SECONDS
        self._db_lock = threading.Lock()

        # Ensure parent directory exists
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @classmethod
    def get_instance(cls, db_path: Optional[str] = None) -> "SQLiteIOCCache":
        """Singleton accessor for IOC cache."""
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls(db_path=db_path)
            return cls._instance

    def _get_connection(self) -> sqlite3.Connection:
        """Create a new SQLite connection with autocommit / WAL mode."""
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Create database tables and indices if they do not exist."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ioc_cache (
                    ioc_value TEXT PRIMARY KEY,
                    ioc_type TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    source TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    threat_actors_json TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    pulse_count INTEGER,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    expires_at TEXT
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_ioc_type ON ioc_cache(ioc_type);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_expires_at ON ioc_cache(expires_at);")
            conn.commit()

    def store_ioc(self, result: ThreatIntelResult, ttl_seconds: Optional[int] = None) -> None:
        """Store or update a threat intelligence result in the SQLite cache."""
        ttl = ttl_seconds if ttl_seconds is not None else self.ttl_seconds
        now = datetime.now(timezone.utc)
        if ttl is not None:
            expires_at = (now + timedelta(seconds=ttl)).isoformat()
        else:
            expires_at = None

        with self._db_lock, self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO ioc_cache (
                    ioc_value, ioc_type, verdict, confidence, source,
                    evidence_json, threat_actors_json, tags_json, pulse_count,
                    first_seen, last_seen, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ioc_value) DO UPDATE SET
                    verdict=excluded.verdict,
                    confidence=excluded.confidence,
                    source=excluded.source,
                    evidence_json=excluded.evidence_json,
                    threat_actors_json=excluded.threat_actors_json,
                    tags_json=excluded.tags_json,
                    pulse_count=excluded.pulse_count,
                    last_seen=excluded.last_seen,
                    expires_at=excluded.expires_at
                """,
                (
                    result.ioc.strip().lower(),
                    result.ioc_type,
                    result.verdict.value if isinstance(result.verdict, ThreatVerdict) else str(result.verdict),
                    float(result.confidence),
                    result.source,
                    json.dumps(result.evidence),
                    json.dumps(result.threat_actors),
                    json.dumps(result.tags),
                    result.pulse_count,
                    result.checked_at.isoformat(),
                    now.isoformat(),
                    expires_at,
                ),
            )
            conn.commit()
            logger.debug(f"[CACHE_STORED] ioc={result.ioc} verdict={result.verdict} ttl={ttl}s")

    def lookup_ioc(self, ioc_value: str) -> Optional[ThreatIntelResult]:
        """Look up an IOC in the local cache. Returns None if not found or expired."""
        clean_ioc = ioc_value.strip().lower()
        now_str = datetime.now(timezone.utc).isoformat()

        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute(
                """
                SELECT * FROM ioc_cache
                WHERE ioc_value = ? AND (expires_at IS NULL OR expires_at > ?)
                """,
                (clean_ioc, now_str),
            )
            row = cursor.fetchone()
            if not row:
                return None

            try:
                evidence = json.loads(row["evidence_json"])
                threat_actors = json.loads(row["threat_actors_json"])
                tags = json.loads(row["tags_json"])
                checked_at = datetime.fromisoformat(row["last_seen"])
            except Exception:
                evidence = []
                threat_actors = []
                tags = []
                checked_at = datetime.now(timezone.utc)

            verdict_str = row["verdict"]
            try:
                verdict_enum = ThreatVerdict(verdict_str)
            except ValueError:
                verdict_enum = ThreatVerdict.UNKNOWN

            logger.debug(f"[CACHE_HIT] ioc={clean_ioc} verdict={verdict_enum} source={row['source']}")
            return ThreatIntelResult(
                ioc=row["ioc_value"],
                ioc_type=row["ioc_type"],
                verdict=verdict_enum,
                confidence=row["confidence"],
                source=f"{row['source']} (LOCAL_CACHE)",
                evidence=evidence,
                threat_actors=threat_actors,
                tags=tags,
                pulse_count=row["pulse_count"],
                checked_at=checked_at,
                cached=True,
            )

    def bulk_store(self, results: List[ThreatIntelResult], ttl_seconds: Optional[int] = None) -> None:
        """Store multiple threat intel results within a single transaction."""
        for res in results:
            self.store_ioc(res, ttl_seconds=ttl_seconds)

    def clear(self) -> None:
        """Clear all entries from the local cache."""
        with self._db_lock, self._get_connection() as conn:
            conn.execute("DELETE FROM ioc_cache;")
            conn.commit()

    def count(self) -> int:
        """Count total active records in the local cache."""
        with self._db_lock, self._get_connection() as conn:
            cursor = conn.execute("SELECT COUNT(*) FROM ioc_cache")
            return cursor.fetchone()[0]

    def seed_demo_intelligence(self) -> int:
        """Seed the local cache with deterministic synthetic intelligence for offline demonstrations.

        IMPORTANT:
        These indicators are explicitly tagged as 'DEMO / SYNTHETIC' and 'LOCAL_DEMO_INTELLIGENCE'.
        They are provided solely for offline testing and demonstration purposes.
        """
        demo_records = [
            ThreatIntelResult(
                ioc="198.51.100.25",
                ioc_type="ipv4",
                verdict=ThreatVerdict.MALICIOUS,
                confidence=0.92,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Observed in simulated multi-port scanning campaigns.",
                    "DEMO / SYNTHETIC: Automated probe activity detected across RFC 5737 testnet.",
                ],
                threat_actors=["DEMO_ACTOR_RECON_SHADOW"],
                tags=["portscan", "reconnaissance", "demo_threat"],
                pulse_count=14,
            ),
            ThreatIntelResult(
                ioc="203.0.113.50",
                ioc_type="ipv4",
                verdict=ThreatVerdict.MALICIOUS,
                confidence=0.92,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Observed in simulated multi-port scanning campaigns.",
                    "DEMO / SYNTHETIC: Automated probe activity detected across RFC 5737 testnet.",
                ],
                threat_actors=["DEMO_ACTOR_RECON_SHADOW"],
                tags=["portscan", "reconnaissance", "demo_threat"],
                pulse_count=14,
            ),
            ThreatIntelResult(
                ioc="198.51.100.77",
                ioc_type="ipv4",
                verdict=ThreatVerdict.MALICIOUS,
                confidence=0.88,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: High-volume volumetric flood source in synthetic benchmark.",
                    "DEMO / SYNTHETIC: Known anomalous protocol tunneling endpoint.",
                ],
                threat_actors=["DEMO_ACTOR_DARK_FLOOD"],
                tags=["dos", "ddos", "protocol_tunnel", "demo_threat"],
                pulse_count=9,
            ),
            ThreatIntelResult(
                ioc="198.51.100.23",
                ioc_type="ipv4",
                verdict=ThreatVerdict.SUSPICIOUS,
                confidence=0.75,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Periodic outbound HTTPS beaconing pattern detected in test lab.",
                ],
                threat_actors=["DEMO_ACTOR_COBALT_EMULATOR"],
                tags=["c2", "beaconing", "demo_threat"],
                pulse_count=4,
            ),
            ThreatIntelResult(
                ioc="192.0.2.10",
                ioc_type="ipv4",
                verdict=ThreatVerdict.MALICIOUS,
                confidence=0.95,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Repeated SSH and FTP brute force dictionary attack source.",
                ],
                threat_actors=["DEMO_ACTOR_PATATOR_SPRAY"],
                tags=["bruteforce", "credential_access", "demo_threat"],
                pulse_count=18,
            ),
            ThreatIntelResult(
                ioc="1.1.1.1",
                ioc_type="ipv4",
                verdict=ThreatVerdict.BENIGN,
                confidence=0.99,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Cloudflare Public DNS resolver (Known Benign Infrastructure).",
                ],
                tags=["public_dns", "benign_infrastructure"],
                pulse_count=0,
            ),
            ThreatIntelResult(
                ioc="8.8.8.8",
                ioc_type="ipv4",
                verdict=ThreatVerdict.BENIGN,
                confidence=0.99,
                source="LOCAL_DEMO_INTELLIGENCE",
                evidence=[
                    "DEMO / SYNTHETIC: Google Public DNS resolver (Known Benign Infrastructure).",
                ],
                tags=["public_dns", "benign_infrastructure"],
                pulse_count=0,
            ),
        ]

        self.bulk_store(demo_records, ttl_seconds=86400 * 30)  # 30 day TTL for demo records
        logger.info(f"[CACHE_SEEDED] Loaded {len(demo_records)} synthetic demo threat intel indicators.")
        return len(demo_records)
