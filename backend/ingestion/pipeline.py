"""Unified ingestion pipeline and in-memory store for NormalizedSecurityEvent."""

from collections import Counter
import json
from pathlib import Path
import threading
from typing import Dict, List, Optional, Union

from backend.parsers import (
    BaseLogParser,
    CICIDS2017Parser,
    MordorParser,
    UNSWNB15Parser,
)
from backend.schemas.events import (
    EventStats,
    IngestionResult,
    NormalizedSecurityEvent,
)


PARSER_REGISTRY: Dict[str, BaseLogParser] = {
    "cicids2017": CICIDS2017Parser(),
    "unsw_nb15": UNSWNB15Parser(),
    "mordor": MordorParser(),
}


class IngestionPipeline:
    """Thread-safe ingestion pipeline managing parser dispatch and normalized event storage."""

    _instance: Optional["IngestionPipeline"] = None
    _singleton_lock = threading.Lock()

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: List[NormalizedSecurityEvent] = []
        self._event_ids: set[str] = set()

    @classmethod
    def get_instance(cls) -> "IngestionPipeline":
        with cls._singleton_lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._event_ids.clear()

    def add_events(
        self,
        events: List[NormalizedSecurityEvent],
        deduplicate_ids: bool = True,
    ) -> int:
        added = 0
        with self._lock:
            for ev in events:
                if deduplicate_ids and ev.event_id in self._event_ids:
                    continue
                self._events.append(ev)
                self._event_ids.add(ev.event_id)
                added += 1
        return added

    def ingest_file(
        self,
        parser_name: str,
        file_path: Union[str, Path],
        limit: Optional[int] = None,
        skip_benign: bool = False,
        clear_existing: bool = False,
    ) -> IngestionResult:
        key = parser_name.strip().lower()
        parser = PARSER_REGISTRY.get(key)
        if parser is None:
            raise ValueError(
                f"Unknown parser '{parser_name}'. Supported: {sorted(PARSER_REGISTRY.keys())}"
            )

        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Input file not found: {path}")

        events = parser.parse_file(path, limit=limit, skip_benign=skip_benign)
        if clear_existing:
            self.clear()
        added = self.add_events(events)
        return self._build_result(dataset=parser.dataset_name, parser=key, events=events, added=added)

    def load_normalized_jsonl(
        self,
        file_path: Union[str, Path],
        clear_existing: bool = True,
        limit: Optional[int] = None,
    ) -> IngestionResult:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Replay dataset not found: {path}")

        events: List[NormalizedSecurityEvent] = []
        skipped = 0
        read_count = 0
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                read_count += 1
                if limit is not None and len(events) >= limit:
                    break
                try:
                    payload = json.loads(line)
                    events.append(NormalizedSecurityEvent.model_validate(payload))
                except Exception:
                    skipped += 1

        if clear_existing:
            self.clear()
        added = self.add_events(events)
        return self._build_result(
            dataset="multistage_replay",
            parser="normalized_jsonl",
            events=events,
            added=added,
            records_read=read_count,
            skipped_rows=skipped,
        )

    def list_events(
        self,
        source_type: Optional[str] = None,
        severity: Optional[str] = None,
        mitre_technique: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[NormalizedSecurityEvent]:
        with self._lock:
            items = list(self._events)

        if source_type:
            st = source_type.strip().lower()
            items = [e for e in items if str(e.source_type).lower() == st]
        if severity:
            sv = severity.strip().upper()
            items = [e for e in items if str(e.severity).upper() == sv]
        if mitre_technique:
            mt = mitre_technique.strip().upper()
            items = [e for e in items if (e.mitre_technique or "").upper() == mt]
        if host:
            h = host.strip().lower()
            items = [e for e in items if (e.host or "").lower() == h]
        if user:
            u = user.strip().lower()
            items = [e for e in items if (e.user or "").lower() == u]

        return items[offset : offset + limit]

    def get_stats(self) -> EventStats:
        with self._lock:
            items = list(self._events)

        if not items:
            return EventStats(total_events=0)

        by_source = Counter(str(e.source_type) for e in items)
        by_sev = Counter(str(e.severity) for e in items)
        by_tactic = Counter(e.mitre_tactic for e in items if e.mitre_tactic)
        by_dataset = Counter(e.dataset or "unknown" for e in items)
        timestamps = [e.timestamp for e in items]

        return EventStats(
            total_events=len(items),
            by_source_type=dict(by_source),
            by_severity=dict(by_sev),
            by_mitre_tactic=dict(by_tactic),
            by_dataset=dict(by_dataset),
            time_range_start=min(timestamps),
            time_range_end=max(timestamps),
        )

    @staticmethod
    def _build_result(
        dataset: str,
        parser: str,
        events: List[NormalizedSecurityEvent],
        added: int,
        records_read: Optional[int] = None,
        skipped_rows: int = 0,
    ) -> IngestionResult:
        by_source = Counter(str(e.source_type) for e in events)
        by_sev = Counter(str(e.severity) for e in events)
        by_tech = Counter(e.mitre_technique for e in events if e.mitre_technique)
        return IngestionResult(
            dataset=dataset,
            parser=parser,
            records_read=records_read if records_read is not None else len(events),
            events_ingested=added,
            skipped_rows=skipped_rows,
            by_source_type=dict(by_source),
            by_severity=dict(by_sev),
            by_mitre_technique=dict(by_tech),
            sample_events=events[:5],
        )
