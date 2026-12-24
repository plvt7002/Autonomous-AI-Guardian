"""Shared base class and deterministic utilities for multi-source log parsers."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union

from aegis.intelligence.attack_mapping import map_attack_to_mitre
from backend.schemas.events import NormalizedSecurityEvent


_EMPTY_TOKENS = {"", "-", "--", "none", "null", "n/a", "na", "nan"}


def normalize_str(value: Any) -> Optional[str]:
    """Strip whitespace and convert empty/sentinel tokens to None."""
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in _EMPTY_TOKENS:
        return None
    return text


def safe_int(value: Any) -> Optional[int]:
    """Parse an integer safely, returning None on invalid input."""
    text = normalize_str(value)
    if text is None:
        return None
    try:
        return int(float(text))
    except (ValueError, TypeError):
        return None


def safe_float(value: Any) -> Optional[float]:
    """Parse a float safely, returning None on invalid/infinite input."""
    text = normalize_str(value)
    if text is None:
        return None
    try:
        num = float(text)
        if num != num or num in (float("inf"), float("-inf")):
            return None
        return num
    except (ValueError, TypeError):
        return None


def deterministic_event_id(dataset: str, row_index: int, signature_parts: Sequence[Any]) -> str:
    """Build a stable, reproducible event ID from dataset name, row index, and canonical fields."""
    canonical = "|".join([dataset, str(row_index)] + ["" if p is None else str(p).strip() for p in signature_parts])
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"evt-{dataset}-{digest}"


def parse_timestamp(value: Any, fallback: datetime) -> datetime:
    """Parse heterogeneous timestamp formats into timezone-aware UTC datetime."""
    if value is None:
        return fallback
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts > 1e12:  # epoch milliseconds
            ts /= 1000.0
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return fallback

    text = normalize_str(value)
    if text is None:
        return fallback

    # Numeric epoch string
    if text.replace(".", "", 1).isdigit():
        return parse_timestamp(float(text), fallback)

    # ISO-8601
    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass

    # Common dataset date/time formats (CIC-IDS2017, syslog, etc.)
    for fmt in (
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue

    return fallback


def lookup_aegis_mitre(label: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Delegate MITRE ATT&CK lookup to the retained aegis.intelligence.attack_mapping engine."""
    if not label:
        return None, None
    mappings = map_attack_to_mitre(attack_type=label)
    if mappings:
        best = mappings[0]
        return best.tactic_name, best.technique_id
    return None, None


class BaseLogParser(ABC):
    """Abstract base interface for deterministic log parsers."""

    dataset_name: str = "generic"

    @abstractmethod
    def parse_file(
        self,
        file_path: Union[str, Path],
        limit: Optional[int] = None,
        skip_benign: bool = False,
    ) -> List[NormalizedSecurityEvent]:
        """Parse a log file from disk into NormalizedSecurityEvent objects."""

    @abstractmethod
    def parse_record(
        self,
        record: Dict[str, Any],
        row_index: int = 0,
        anchor_time: Optional[datetime] = None,
    ) -> Optional[NormalizedSecurityEvent]:
        """Parse a single raw dictionary record into a NormalizedSecurityEvent."""

    def parse_records(
        self,
        records: Iterable[Dict[str, Any]],
        limit: Optional[int] = None,
        skip_benign: bool = False,
        anchor_time: Optional[datetime] = None,
    ) -> List[NormalizedSecurityEvent]:
        """Parse an iterable of raw records deterministically."""
        events: List[NormalizedSecurityEvent] = []
        for idx, rec in enumerate(records):
            if limit is not None and len(events) >= limit:
                break
            event = self.parse_record(rec, row_index=idx, anchor_time=anchor_time)
            if event is None:
                continue
            if skip_benign and event.raw_signature.upper() in {"BENIGN", "NORMAL"}:
                continue
            events.append(event)
        return events
