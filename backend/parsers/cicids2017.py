"""Deterministic parser for CIC-IDS2017 CSV datasets.

Supports both the standard 79-column CIC-IDS2017 CSV files (such as those in
data/raw/, which have whitespace-padded headers and omit IP addresses) and the
extended Flow-labeled CSV exports that include Source IP, Destination IP, and
Timestamp columns.
"""

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from backend.parsers.base import (
    BaseLogParser,
    deterministic_event_id,
    lookup_aegis_mitre,
    normalize_str,
    parse_timestamp,
    safe_float,
    safe_int,
)
from backend.schemas.events import EventSeverity, NormalizedSecurityEvent, SourceType


# Deterministic anchor dates inferred from official CIC-IDS2017 capture filenames
_FILE_ANCHOR_DATES: Dict[str, datetime] = {
    "monday": datetime(2017, 7, 3, 8, 55, 0, tzinfo=timezone.utc),
    "tuesday": datetime(2017, 7, 4, 8, 55, 0, tzinfo=timezone.utc),
    "wednesday": datetime(2017, 7, 5, 8, 55, 0, tzinfo=timezone.utc),
    "thursday-workinghours-morning": datetime(2017, 7, 6, 8, 55, 0, tzinfo=timezone.utc),
    "thursday-workinghours-afternoon": datetime(2017, 7, 6, 13, 55, 0, tzinfo=timezone.utc),
    "friday-workinghours-morning": datetime(2017, 7, 7, 8, 55, 0, tzinfo=timezone.utc),
    "friday-workinghours-afternoon-portscan": datetime(2017, 7, 7, 13, 55, 0, tzinfo=timezone.utc),
    "friday-workinghours-afternoon-ddos": datetime(2017, 7, 7, 15, 30, 0, tzinfo=timezone.utc),
}

_DEFAULT_ANCHOR = datetime(2017, 7, 7, 9, 0, 0, tzinfo=timezone.utc)

# Extra MITRE mappings for CIC-IDS2017 labels not covered by aegis.intelligence.attack_mapping
_EXTRA_MITRE: Dict[str, Tuple[str, str]] = {
    "infiltration": ("Lateral Movement", "T1021"),
    "heartbleed": ("Initial Access", "T1190"),
    "ftp-patator": ("Credential Access", "T1110"),
    "ssh-patator": ("Credential Access", "T1110"),
}

_SEVERITY_BY_LABEL: Dict[str, EventSeverity] = {
    "benign": EventSeverity.LOW,
    "portscan": EventSeverity.MEDIUM,
    "ftp-patator": EventSeverity.HIGH,
    "ssh-patator": EventSeverity.HIGH,
    "dos slowloris": EventSeverity.HIGH,
    "dos slowhttptest": EventSeverity.HIGH,
    "dos hulk": EventSeverity.HIGH,
    "dos goldeneye": EventSeverity.HIGH,
    "ddos": EventSeverity.CRITICAL,
    "bot": EventSeverity.HIGH,
    "infiltration": EventSeverity.CRITICAL,
    "heartbleed": EventSeverity.CRITICAL,
}


def _infer_anchor_time(file_path: Path) -> datetime:
    name = file_path.name.lower()
    for key, dt in _FILE_ANCHOR_DATES.items():
        if key in name:
            return dt
    return _DEFAULT_ANCHOR


def _normalize_headers(row: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize CIC-IDS2017 CSV headers by stripping spaces and lowercasing."""
    out: Dict[str, Any] = {}
    for key, val in row.items():
        if key is None:
            continue
        clean_key = key.strip().lower().replace("  ", " ")
        # Keep first occurrence for duplicate column names (e.g. 'Fwd Header Length')
        if clean_key not in out:
            out[clean_key] = val
    return out


def _map_cicids_mitre(label: str) -> Tuple[Optional[str], Optional[str]]:
    norm = label.strip().lower()
    if norm == "benign":
        return None, None
    # Replace unicode replacement/en-dash variants used in Web Attack labels
    norm_clean = norm.replace("\ufffd", "-").replace("\u2013", "-").replace(" ", "_")

    # First check explicit CIC-IDS2017 extensions
    for key, mapping in _EXTRA_MITRE.items():
        if key in norm:
            return mapping

    # Delegate to retained AEGIS MITRE engine
    tactic, technique = lookup_aegis_mitre(norm_clean)
    if tactic or technique:
        return tactic, technique

    if "web attack" in norm:
        return "Initial Access", "T1190"
    if "dos" in norm or "ddos" in norm:
        return "Impact", "T1498"
    return None, None


def _map_cicids_severity(label: str) -> EventSeverity:
    norm = label.strip().lower()
    if norm in _SEVERITY_BY_LABEL:
        return _SEVERITY_BY_LABEL[norm]
    if "web attack" in norm:
        return EventSeverity.HIGH
    if "dos" in norm or "ddos" in norm:
        return EventSeverity.HIGH
    if norm == "benign":
        return EventSeverity.LOW
    return EventSeverity.MEDIUM


class CICIDS2017Parser(BaseLogParser):
    """Deterministic parser converting CIC-IDS2017 flow CSV rows into NormalizedSecurityEvent."""

    dataset_name = "cicids2017"

    def parse_record(
        self,
        record: Dict[str, Any],
        row_index: int = 0,
        anchor_time: Optional[datetime] = None,
    ) -> Optional[NormalizedSecurityEvent]:
        row = _normalize_headers(record)

        label = normalize_str(row.get("label")) or "BENIGN"
        label_clean = label.replace("\ufffd", "-").replace("\u2013", "-")
        is_benign = label_clean.lower() == "benign"

        dst_port = safe_int(row.get("destination port") or row.get("dst port"))
        src_port = safe_int(row.get("source port") or row.get("src port"))
        src_ip = normalize_str(row.get("source ip") or row.get("src ip"))
        dst_ip = normalize_str(row.get("destination ip") or row.get("dst ip"))

        base_dt = anchor_time or _DEFAULT_ANCHOR
        fallback_dt = base_dt + timedelta(seconds=row_index)
        timestamp = parse_timestamp(row.get("timestamp"), fallback=fallback_dt)

        source_type = SourceType.DNS if dst_port == 53 else SourceType.FIREWALL
        tactic, technique = _map_cicids_mitre(label_clean)
        severity = _map_cicids_severity(label_clean)

        if is_benign:
            action = "ALLOW"
        elif label_clean.lower() in {"ddos", "infiltration", "heartbleed"}:
            action = "DENY"
        else:
            action = "ALERT"

        flow_duration = safe_float(row.get("flow duration"))
        fwd_packets = safe_int(row.get("total fwd packets"))
        bwd_packets = safe_int(row.get("total backward packets"))
        fwd_bytes = safe_float(row.get("total length of fwd packets"))
        bwd_bytes = safe_float(row.get("total length of bwd packets"))

        event_id = deterministic_event_id(
            self.dataset_name,
            row_index,
            [timestamp.isoformat(), src_ip, dst_ip, dst_port, label_clean, flow_duration],
        )

        return NormalizedSecurityEvent(
            event_id=event_id,
            timestamp=timestamp,
            source_type=source_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            host=dst_ip,
            user=None,
            process_name=None,
            action=action,
            severity=severity,
            raw_signature=label_clean,
            mitre_tactic=tactic,
            mitre_technique=technique,
            dataset=self.dataset_name,
            metadata={
                "src_port": src_port,
                "dst_port": dst_port,
                "flow_duration_us": flow_duration,
                "total_fwd_packets": fwd_packets,
                "total_backward_packets": bwd_packets,
                "total_fwd_bytes": fwd_bytes,
                "total_bwd_bytes": bwd_bytes,
                "protocol": normalize_str(row.get("protocol")),
                "is_attack": not is_benign,
            },
        )

    def parse_file(
        self,
        file_path: Union[str, Path],
        limit: Optional[int] = None,
        skip_benign: bool = False,
    ) -> List[NormalizedSecurityEvent]:
        path = Path(file_path)
        anchor = _infer_anchor_time(path)
        events: List[NormalizedSecurityEvent] = []

        # CIC-IDS2017 CSVs occasionally contain Latin-1 characters in Web Attack labels
        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader):
                if limit is not None and len(events) >= limit:
                    break
                label = normalize_str(row.get(" Label") or row.get("Label"))
                if skip_benign and label and label.upper() == "BENIGN":
                    continue
                event = self.parse_record(row, row_index=idx, anchor_time=anchor)
                if event is not None:
                    events.append(event)
        return events
