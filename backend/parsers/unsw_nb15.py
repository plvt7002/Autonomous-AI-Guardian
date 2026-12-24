"""Deterministic parser for UNSW-NB15 CSV datasets.

Supports both:
  1. Official training/testing CSVs with headers (id, dur, proto, service, state,
     spkts, dpkts, sbytes, dbytes, ..., attack_cat, label).
  2. Full 49-column raw UNSW-NB15 CSVs with srcip, dstip, sport, dsport, stime,
     ltime, attack_cat, Label.
"""

import csv
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from backend.parsers.base import (
    BaseLogParser,
    deterministic_event_id,
    normalize_str,
    parse_timestamp,
    safe_float,
    safe_int,
)
from backend.schemas.events import EventSeverity, NormalizedSecurityEvent, SourceType


_DEFAULT_ANCHOR = datetime(2015, 1, 22, 0, 0, 0, tzinfo=timezone.utc)

# UNSW-NB15 attack_cat -> (mitre_tactic, mitre_technique, severity)
_UNSW_ATTACK_MAP: Dict[str, Tuple[str, str, EventSeverity]] = {
    "fuzzers": ("Initial Access", "T1190", EventSeverity.HIGH),
    "analysis": ("Discovery", "T1046", EventSeverity.MEDIUM),
    "backdoor": ("Persistence", "T1053", EventSeverity.CRITICAL),
    "backdoors": ("Persistence", "T1053", EventSeverity.CRITICAL),
    "dos": ("Impact", "T1499", EventSeverity.HIGH),
    "exploits": ("Initial Access", "T1190", EventSeverity.CRITICAL),
    "generic": ("Execution", "T1059", EventSeverity.HIGH),
    "reconnaissance": ("Discovery", "T1046", EventSeverity.MEDIUM),
    "shellcode": ("Execution", "T1059", EventSeverity.CRITICAL),
    "worms": ("Lateral Movement", "T1210", EventSeverity.CRITICAL),
}


def _normalize_headers(row: Dict[str, Any]) -> Dict[str, Any]:
    return {k.strip().lower(): v for k, v in row.items() if k is not None}


class UNSWNB15Parser(BaseLogParser):
    """Deterministic parser converting UNSW-NB15 CSV rows into NormalizedSecurityEvent."""

    dataset_name = "unsw_nb15"

    def parse_record(
        self,
        record: Dict[str, Any],
        row_index: int = 0,
        anchor_time: Optional[datetime] = None,
    ) -> Optional[NormalizedSecurityEvent]:
        row = _normalize_headers(record)

        label_int = safe_int(row.get("label"))
        attack_cat = normalize_str(row.get("attack_cat"))
        cat_key = (attack_cat or "").strip().lower()
        is_attack = (label_int == 1) or (cat_key not in {"", "normal"})

        src_ip = normalize_str(row.get("srcip") or row.get("src_ip"))
        dst_ip = normalize_str(row.get("dstip") or row.get("dst_ip"))
        src_port = safe_int(row.get("sport") or row.get("src_port"))
        dst_port = safe_int(row.get("dsport") or row.get("dst_port"))
        proto = normalize_str(row.get("proto"))
        service = normalize_str(row.get("service"))
        state = normalize_str(row.get("state"))

        base_dt = anchor_time or _DEFAULT_ANCHOR
        fallback_dt = base_dt + timedelta(seconds=row_index)
        raw_ts = row.get("stime") or row.get("timestamp")
        timestamp = parse_timestamp(raw_ts, fallback=fallback_dt)

        is_dns = (service and service.lower() == "dns") or dst_port == 53
        source_type = SourceType.DNS if is_dns else SourceType.FIREWALL

        if not is_attack:
            raw_sig = "Normal"
            tactic, technique = None, None
            severity = EventSeverity.LOW
            action = "ALLOW"
        else:
            raw_sig = attack_cat or "Generic"
            if cat_key in _UNSW_ATTACK_MAP:
                tactic, technique, severity = _UNSW_ATTACK_MAP[cat_key]
            else:
                tactic, technique, severity = ("Initial Access", "T1190", EventSeverity.HIGH)
            action = "DENY" if severity == EventSeverity.CRITICAL else "ALERT"

        dur = safe_float(row.get("dur"))
        spkts = safe_int(row.get("spkts"))
        dpkts = safe_int(row.get("dpkts"))
        sbytes = safe_int(row.get("sbytes"))
        dbytes = safe_int(row.get("dbytes"))

        event_id = deterministic_event_id(
            self.dataset_name,
            row_index,
            [timestamp.isoformat(), src_ip, dst_ip, dst_port, proto, service, raw_sig],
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
            raw_signature=raw_sig,
            mitre_tactic=tactic,
            mitre_technique=technique,
            dataset=self.dataset_name,
            metadata={
                "src_port": src_port,
                "dst_port": dst_port,
                "proto": proto,
                "service": service,
                "state": state,
                "dur_s": dur,
                "spkts": spkts,
                "dpkts": dpkts,
                "sbytes": sbytes,
                "dbytes": dbytes,
                "is_attack": is_attack,
            },
        )

    def parse_file(
        self,
        file_path: Union[str, Path],
        limit: Optional[int] = None,
        skip_benign: bool = False,
    ) -> List[NormalizedSecurityEvent]:
        path = Path(file_path)
        events: List[NormalizedSecurityEvent] = []

        with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader):
                if limit is not None and len(events) >= limit:
                    break
                if skip_benign:
                    label_val = safe_int(row.get("label") or row.get("Label"))
                    cat_val = normalize_str(row.get("attack_cat"))
                    if (label_val == 0) and (not cat_val or cat_val.lower() == "normal"):
                        continue
                event = self.parse_record(row, row_index=idx, anchor_time=_DEFAULT_ANCHOR)
                if event is not None:
                    events.append(event)
        return events
