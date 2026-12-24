"""Shared deterministic loaders for real public SOC benchmark datasets.

Reused by both ``backend/routes/correlation.py`` and ``evaluate.py`` so API
presets and CLI benchmarks run on the exact same honest dataset slices with
no hardcoded mock rows or synthetic fallbacks.
"""

from __future__ import annotations

from collections import Counter
import csv
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from backend.parsers.cicids2017 import CICIDS2017Parser, _infer_anchor_time
from backend.parsers.mordor import MordorParser
from backend.parsers.unsw_nb15 import UNSWNB15Parser
from backend.schemas.events import NormalizedSecurityEvent


# Ordered chronologically across the official CIC-IDS2017 capture week so
# balanced multi-attack slices preserve realistic multi-stage ordering.
_CICIDS_FILES_ORDER: Tuple[str, ...] = (
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
)


def find_unsw_csv(raw_dir: Path) -> Optional[Path]:
    """Locate a real UNSW-NB15 CSV file under ``raw_dir``."""
    candidates = sorted(raw_dir.glob("*UNSW*.csv")) + sorted(raw_dir.glob("*unsw*.csv"))
    return candidates[0] if candidates else None


def find_mordor_json(raw_dir: Path) -> Optional[Path]:
    """Locate a real OTRF Mordor JSON/JSONL file under ``raw_dir``."""
    candidates = (
        sorted(raw_dir.glob("*mordor*.json"))
        + sorted(raw_dir.glob("*mordor*.jsonl"))
        + sorted(raw_dir.glob("*Mordor*.json"))
        + sorted(raw_dir.glob("*Mordor*.jsonl"))
    )
    return candidates[0] if candidates else None


def load_cicids2017_balanced_slice(
    raw_dir: Path,
    benign_limit: int = 2000,
    per_attack_limit: int = 150,
    overall_limit: Optional[int] = None,
) -> Tuple[List[NormalizedSecurityEvent], str]:
    """Build a deterministic balanced multi-attack slice from real CIC-IDS2017 CSVs."""
    parser = CICIDS2017Parser()
    events: List[NormalizedSecurityEvent] = []
    class_counts: Counter = Counter()
    row_counter = 0

    available = [raw_dir / name for name in _CICIDS_FILES_ORDER if (raw_dir / name).exists()]
    if not available:
        available = sorted(raw_dir.glob("*.pcap_ISCX.csv"))
    if not available:
        raise FileNotFoundError(f"No CIC-IDS2017 CSV files found under {raw_dir}")

    # Distribute benign quota across capture files so every file contributes background noise
    per_file_benign = max(1, benign_limit // len(available))
    sources_used: List[str] = []

    for csv_path in available:
        anchor = _infer_anchor_time(csv_path)
        file_benign = 0
        file_added = 0
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row_idx, row in enumerate(reader):
                raw_label = (row.get(" Label") or row.get("Label") or "BENIGN").strip()
                label_clean = raw_label.replace("\ufffd", "-").replace("\u2013", "-")
                is_benign = label_clean.upper() == "BENIGN"

                if is_benign:
                    if file_benign >= per_file_benign or class_counts["BENIGN"] >= benign_limit:
                        continue
                else:
                    if class_counts[label_clean] >= per_attack_limit:
                        continue

                ev = parser.parse_record(row, row_index=row_counter, anchor_time=anchor)
                row_counter += 1
                if ev is None:
                    continue
                events.append(ev)
                class_counts[label_clean if not is_benign else "BENIGN"] += 1
                file_added += 1
                if is_benign:
                    file_benign += 1

                if overall_limit is not None and len(events) >= overall_limit:
                    sources_used.append(csv_path.name)
                    return events, f"CIC-IDS2017 Balanced Slice ({len(sources_used)} CSVs)"

        if file_added > 0:
            sources_used.append(csv_path.name)

    return events, f"CIC-IDS2017 Balanced Multi-Attack Slice ({len(sources_used)} CSVs)"


def load_unsw_nb15_balanced_slice(
    raw_dir: Path,
    normal_limit: int = 2000,
    per_attack_limit: int = 150,
    overall_limit: Optional[int] = None,
) -> Tuple[List[NormalizedSecurityEvent], str]:
    """Build a deterministic balanced multi-attack slice from a real UNSW-NB15 CSV."""
    csv_path = find_unsw_csv(raw_dir)
    if csv_path is None:
        raise FileNotFoundError(
            f"No real UNSW-NB15 CSV found under {raw_dir}. "
            "Place UNSW_NB15_testing-set.csv (or raw UNSW-NB15 CSV) in data/raw/."
        )

    parser = UNSWNB15Parser()
    events: List[NormalizedSecurityEvent] = []
    class_counts: Counter = Counter()
    row_counter = 0

    with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            cat = (row.get("attack_cat") or "").strip()
            lbl = str(row.get("label") or row.get("Label") or "0").strip()
            is_normal = (lbl == "0") and (not cat or cat.lower() == "normal")
            key = "Normal" if is_normal else (cat or "Generic")

            if is_normal:
                if class_counts["Normal"] >= normal_limit:
                    continue
            else:
                if class_counts[key] >= per_attack_limit:
                    continue

            ev = parser.parse_record(row, row_index=row_counter)
            row_counter += 1
            if ev is None:
                continue
            events.append(ev)
            class_counts[key] += 1

            if overall_limit is not None and len(events) >= overall_limit:
                break

    return events, f"UNSW-NB15 Real CSV ({csv_path.name})"


def load_mordor_real_dataset(
    raw_dir: Path,
    limit: Optional[int] = None,
) -> Tuple[List[NormalizedSecurityEvent], str]:
    """Load a real OTRF Mordor (Security Datasets) JSON/JSONL capture from ``raw_dir``."""
    mordor_path = find_mordor_json(raw_dir)
    if mordor_path is None:
        raise FileNotFoundError(
            f"No real Mordor JSON/JSONL file found under {raw_dir}."
        )
    parser = MordorParser()
    events = parser.parse_file(mordor_path, limit=limit)
    return events, f"OTRF Mordor Real Capture ({mordor_path.name})"
