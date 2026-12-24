"""Deterministic parser for Mordor (Security Datasets) Sysmon & Windows Auth JSON/JSONL.

Supports:
  - JSONL / NDJSON (one JSON event object per line, standard Mordor format)
  - JSON array of event objects
  - Wrapped dict formats like {"events": [...]} or {"value": [...]}
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from backend.parsers.base import (
    BaseLogParser,
    deterministic_event_id,
    normalize_str,
    parse_timestamp,
    safe_int,
)
from backend.schemas.events import EventSeverity, NormalizedSecurityEvent, SourceType


_DEFAULT_ANCHOR = datetime(2020, 8, 5, 10, 0, 0, tzinfo=timezone.utc)

# Windows Security Event IDs routed to source_type="auth"
_AUTH_EVENT_IDS = {4624, 4625, 4634, 4647, 4648, 4672, 4768, 4769, 4771, 4776}

# Windows / Sysmon Event ID -> (action, severity, mitre_tactic, mitre_technique, label)
_EVENT_ID_MAP: Dict[int, Tuple[str, EventSeverity, Optional[str], Optional[str], str]] = {
    # Sysmon
    1: ("PROCESS_CREATE", EventSeverity.MEDIUM, "Execution", "T1059", "Sysmon:1 Process Create"),
    3: ("CONNECT", EventSeverity.LOW, "Command and Control", "T1071", "Sysmon:3 Network Connection"),
    7: ("IMAGE_LOAD", EventSeverity.LOW, "Defense Evasion", "T1574", "Sysmon:7 Image Loaded"),
    8: ("CREATE_REMOTE_THREAD", EventSeverity.CRITICAL, "Defense Evasion", "T1055", "Sysmon:8 CreateRemoteThread"),
    10: ("PROCESS_ACCESS", EventSeverity.MEDIUM, "Defense Evasion", "T1055", "Sysmon:10 ProcessAccess"),
    11: ("FILE_CREATE", EventSeverity.LOW, "Command and Control", "T1105", "Sysmon:11 FileCreate"),
    12: ("REGISTRY_EVENT", EventSeverity.MEDIUM, "Defense Evasion", "T1112", "Sysmon:12 Registry Object Event"),
    13: ("REGISTRY_SET", EventSeverity.MEDIUM, "Defense Evasion", "T1112", "Sysmon:13 Registry Value Set"),
    22: ("DNS_QUERY", EventSeverity.LOW, "Command and Control", "T1071.004", "Sysmon:22 DNS Query"),
    # Windows Security / Auth
    4624: ("LOGON_SUCCESS", EventSeverity.LOW, "Lateral Movement", "T1078", "WinSecurity:4624 Successful Logon"),
    4625: ("LOGON_FAILED", EventSeverity.MEDIUM, "Credential Access", "T1110", "WinSecurity:4625 Failed Logon"),
    4648: ("EXPLICIT_CREDS", EventSeverity.HIGH, "Lateral Movement", "T1078", "WinSecurity:4648 Explicit Credentials Logon"),
    4672: ("SPECIAL_PRIVILEGES", EventSeverity.MEDIUM, "Privilege Escalation", "T1078.002", "WinSecurity:4672 Special Privileges Assigned"),
    4688: ("PROCESS_CREATE", EventSeverity.MEDIUM, "Execution", "T1059", "WinSecurity:4688 Process Creation"),
    4697: ("SERVICE_INSTALL", EventSeverity.HIGH, "Persistence", "T1543.003", "WinSecurity:4697 Service Installed"),
    4698: ("TASK_CREATE", EventSeverity.HIGH, "Persistence", "T1053.005", "WinSecurity:4698 Scheduled Task Created"),
    4768: ("KERBEROS_TGT", EventSeverity.LOW, "Credential Access", "T1558", "WinSecurity:4768 Kerberos TGT Request"),
    4769: ("KERBEROS_TGS", EventSeverity.HIGH, "Credential Access", "T1558", "WinSecurity:4769 Kerberos Service Ticket"),
    4771: ("KERBEROS_PREAUTH_FAIL", EventSeverity.MEDIUM, "Credential Access", "T1110.003", "WinSecurity:4771 Kerberos Pre-Auth Failed"),
    4776: ("NTLM_AUTH", EventSeverity.LOW, "Credential Access", "T1110", "WinSecurity:4776 NTLM Authentication"),
    5140: ("SHARE_ACCESS", EventSeverity.MEDIUM, "Lateral Movement", "T1021.002", "WinSecurity:5140 Network Share Accessed"),
    5145: ("SHARE_OBJECT_ACCESS", EventSeverity.MEDIUM, "Lateral Movement", "T1021.002", "WinSecurity:5145 Network Share Object Checked"),
}

# Process / command-line refinement rules for sharper MITRE mapping
_PROC_REFINEMENTS: List[Tuple[str, str, str, EventSeverity]] = [
    ("mimikatz", "Credential Access", "T1003.001", EventSeverity.CRITICAL),
    ("procdump", "Credential Access", "T1003.001", EventSeverity.CRITICAL),
    ("lsass.exe", "Credential Access", "T1003.001", EventSeverity.CRITICAL),
    ("psexec", "Lateral Movement", "T1570", EventSeverity.HIGH),
    ("wmic.exe", "Execution", "T1047", EventSeverity.HIGH),
    ("powershell", "Execution", "T1059.001", EventSeverity.HIGH),
    ("pwsh", "Execution", "T1059.001", EventSeverity.HIGH),
    ("cmd.exe", "Execution", "T1059.003", EventSeverity.MEDIUM),
    ("certutil", "Command and Control", "T1105", EventSeverity.HIGH),
    ("bitsadmin", "Command and Control", "T1197", EventSeverity.HIGH),
    ("whoami", "Discovery", "T1033", EventSeverity.MEDIUM),
    ("nltest", "Discovery", "T1482", EventSeverity.MEDIUM),
    ("net.exe", "Discovery", "T1087", EventSeverity.MEDIUM),
    ("rclone", "Exfiltration", "T1567", EventSeverity.CRITICAL),
    ("rundll32", "Defense Evasion", "T1218.011", EventSeverity.HIGH),
    ("reg.exe", "Discovery", "T1012", EventSeverity.MEDIUM),
    ("bloodhound", "Discovery", "T1087.002", EventSeverity.CRITICAL),
]


def _pick(rec: Dict[str, Any], *keys: str) -> Optional[str]:
    for k in keys:
        if k in rec:
            val = normalize_str(rec[k])
            if val is not None:
                return val
    # Case-insensitive fallback
    lower_map = {k.lower(): v for k, v in rec.items()}
    for k in keys:
        val = normalize_str(lower_map.get(k.lower()))
        if val is not None:
            return val
    return None


def _extract_process_name(raw_path: Optional[str]) -> Optional[str]:
    if not raw_path:
        return None
    # Keep executable basename for cleaner correlation across hosts
    return raw_path.replace("/", "\\").rsplit("\\", 1)[-1]


def _determine_source_type(event_id: Optional[int], channel: Optional[str]) -> SourceType:
    chan = (channel or "").lower()
    if event_id == 22 or "dns" in chan:
        return SourceType.DNS
    if event_id in _AUTH_EVENT_IDS:
        return SourceType.AUTH
    if event_id == 3 or "firewall" in chan:
        return SourceType.FIREWALL
    return SourceType.ENDPOINT


def _refine_mitre(
    event_id: Optional[int],
    process_name: Optional[str],
    command_line: Optional[str],
    target_image: Optional[str],
    query_name: Optional[str],
    base: Tuple[str, EventSeverity, Optional[str], Optional[str], str],
) -> Tuple[str, EventSeverity, Optional[str], Optional[str], str]:
    action, severity, tactic, technique, sig = base
    haystack = " ".join(
        p.lower() for p in (process_name, command_line, target_image) if p
    )

    # Sysmon 10 targeting lsass is classic credential dumping
    if event_id == 10 and target_image and "lsass.exe" in target_image.lower():
        return action, EventSeverity.CRITICAL, "Credential Access", "T1003.001", f"{sig} (LSASS)"

    # Apply process/command-line refinements for endpoint/process events
    if event_id in {1, 8, 10, 4688, None}:
        for token, r_tactic, r_tech, r_sev in _PROC_REFINEMENTS:
            if token in haystack:
                tactic, technique, severity = r_tactic, r_tech, r_sev
                break

    # Suspicious long DNS query hint (possible tunneling / exfiltration)
    if event_id == 22 and query_name and len(query_name) > 45:
        return action, EventSeverity.HIGH, "Exfiltration", "T1048.003", f"{sig} (High-Entropy/Long)"

    return action, severity, tactic, technique, sig


class MordorParser(BaseLogParser):
    """Deterministic parser for Mordor Sysmon and Windows Auth JSON/JSONL datasets."""

    dataset_name = "mordor"

    def parse_record(
        self,
        record: Dict[str, Any],
        row_index: int = 0,
        anchor_time: Optional[datetime] = None,
    ) -> Optional[NormalizedSecurityEvent]:
        if not isinstance(record, dict):
            return None

        event_id_int = safe_int(_pick(record, "EventID", "event_id", "eventid"))
        channel = _pick(record, "Channel", "channel", "Provider_Name", "provider")

        base_dt = anchor_time or _DEFAULT_ANCHOR
        fallback_dt = base_dt + timedelta(seconds=row_index)
        raw_ts = _pick(record, "@timestamp", "EventTime", "UtcTime", "TimeCreated", "timestamp")
        timestamp = parse_timestamp(raw_ts, fallback=fallback_dt)

        host = _pick(record, "Hostname", "Computer", "host", "WorkstationName")
        user = _pick(
            record,
            "TargetUserName",
            "User",
            "SubjectUserName",
            "AccountName",
            "user",
        )
        src_ip = _pick(record, "SourceIp", "IpAddress", "src_ip", "ClientAddress")
        dst_ip = _pick(record, "DestinationIp", "dst_ip", "DestAddress")
        raw_process = _pick(
            record,
            "Image",
            "NewProcessName",
            "SourceImage",
            "ProcessName",
            "process_name",
        )
        process_name = _extract_process_name(raw_process)
        command_line = _pick(record, "CommandLine", "ParentCommandLine", "command_line")
        target_image = _pick(record, "TargetImage", "target_image")
        query_name = _pick(record, "QueryName", "query_name", "Domain")

        source_type = _determine_source_type(event_id_int, channel)
        base_info = _EVENT_ID_MAP.get(
            event_id_int if event_id_int is not None else -1,
            ("EVENT", EventSeverity.LOW, None, None, f"Mordor:EventID-{event_id_int or 'unknown'}"),
        )
        action, severity, tactic, technique, sig = _refine_mitre(
            event_id=event_id_int,
            process_name=process_name,
            command_line=command_line,
            target_image=target_image,
            query_name=query_name,
            base=base_info,
        )

        # Kerberoasting indicator: RC4 ticket encryption (0x17) on Event ID 4769
        ticket_enc = _pick(record, "TicketEncryptionType")
        if event_id_int == 4769 and ticket_enc and ticket_enc.lower() == "0x17":
            severity = EventSeverity.CRITICAL
            tactic, technique = "Credential Access", "T1558.003"
            sig = "WinSecurity:4769 Kerberoasting (RC4 0x17)"

        # Logon type 3/10 (network / RDP) boosts visibility for lateral movement
        logon_type = safe_int(_pick(record, "LogonType"))
        if event_id_int == 4624 and logon_type in {3, 10}:
            severity = EventSeverity.MEDIUM
            if logon_type == 10:
                tactic, technique = "Lateral Movement", "T1021.001"
                sig = "WinSecurity:4624 RDP Logon"
            else:
                tactic, technique = "Lateral Movement", "T1021.002"
                sig = "WinSecurity:4624 Network Logon"

        ev_id = deterministic_event_id(
            self.dataset_name,
            row_index,
            [timestamp.isoformat(), host, event_id_int, user, src_ip, dst_ip, process_name, query_name],
        )

        return NormalizedSecurityEvent(
            event_id=ev_id,
            timestamp=timestamp,
            source_type=source_type,
            src_ip=src_ip,
            dst_ip=dst_ip,
            host=host,
            user=user,
            process_name=process_name,
            action=action,
            severity=severity,
            raw_signature=sig,
            mitre_tactic=tactic,
            mitre_technique=technique,
            dataset=self.dataset_name,
            metadata={
                "windows_event_id": event_id_int,
                "channel": channel,
                "command_line": command_line,
                "target_image": target_image,
                "query_name": query_name,
                "logon_type": logon_type,
                "ticket_encryption_type": ticket_enc,
                "dst_port": safe_int(_pick(record, "DestinationPort", "dst_port")),
                "src_port": safe_int(_pick(record, "SourcePort", "src_port")),
            },
        )

    def parse_file(
        self,
        file_path: Union[str, Path],
        limit: Optional[int] = None,
        skip_benign: bool = False,
    ) -> List[NormalizedSecurityEvent]:
        path = Path(file_path)
        raw_text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_text:
            return []

        records: List[Dict[str, Any]] = []
        if raw_text.startswith("["):
            parsed = json.loads(raw_text)
            if isinstance(parsed, list):
                records = [r for r in parsed if isinstance(r, dict)]
        else:
            # Try single JSON object first; fall back to JSONL/NDJSON
            try:
                parsed = json.loads(raw_text)
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("events"), list):
                        records = [r for r in parsed["events"] if isinstance(r, dict)]
                    elif isinstance(parsed.get("value"), list):
                        records = [r for r in parsed["value"] if isinstance(r, dict)]
                    else:
                        records = [parsed]
            except json.JSONDecodeError:
                for line in raw_text.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            records.append(obj)
                    except json.JSONDecodeError:
                        continue

        return self.parse_records(records, limit=limit, skip_benign=skip_benign, anchor_time=_DEFAULT_ANCHOR)
