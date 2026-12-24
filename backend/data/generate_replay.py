"""Deterministic generator for a realistic 5,000+ alert multi-stage attack replay dataset.

Combines all four telemetry sources (firewall, auth, dns, endpoint) into:
  1. data/replay/multistage_attack_burst.jsonl       — normalized event stream
  2. data/replay/multistage_attack_ground_truth.json — stage & entity ground truth
"""

from collections import Counter
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from typing import Any, Dict, List, Optional, Tuple

from backend.config import PROJECT_ROOT
from backend.parsers.base import deterministic_event_id
from backend.schemas.events import EventSeverity, NormalizedSecurityEvent, SourceType


BASE_TIME = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
CAMPAIGN_ID = "CAMP-APT-01"

# Enterprise topology
ATTACKER_IP = "185.220.101.42"
EXFIL_IP = "91.214.124.77"
INTERNAL_SCANNER_IP = "10.10.99.5"
C2_DOMAIN = "c2-sync.darkrelay.example"
EXFIL_DOMAIN = "exfil.darkrelay.example"

HOSTS: List[Tuple[str, str]] = [
    ("web-dmz-01", "10.10.1.10"),
    ("app-srv-02", "10.10.2.25"),
    ("db-srv-01", "10.10.2.40"),
    ("dc-01", "10.10.3.5"),
    ("wks-fin-11", "10.10.10.11"),
    ("wks-fin-12", "10.10.10.12"),
    ("wks-eng-04", "10.10.11.4"),
    ("wks-eng-07", "10.10.11.7"),
    ("wks-hr-02", "10.10.12.2"),
    ("jump-01", "10.10.1.50"),
]

NORMAL_USERS = ["alice", "bob", "carol", "david", "eve", "frank", "grace", "heidi"]
NORMAL_PROCESSES = [
    "chrome.exe",
    "svchost.exe",
    "explorer.exe",
    "code.exe",
    "outlook.exe",
    "teams.exe",
    "updater.exe",
    "conhost.exe",
]
BENIGN_DOMAINS = [
    "login.microsoftonline.com",
    "api.github.com",
    "cdn.cloudflare.net",
    "update.microsoft.com",
    "slack.com",
    "fonts.googleapis.com",
    "s3.amazonaws.com",
    "corp.internal",
]
EXTERNAL_NOISE_IPS = [
    "52.96.165.10",
    "140.82.112.4",
    "104.16.132.229",
    "172.217.16.14",
    "34.117.59.81",
    "198.51.100.17",
    "203.0.113.88",
]


def _make_event(
    idx: int,
    ts: datetime,
    source_type: SourceType,
    action: str,
    severity: EventSeverity,
    raw_signature: str,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    host: Optional[str] = None,
    user: Optional[str] = None,
    process_name: Optional[str] = None,
    mitre_tactic: Optional[str] = None,
    mitre_technique: Optional[str] = None,
    stage: Optional[str] = None,
    extra_meta: Optional[Dict[str, Any]] = None,
) -> NormalizedSecurityEvent:
    eid = deterministic_event_id(
        "replay",
        idx,
        [ts.isoformat(), source_type.value, src_ip, dst_ip, host, user, raw_signature],
    )
    meta: Dict[str, Any] = dict(extra_meta or {})
    if stage is not None:
        meta["is_campaign"] = True
        meta["campaign_id"] = CAMPAIGN_ID
        meta["ground_truth_stage"] = stage
    else:
        meta["is_campaign"] = False
    return NormalizedSecurityEvent(
        event_id=eid,
        timestamp=ts,
        source_type=source_type,
        src_ip=src_ip,
        dst_ip=dst_ip,
        host=host,
        user=user,
        process_name=process_name,
        action=action,
        severity=severity,
        raw_signature=raw_signature,
        mitre_tactic=mitre_tactic,
        mitre_technique=mitre_technique,
        dataset="multistage_replay",
        metadata=meta,
    )


def _build_campaign_events(rng: random.Random, start_idx: int) -> Tuple[List[NormalizedSecurityEvent], List[Dict[str, Any]]]:
    """Construct the embedded 7-stage APT kill chain spanning firewall, auth, dns, and endpoint."""
    events: List[NormalizedSecurityEvent] = []
    stage_summary: List[Dict[str, Any]] = []
    idx = start_idx

    def emit(stage_name: str, offset_s: int, **kwargs: Any) -> None:
        nonlocal idx
        ts = BASE_TIME + timedelta(seconds=offset_s)
        ev = _make_event(idx=idx, ts=ts, stage=stage_name, **kwargs)
        events.append(ev)
        idx += 1

    # Stage 1: Reconnaissance / Discovery (08:05 - 08:12)
    s1_start = idx
    for i in range(18):
        port = [22, 80, 443, 445, 3389, 8080, 8443, 1433, 3306, 21, 25, 53, 135, 139, 5985, 5986, 6379, 9200][i]
        emit(
            "1_discovery",
            300 + i * 12,
            source_type=SourceType.FIREWALL,
            src_ip=ATTACKER_IP,
            dst_ip="10.10.1.10",
            host="web-dmz-01",
            action="ALERT",
            severity=EventSeverity.MEDIUM,
            raw_signature="PortScan",
            mitre_tactic="Discovery",
            mitre_technique="T1046",
            extra_meta={"dst_port": port},
        )
    for i in range(6):
        emit(
            "1_discovery",
            520 + i * 15,
            source_type=SourceType.DNS,
            src_ip="185.220.101.42",
            dst_ip="10.10.3.5",
            host="dc-01",
            action="DNS_QUERY",
            severity=EventSeverity.MEDIUM,
            raw_signature="External DNS Zone Recon",
            mitre_tactic="Discovery",
            mitre_technique="T1046",
            extra_meta={"query_name": f"srv-{i}.corp.example"},
        )
    stage_summary.append({"stage": "1_discovery", "tactic": "Discovery", "techniques": ["T1046"], "count": idx - s1_start})

    # Stage 2: Initial Access & Web Shell Execution (08:15 - 08:19)
    s2_start = idx
    for i in range(6):
        emit(
            "2_initial_access",
            900 + i * 25,
            source_type=SourceType.FIREWALL,
            src_ip=ATTACKER_IP,
            dst_ip="10.10.1.10",
            host="web-dmz-01",
            action="ALERT",
            severity=EventSeverity.CRITICAL if i >= 4 else EventSeverity.HIGH,
            raw_signature="Web Attack - Sql Injection" if i < 3 else "Web Attack - RCE Attempt",
            mitre_tactic="Initial Access",
            mitre_technique="T1190",
            extra_meta={"dst_port": 443},
        )
    emit(
        "2_initial_access",
        1060,
        source_type=SourceType.ENDPOINT,
        src_ip=ATTACKER_IP,
        dst_ip="10.10.1.10",
        host="web-dmz-01",
        user="iis_apppool",
        process_name="powershell.exe",
        action="PROCESS_CREATE",
        severity=EventSeverity.CRITICAL,
        raw_signature="Sysmon:1 w3wp.exe spawned powershell.exe -enc",
        mitre_tactic="Execution",
        mitre_technique="T1059.001",
        extra_meta={"parent_process": "w3wp.exe", "windows_event_id": 1},
    )
    emit(
        "2_initial_access",
        1095,
        source_type=SourceType.ENDPOINT,
        src_ip="10.10.1.10",
        dst_ip=ATTACKER_IP,
        host="web-dmz-01",
        user="iis_apppool",
        process_name="certutil.exe",
        action="PROCESS_CREATE",
        severity=EventSeverity.HIGH,
        raw_signature="Sysmon:1 certutil.exe URLCache download",
        mitre_tactic="Command and Control",
        mitre_technique="T1105",
        extra_meta={"windows_event_id": 1},
    )
    stage_summary.append(
        {"stage": "2_initial_access", "tactic": "Initial Access", "techniques": ["T1190", "T1059.001", "T1105"], "count": idx - s2_start}
    )

    # Stage 3: Command & Control Beaconing (08:22 - 08:35)
    s3_start = idx
    for i in range(14):
        emit(
            "3_command_and_control",
            1320 + i * 50,
            source_type=SourceType.DNS,
            src_ip="10.10.1.10",
            dst_ip="10.10.3.5",
            host="web-dmz-01",
            user="iis_apppool",
            process_name="powershell.exe",
            action="DNS_QUERY",
            severity=EventSeverity.HIGH,
            raw_signature="Sysmon:22 C2 Beacon DNS Query",
            mitre_tactic="Command and Control",
            mitre_technique="T1071.004",
            extra_meta={"query_name": C2_DOMAIN, "windows_event_id": 22},
        )
        emit(
            "3_command_and_control",
            1325 + i * 50,
            source_type=SourceType.FIREWALL,
            src_ip="10.10.1.10",
            dst_ip=ATTACKER_IP,
            host="web-dmz-01",
            action="ALLOW",
            severity=EventSeverity.HIGH,
            raw_signature="Bot C2 Beaconing",
            mitre_tactic="Command and Control",
            mitre_technique="T1071.001",
            extra_meta={"dst_port": 443},
        )
    stage_summary.append(
        {"stage": "3_command_and_control", "tactic": "Command and Control", "techniques": ["T1071.004", "T1071.001"], "count": idx - s3_start}
    )

    # Stage 4: Credential Access (08:40 - 08:52)
    s4_start = idx
    for i in range(20):
        emit(
            "4_credential_access",
            2400 + i * 18,
            source_type=SourceType.AUTH,
            src_ip="10.10.1.10",
            dst_ip="10.10.3.5",
            host="dc-01",
            user="svc_sql",
            action="LOGON_FAILED",
            severity=EventSeverity.HIGH,
            raw_signature="WinSecurity:4625 Password Spray / Brute Force",
            mitre_tactic="Credential Access",
            mitre_technique="T1110",
            extra_meta={"windows_event_id": 4625, "logon_type": 3},
        )
    for i in range(4):
        emit(
            "4_credential_access",
            2800 + i * 40,
            source_type=SourceType.AUTH,
            src_ip="10.10.1.10",
            dst_ip="10.10.3.5",
            host="dc-01",
            user="svc_sql",
            action="KERBEROS_TGS",
            severity=EventSeverity.CRITICAL,
            raw_signature="WinSecurity:4769 Kerberoasting (RC4 0x17)",
            mitre_tactic="Credential Access",
            mitre_technique="T1558.003",
            extra_meta={"windows_event_id": 4769, "ticket_encryption_type": "0x17"},
        )
    for i in range(3):
        emit(
            "4_credential_access",
            2980 + i * 35,
            source_type=SourceType.ENDPOINT,
            src_ip="10.10.1.10",
            dst_ip="10.10.1.10",
            host="web-dmz-01",
            user="svc_sql",
            process_name="procdump.exe",
            action="PROCESS_ACCESS",
            severity=EventSeverity.CRITICAL,
            raw_signature="Sysmon:10 ProcessAccess (LSASS)",
            mitre_tactic="Credential Access",
            mitre_technique="T1003.001",
            extra_meta={"target_image": "C:\\Windows\\System32\\lsass.exe", "windows_event_id": 10},
        )
    stage_summary.append(
        {"stage": "4_credential_access", "tactic": "Credential Access", "techniques": ["T1110", "T1558.003", "T1003.001"], "count": idx - s4_start}
    )

    # Stage 5: Lateral Movement (09:00 - 09:20)
    s5_start = idx
    hops = [
        ("10.10.1.10", "10.10.2.25", "app-srv-02", "svc_sql", 3600),
        ("10.10.2.25", "10.10.2.40", "db-srv-01", "svc_sql", 4020),
        ("10.10.2.25", "10.10.3.5", "dc-01", "domain_admin_backup", 4380),
    ]
    for src, dst, host, usr, base_off in hops:
        emit(
            "5_lateral_movement",
            base_off,
            source_type=SourceType.FIREWALL,
            src_ip=src,
            dst_ip=dst,
            host=host,
            action="ALLOW",
            severity=EventSeverity.HIGH,
            raw_signature="East-West SMB Lateral Probe",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1021.002",
            extra_meta={"dst_port": 445},
        )
        emit(
            "5_lateral_movement",
            base_off + 15,
            source_type=SourceType.AUTH,
            src_ip=src,
            dst_ip=dst,
            host=host,
            user=usr,
            action="LOGON_SUCCESS",
            severity=EventSeverity.HIGH,
            raw_signature="WinSecurity:4624 Network Logon",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1021.002",
            extra_meta={"windows_event_id": 4624, "logon_type": 3},
        )
        emit(
            "5_lateral_movement",
            base_off + 30,
            source_type=SourceType.AUTH,
            src_ip=src,
            dst_ip=dst,
            host=host,
            user=usr,
            action="EXPLICIT_CREDS",
            severity=EventSeverity.CRITICAL,
            raw_signature="WinSecurity:4648 Explicit Credentials Logon",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1078",
            extra_meta={"windows_event_id": 4648},
        )
        emit(
            "5_lateral_movement",
            base_off + 50,
            source_type=SourceType.ENDPOINT,
            src_ip=src,
            dst_ip=dst,
            host=host,
            user=usr,
            process_name="psexec.exe" if host != "db-srv-01" else "wmic.exe",
            action="PROCESS_CREATE",
            severity=EventSeverity.CRITICAL,
            raw_signature="Sysmon:1 Remote Execution Tool",
            mitre_tactic="Lateral Movement",
            mitre_technique="T1570" if host != "db-srv-01" else "T1047",
            extra_meta={"windows_event_id": 1},
        )
    stage_summary.append(
        {"stage": "5_lateral_movement", "tactic": "Lateral Movement", "techniques": ["T1021.002", "T1078", "T1570", "T1047"], "count": idx - s5_start}
    )

    # Stage 6: Persistence & Internal Discovery (09:22 - 09:38)
    s6_start = idx
    for offset, host, ip, usr, proc, sig, tactic, tech, sev in [
        (4920, "app-srv-02", "10.10.2.25", "svc_sql", "schtasks.exe", "WinSecurity:4698 Scheduled Task Created", "Persistence", "T1053.005", EventSeverity.HIGH),
        (5010, "app-srv-02", "10.10.2.25", "svc_sql", "whoami.exe", "Sysmon:1 Account Discovery", "Discovery", "T1033", EventSeverity.MEDIUM),
        (5100, "dc-01", "10.10.3.5", "domain_admin_backup", "nltest.exe", "Sysmon:1 Domain Trust Discovery", "Discovery", "T1482", EventSeverity.HIGH),
        (5220, "dc-01", "10.10.3.5", "domain_admin_backup", "bloodhound.exe", "Sysmon:1 Active Directory Enumeration", "Discovery", "T1087.002", EventSeverity.CRITICAL),
        (5400, "dc-01", "10.10.3.5", "domain_admin_backup", "services.exe", "WinSecurity:4697 Service Installed", "Persistence", "T1543.003", EventSeverity.HIGH),
    ]:
        emit(
            "6_persistence_and_discovery",
            offset,
            source_type=SourceType.ENDPOINT,
            src_ip=ip,
            dst_ip=ip,
            host=host,
            user=usr,
            process_name=proc,
            action="TASK_CREATE" if proc == "schtasks.exe" else "PROCESS_CREATE",
            severity=sev,
            raw_signature=sig,
            mitre_tactic=tactic,
            mitre_technique=tech,
        )
    stage_summary.append(
        {"stage": "6_persistence_and_discovery", "tactic": "Persistence", "techniques": ["T1053.005", "T1543.003", "T1033", "T1482", "T1087.002"], "count": idx - s6_start}
    )

    # Stage 7: Exfiltration (09:42 - 10:05)
    s7_start = idx
    emit(
        "7_exfiltration",
        6120,
        source_type=SourceType.ENDPOINT,
        src_ip="10.10.2.40",
        dst_ip="10.10.2.25",
        host="app-srv-02",
        user="svc_sql",
        process_name="rclone.exe",
        action="PROCESS_CREATE",
        severity=EventSeverity.CRITICAL,
        raw_signature="Sysmon:1 rclone cloud archive exfiltration",
        mitre_tactic="Exfiltration",
        mitre_technique="T1567",
    )
    for i in range(12):
        chunk = f"{rng.getrandbits(96):024x}"
        emit(
            "7_exfiltration",
            6200 + i * 35,
            source_type=SourceType.DNS,
            src_ip="10.10.2.25",
            dst_ip="10.10.3.5",
            host="app-srv-02",
            user="svc_sql",
            process_name="rclone.exe",
            action="DNS_QUERY",
            severity=EventSeverity.HIGH,
            raw_signature="Sysmon:22 DNS Query (High-Entropy/Long)",
            mitre_tactic="Exfiltration",
            mitre_technique="T1048.003",
            extra_meta={"query_name": f"{chunk}.{EXFIL_DOMAIN}", "windows_event_id": 22},
        )
    for i in range(8):
        emit(
            "7_exfiltration",
            6240 + i * 60,
            source_type=SourceType.FIREWALL,
            src_ip="10.10.2.25",
            dst_ip=EXFIL_IP,
            host="app-srv-02",
            action="ALERT",
            severity=EventSeverity.CRITICAL,
            raw_signature="Exfiltration Over Protocol Tunneling",
            mitre_tactic="Exfiltration",
            mitre_technique="T1572",
            extra_meta={"dst_port": 443, "bytes_out": rng.randint(15_000_000, 65_000_000)},
        )
    stage_summary.append(
        {"stage": "7_exfiltration", "tactic": "Exfiltration", "techniques": ["T1567", "T1048.003", "T1572"], "count": idx - s7_start}
    )

    return events, stage_summary


def _build_noise_events(rng: random.Random, start_idx: int) -> List[NormalizedSecurityEvent]:
    """Generate ~5,250+ noisy background SOC alerts across firewall, auth, dns, and endpoint."""
    events: List[NormalizedSecurityEvent] = []
    idx = start_idx

    # 1. Firewall noise burst: 2,150 events (vuln scanner storms + routine denies/allows)
    for i in range(2150):
        offset = rng.randint(0, 7800)
        ts = BASE_TIME + timedelta(seconds=offset)
        host, dst_ip = rng.choice(HOSTS)
        roll = rng.random()
        if roll < 0.45:
            # Repetitive internal vulnerability scanner noise
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.FIREWALL,
                src_ip=INTERNAL_SCANNER_IP,
                dst_ip=dst_ip,
                host=host,
                action="ALERT",
                severity=EventSeverity.LOW,
                raw_signature="Nessus Vulnerability Probe",
                mitre_tactic="Discovery",
                mitre_technique="T1046",
                extra_meta={"dst_port": rng.choice([22, 80, 443, 445, 3389]), "scanner": True},
            )
        elif roll < 0.80:
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.FIREWALL,
                src_ip=dst_ip,
                dst_ip=rng.choice(EXTERNAL_NOISE_IPS),
                host=host,
                action="ALLOW",
                severity=EventSeverity.LOW,
                raw_signature="BENIGN",
                extra_meta={"dst_port": rng.choice([80, 443])},
            )
        else:
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.FIREWALL,
                src_ip=rng.choice(EXTERNAL_NOISE_IPS),
                dst_ip="10.10.1.10",
                host="web-dmz-01",
                action="DENY",
                severity=EventSeverity.MEDIUM,
                raw_signature="Blocked Opportunistic SYN Probe",
                mitre_tactic="Discovery",
                mitre_technique="T1046",
                extra_meta={"dst_port": rng.choice([23, 22, 8080, 5555])},
            )
        events.append(ev)
        idx += 1

    # 2. Auth noise burst: 1,120 events
    for _ in range(1120):
        offset = rng.randint(0, 7800)
        ts = BASE_TIME + timedelta(seconds=offset)
        host, ip = rng.choice(HOSTS)
        usr = rng.choice(NORMAL_USERS)
        roll = rng.random()
        if roll < 0.60:
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.AUTH,
                src_ip=ip,
                dst_ip="10.10.3.5",
                host="dc-01",
                user=usr,
                action="LOGON_SUCCESS",
                severity=EventSeverity.LOW,
                raw_signature="WinSecurity:4624 Successful Logon",
                extra_meta={"windows_event_id": 4624, "logon_type": 2},
            )
        elif roll < 0.85:
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.AUTH,
                src_ip=ip,
                dst_ip="10.10.3.5",
                host="dc-01",
                user=usr,
                action="KERBEROS_TGT",
                severity=EventSeverity.LOW,
                raw_signature="WinSecurity:4768 Kerberos TGT Request",
                extra_meta={"windows_event_id": 4768},
            )
        else:
            ev = _make_event(
                idx=idx,
                ts=ts,
                source_type=SourceType.AUTH,
                src_ip=ip,
                dst_ip=ip,
                host=host,
                user=usr,
                action="LOGON_FAILED",
                severity=EventSeverity.LOW,
                raw_signature="WinSecurity:4625 Failed Logon",
                mitre_tactic="Credential Access",
                mitre_technique="T1110",
                extra_meta={"windows_event_id": 4625, "reason": "wrong_password_typo"},
            )
        events.append(ev)
        idx += 1

    # 3. DNS noise burst: 1,100 events
    for _ in range(1100):
        offset = rng.randint(0, 7800)
        ts = BASE_TIME + timedelta(seconds=offset)
        host, ip = rng.choice(HOSTS)
        domain = rng.choice(BENIGN_DOMAINS)
        is_nx = rng.random() < 0.12
        ev = _make_event(
            idx=idx,
            ts=ts,
            source_type=SourceType.DNS,
            src_ip=ip,
            dst_ip="10.10.3.5",
            host=host,
            user=rng.choice(NORMAL_USERS),
            action="DNS_QUERY",
            severity=EventSeverity.LOW,
            raw_signature="Sysmon:22 DNS Query (NXDOMAIN)" if is_nx else "Sysmon:22 DNS Query",
            extra_meta={"query_name": f"typo-{domain}" if is_nx else domain, "windows_event_id": 22},
        )
        events.append(ev)
        idx += 1

    # 4. Endpoint noise burst: 900 events
    for _ in range(900):
        offset = rng.randint(0, 7800)
        ts = BASE_TIME + timedelta(seconds=offset)
        host, ip = rng.choice(HOSTS)
        proc = rng.choice(NORMAL_PROCESSES)
        ev = _make_event(
            idx=idx,
            ts=ts,
            source_type=SourceType.ENDPOINT,
            src_ip=ip,
            dst_ip=ip,
            host=host,
            user=rng.choice(NORMAL_USERS),
            process_name=proc,
            action="PROCESS_CREATE",
            severity=EventSeverity.LOW,
            raw_signature=f"Sysmon:1 Routine Process {proc}",
            extra_meta={"windows_event_id": 1},
        )
        events.append(ev)
        idx += 1

    return events


def generate_replay_dataset(
    output_dir: Optional[Path] = None,
    seed: int = 2026,
) -> Dict[str, Any]:
    """Generate the deterministic 5,000+ alert multi-stage replay dataset and ground truth file."""
    rng = random.Random(seed)
    out_dir = output_dir or (PROJECT_ROOT / "data" / "replay")
    out_dir.mkdir(parents=True, exist_ok=True)

    campaign_events, stage_summary = _build_campaign_events(rng, start_idx=0)
    noise_events = _build_noise_events(rng, start_idx=len(campaign_events))

    all_events = campaign_events + noise_events
    all_events.sort(key=lambda e: (e.timestamp, e.event_id))

    dataset_path = out_dir / "multistage_attack_burst.jsonl"
    with dataset_path.open("w", encoding="utf-8") as fh:
        for ev in all_events:
            fh.write(ev.model_dump_json() + "\n")

    source_counts = Counter(str(e.source_type) for e in all_events)
    severity_counts = Counter(str(e.severity) for e in all_events)
    campaign_ids = [e.event_id for e in campaign_events]

    ground_truth = {
        "campaign_id": CAMPAIGN_ID,
        "seed": seed,
        "total_events": len(all_events),
        "campaign_events": len(campaign_events),
        "noise_events": len(noise_events),
        "ideal_compression_ratio": round(len(all_events) / 1.0, 2),
        "by_source_type": dict(source_counts),
        "by_severity": dict(severity_counts),
        "time_range_start": all_events[0].timestamp.isoformat(),
        "time_range_end": all_events[-1].timestamp.isoformat(),
        "attacker_ips": [ATTACKER_IP, EXFIL_IP],
        "compromised_hosts": ["web-dmz-01", "app-srv-02", "db-srv-01", "dc-01"],
        "compromised_users": ["iis_apppool", "svc_sql", "domain_admin_backup"],
        "c2_domains": [C2_DOMAIN, EXFIL_DOMAIN],
        "stages": stage_summary,
        "campaign_event_ids": campaign_ids,
    }

    gt_path = out_dir / "multistage_attack_ground_truth.json"
    gt_path.write_text(json.dumps(ground_truth, indent=2), encoding="utf-8")

    return {
        "dataset_path": str(dataset_path),
        "ground_truth_path": str(gt_path),
        "total_events": len(all_events),
        "campaign_events": len(campaign_events),
        "noise_events": len(noise_events),
        "by_source_type": dict(source_counts),
        "by_severity": dict(severity_counts),
    }


if __name__ == "__main__":
    summary = generate_replay_dataset()
    print(json.dumps(summary, indent=2))
