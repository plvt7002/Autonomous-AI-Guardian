"""Configuration-driven MITRE ATT&CK technique and tactic mapping engine.

Technique IDs and names are verified against the official MITRE ATT&CK Enterprise Matrix (v14.1).
"""

import math
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from aegis.config.logging import get_logger
from aegis.intelligence.schemas import MitreTechniqueMapping
from aegis.schemas.alert import MitreAttackMapping

logger = get_logger("intelligence.attack_mapping")

# Normalized cyber kill-chain stage definitions (1 = earliest, 7 = objective/impact)
KILL_CHAIN_STAGE_NAMES: Dict[int, str] = {
    1: "Reconnaissance / Discovery",
    2: "Initial Access / Execution",
    3: "Command and Control",
    4: "Credential Access",
    5: "Lateral Movement",
    6: "Persistence / Defense Evasion",
    7: "Collection / Exfiltration / Impact",
}

# Mapping from MITRE ATT&CK tactic IDs and tactic names (standard & lowercased) to kill-chain stage (1-7)
KILL_CHAIN_STAGE_ORDER: Dict[str, int] = {
    # Stage 1: Reconnaissance / Discovery
    "TA0043": 1,
    "TA0007": 1,
    "Reconnaissance": 1,
    "reconnaissance": 1,
    "Discovery": 1,
    "discovery": 1,
    # Stage 2: Initial Access / Execution
    "TA0001": 2,
    "TA0002": 2,
    "Initial Access": 2,
    "initial access": 2,
    "Execution": 2,
    "execution": 2,
    # Stage 3: Command and Control
    "TA0011": 3,
    "Command and Control": 3,
    "command and control": 3,
    # Stage 4: Credential Access
    "TA0006": 4,
    "Credential Access": 4,
    "credential access": 4,
    # Stage 5: Lateral Movement
    "TA0008": 5,
    "Lateral Movement": 5,
    "lateral movement": 5,
    # Stage 6: Persistence / Privilege Escalation / Defense Evasion
    "TA0003": 6,
    "TA0004": 6,
    "TA0005": 6,
    "Persistence": 6,
    "persistence": 6,
    "Privilege Escalation": 6,
    "privilege escalation": 6,
    "Defense Evasion": 6,
    "defense evasion": 6,
    # Stage 7: Collection / Exfiltration / Impact
    "TA0009": 7,
    "TA0010": 7,
    "TA0040": 7,
    "Collection": 7,
    "collection": 7,
    "Exfiltration": 7,
    "exfiltration": 7,
    "Impact": 7,
    "impact": 7,
}


def get_kill_chain_stage(tactic: Optional[str]) -> Optional[int]:
    """Return normalized cyber kill-chain stage (1-7) for a MITRE tactic ID or name."""
    if not tactic or not isinstance(tactic, str):
        return None
    cleaned = tactic.strip()
    if not cleaned:
        return None
    if cleaned in KILL_CHAIN_STAGE_ORDER:
        return KILL_CHAIN_STAGE_ORDER[cleaned]
    upper = cleaned.upper()
    if upper in KILL_CHAIN_STAGE_ORDER:
        return KILL_CHAIN_STAGE_ORDER[upper]
    lower = cleaned.lower()
    if lower in KILL_CHAIN_STAGE_ORDER:
        return KILL_CHAIN_STAGE_ORDER[lower]
    spaced = lower.replace("_", " ").replace("-", " ")
    if spaced in KILL_CHAIN_STAGE_ORDER:
        return KILL_CHAIN_STAGE_ORDER[spaced]
    return None


# Official MITRE ATT&CK Enterprise Catalog
MITRE_ATTACK_CATALOG: Dict[str, Dict[str, Any]] = {
    "T1046": {
        "technique_name": "Network Service Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "kill_chain_stage": 1,
        "description": "Adversaries may attempt to get a listing of services running on network hosts.",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1098": {
        "technique_name": "Account Manipulation",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "kill_chain_stage": 6,
        "description": "Adversaries may manipulate accounts to maintain access to victim systems.",
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
    "T1110": {
        "technique_name": "Brute Force",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "kill_chain_stage": 4,
        "description": "Adversaries may use brute force techniques to attempt access to accounts.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1110.001": {
        "technique_name": "Brute Force: Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "kill_chain_stage": 4,
        "description": "Adversaries may systematically guess passwords to authenticate.",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1498": {
        "technique_name": "Network Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "kill_chain_stage": 7,
        "description": "Adversaries may perform Network DoS attacks to degrade or block the availability of targeted services.",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "T1498.001": {
        "technique_name": "Network Denial of Service: Direct Network Flood",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "kill_chain_stage": 7,
        "description": "Adversaries may flood targets with volumetric network traffic (SYN flood, UDP flood, ICMP flood).",
        "url": "https://attack.mitre.org/techniques/T1498/001/",
    },
    "T1499": {
        "technique_name": "Endpoint Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "kill_chain_stage": 7,
        "description": "Adversaries may perform Endpoint DoS attacks to degrade or block the availability of services to users.",
        "url": "https://attack.mitre.org/techniques/T1499/",
    },
    "T1190": {
        "technique_name": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "kill_chain_stage": 2,
        "description": "Adversaries may attempt to exploit vulnerabilities in Internet-facing software or web applications.",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1071": {
        "technique_name": "Application Layer Protocol",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "kill_chain_stage": 3,
        "description": "Adversaries may communicate using application layer protocols to blend in with normal network traffic.",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "T1071.001": {
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "kill_chain_stage": 3,
        "description": "Adversaries may communicate using application layer web protocols (HTTP/HTTPS) for C2.",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
    },
    "T1572": {
        "technique_name": "Protocol Tunneling",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "kill_chain_stage": 3,
        "description": "Adversaries may tunnel network communication and C2 traffic over non-standard protocols.",
        "url": "https://attack.mitre.org/techniques/T1572/",
    },
    # Extended Enterprise techniques for Firewall, Auth, DNS, and Endpoint telemetry
    "T1071.004": {
        "technique_name": "Application Layer Protocol: DNS",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "kill_chain_stage": 3,
        "description": "Adversaries may communicate using the Domain Name System (DNS) application layer protocol for C2.",
        "url": "https://attack.mitre.org/techniques/T1071/004/",
    },
    "T1048.003": {
        "technique_name": "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "kill_chain_stage": 7,
        "description": "Adversaries may steal data by exfiltrating it over an unencrypted non-C2 protocol such as DNS tunneling.",
        "url": "https://attack.mitre.org/techniques/T1048/003/",
    },
    "T1567": {
        "technique_name": "Exfiltration Over Web Service",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "kill_chain_stage": 7,
        "description": "Adversaries may use an existing, legitimate external web service to exfiltrate data.",
        "url": "https://attack.mitre.org/techniques/T1567/",
    },
    "T1003.001": {
        "technique_name": "OS Credential Dumping: LSASS Memory",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "kill_chain_stage": 4,
        "description": "Adversaries may attempt to access credential material stored in the process memory of LSASS.",
        "url": "https://attack.mitre.org/techniques/T1003/001/",
    },
    "T1558": {
        "technique_name": "Steal or Forge Kerberos Tickets",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "kill_chain_stage": 4,
        "description": "Adversaries may attempt to subvert the Kerberos authentication protocol by stealing or forging tickets.",
        "url": "https://attack.mitre.org/techniques/T1558/",
    },
    "T1558.003": {
        "technique_name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "kill_chain_stage": 4,
        "description": "Adversaries may abuse a valid Kerberos ticket-granting ticket to request service tickets for offline cracking.",
        "url": "https://attack.mitre.org/techniques/T1558/003/",
    },
    "T1078": {
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "kill_chain_stage": 2,
        "description": "Adversaries may obtain and abuse credentials of existing accounts to gain access, persist, or move laterally.",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1078.002": {
        "technique_name": "Valid Accounts: Domain Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "kill_chain_stage": 2,
        "description": "Adversaries may obtain and abuse credentials of a domain account.",
        "url": "https://attack.mitre.org/techniques/T1078/002/",
    },
    "T1021": {
        "technique_name": "Remote Services",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "kill_chain_stage": 5,
        "description": "Adversaries may use valid accounts to log into a service specifically designed to accept remote connections.",
        "url": "https://attack.mitre.org/techniques/T1021/",
    },
    "T1021.001": {
        "technique_name": "Remote Services: Remote Desktop Protocol",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "kill_chain_stage": 5,
        "description": "Adversaries may use valid accounts to log into a computer using the Remote Desktop Protocol (RDP).",
        "url": "https://attack.mitre.org/techniques/T1021/001/",
    },
    "T1021.002": {
        "technique_name": "Remote Services: SMB/Windows Admin Shares",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "kill_chain_stage": 5,
        "description": "Adversaries may use valid accounts to interact with a remote network share using SMB.",
        "url": "https://attack.mitre.org/techniques/T1021/002/",
    },
    "T1570": {
        "technique_name": "Lateral Tool Transfer",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "kill_chain_stage": 5,
        "description": "Adversaries may transfer tools or other files between systems in a compromised environment.",
        "url": "https://attack.mitre.org/techniques/T1570/",
    },
    "T1047": {
        "technique_name": "Windows Management Instrumentation",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "kill_chain_stage": 2,
        "description": "Adversaries may abuse Windows Management Instrumentation (WMI) to execute malicious commands and payloads.",
        "url": "https://attack.mitre.org/techniques/T1047/",
    },
    "T1059": {
        "technique_name": "Command and Scripting Interpreter",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "kill_chain_stage": 2,
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
    "T1059.001": {
        "technique_name": "Command and Scripting Interpreter: PowerShell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "kill_chain_stage": 2,
        "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
    },
    "T1059.003": {
        "technique_name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "kill_chain_stage": 2,
        "description": "Adversaries may abuse the Windows command shell for execution.",
        "url": "https://attack.mitre.org/techniques/T1059/003/",
    },
    "T1105": {
        "technique_name": "Ingress Tool Transfer",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "kill_chain_stage": 3,
        "description": "Adversaries may transfer tools or other files from an external system into a compromised environment.",
        "url": "https://attack.mitre.org/techniques/T1105/",
    },
    "T1053": {
        "technique_name": "Scheduled Task/Job",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "kill_chain_stage": 6,
        "description": "Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code.",
        "url": "https://attack.mitre.org/techniques/T1053/",
    },
    "T1053.005": {
        "technique_name": "Scheduled Task/Job: Scheduled Task",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "kill_chain_stage": 6,
        "description": "Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution.",
        "url": "https://attack.mitre.org/techniques/T1053/005/",
    },
    "T1543.003": {
        "technique_name": "Create or Modify System Process: Windows Service",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "kill_chain_stage": 6,
        "description": "Adversaries may create or modify Windows services to repeatedly execute malicious payloads as part of persistence.",
        "url": "https://attack.mitre.org/techniques/T1543/003/",
    },
    "T1033": {
        "technique_name": "System Owner/User Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "kill_chain_stage": 1,
        "description": "Adversaries may attempt to identify the primary user, currently logged in user, or set of users that commonly uses a system.",
        "url": "https://attack.mitre.org/techniques/T1033/",
    },
    "T1482": {
        "technique_name": "Domain Trust Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "kill_chain_stage": 1,
        "description": "Adversaries may attempt to gather information on domain trust relationships.",
        "url": "https://attack.mitre.org/techniques/T1482/",
    },
    "T1087.002": {
        "technique_name": "Account Discovery: Domain Account",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "kill_chain_stage": 1,
        "description": "Adversaries may attempt to get a listing of domain accounts using tools such as BloodHound.",
        "url": "https://attack.mitre.org/techniques/T1087/002/",
    },
    "T1055": {
        "technique_name": "Process Injection",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "kill_chain_stage": 6,
        "description": "Adversaries may inject code into processes in order to evade process-based defenses.",
        "url": "https://attack.mitre.org/techniques/T1055/",
    },
    "T1210": {
        "technique_name": "Exploitation of Remote Services",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "kill_chain_stage": 5,
        "description": "Adversaries may exploit remote services to gain unauthorized access to internal systems.",
        "url": "https://attack.mitre.org/techniques/T1210/",
    },
    "T1203": {
        "technique_name": "Exploitation for Client Execution",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "kill_chain_stage": 2,
        "description": "Adversaries may exploit software vulnerabilities in client applications to execute code.",
        "url": "https://attack.mitre.org/techniques/T1203/",
    },
    "T1547.001": {
        "technique_name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "kill_chain_stage": 6,
        "description": "Adversaries may achieve persistence by adding a program to a startup folder or referencing it with a Registry run key.",
        "url": "https://attack.mitre.org/techniques/T1547/001/",
    },
    "T1112": {
        "technique_name": "Modify Registry",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "kill_chain_stage": 6,
        "description": "Adversaries may interact with the Windows Registry to hide configuration information or modify system behavior.",
        "url": "https://attack.mitre.org/techniques/T1112/",
    },
    "T1574": {
        "technique_name": "Hijack Execution Flow",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "kill_chain_stage": 6,
        "description": "Adversaries may execute their own malicious payloads by hijacking the way operating systems run programs.",
        "url": "https://attack.mitre.org/techniques/T1574/",
    },
}

# Mapping rules from detected attack type patterns to MITRE Technique IDs
ATTACK_RULE_MAPPINGS: List[Dict[str, Any]] = [
    {
        "patterns": ["portscan", "scan", "reconnaissance", "probe"],
        "technique_ids": ["T1046"],
        "rationale": "High-frequency connection attempts across port ranges matching Network Service Discovery.",
        "confidence": 0.95,
    },
    {
        "patterns": ["bruteforce", "patator", "ssh_bruteforce", "ftp_bruteforce", "hydra"],
        "technique_ids": ["T1110", "T1110.001"],
        "rationale": "High-frequency authentication attempts matching Credential Access via Brute Force.",
        "confidence": 0.95,
    },
    {
        "patterns": ["dos", "ddos", "hulk", "goldeneye", "slowloris", "slowhttptest"],
        "technique_ids": ["T1498", "T1498.001"],
        "rationale": "High-volume connection exhaustion or volumetric flood matching Network Denial of Service.",
        "confidence": 0.95,
    },
    {
        "patterns": ["web_attack", "sqli", "xss", "injections"],
        "technique_ids": ["T1190"],
        "rationale": "Malformed application payloads directed at web service ports matching Exploit Public-Facing App.",
        "confidence": 0.90,
    },
    {
        "patterns": ["bot", "botnet", "ares", "c2", "beacon"],
        "technique_ids": ["T1071", "T1071.001"],
        "rationale": "Periodic or structured communication channels matching Command and Control Application Layer Protocol.",
        "confidence": 0.90,
    },
    {
        "patterns": ["tunnel", "exfiltration"],
        "technique_ids": ["T1572"],
        "rationale": "High-volume bidirectional payload transfer over non-standard transport matching Protocol Tunneling.",
        "confidence": 0.85,
    },
]


def _build_mapping(
    technique_id: str,
    rationale: str,
    confidence: float = 0.90,
    kill_chain_stage: Optional[int] = None,
    tactic_override: Optional[Tuple[str, str]] = None,
) -> MitreTechniqueMapping:
    """Build a MitreTechniqueMapping from the catalog with optional stage/tactic overrides."""
    cat = MITRE_ATTACK_CATALOG[technique_id]
    tactic_id, tactic_name = tactic_override if tactic_override else (cat["tactic_id"], cat["tactic_name"])
    stage = kill_chain_stage if kill_chain_stage is not None else cat.get("kill_chain_stage") or get_kill_chain_stage(tactic_name)
    return MitreTechniqueMapping(
        technique_id=technique_id,
        technique_name=cat["technique_name"],
        tactic_id=tactic_id,
        tactic_name=tactic_name,
        rationale=rationale,
        confidence=confidence,
        source="MITRE ATT&CK",
        kill_chain_stage=stage,
    )


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_or_long_dns(query_name: str) -> bool:
    """Detect DNS queries characteristic of DNS tunneling / data exfiltration."""
    q = (query_name or "").strip().lower().rstrip(".")
    if not q:
        return False
    leftmost = q.split(".")[0]
    if len(leftmost) >= 22 and _shannon_entropy(leftmost) >= 3.5:
        return True
    if len(q) >= 50 and _shannon_entropy(leftmost) >= 3.2:
        return True
    return False


def _add_unique(
    mappings: List[MitreTechniqueMapping],
    seen_ids: set,
    technique_id: str,
    rationale: str,
    confidence: float = 0.90,
    kill_chain_stage: Optional[int] = None,
    tactic_override: Optional[Tuple[str, str]] = None,
) -> None:
    """Append a technique mapping if not already present."""
    if technique_id in MITRE_ATTACK_CATALOG and technique_id not in seen_ids:
        mappings.append(
            _build_mapping(
                technique_id=technique_id,
                rationale=rationale,
                confidence=confidence,
                kill_chain_stage=kill_chain_stage,
                tactic_override=tactic_override,
            )
        )
        seen_ids.add(technique_id)


def _is_benign_event(source_type: str, sig_lower: str, proc_lower: str) -> bool:
    """Return True for explicitly benign/routine telemetry that should not map to ATT&CK."""
    if sig_lower in {"benign", "normal", "clean", "allow"}:
        return True
    if "benign" in sig_lower or "normal traffic" in sig_lower:
        return True
    if source_type == "endpoint" and "routine process" in sig_lower:
        return True
    if source_type == "auth" and ("4768" in sig_lower and "kerberoast" not in sig_lower):
        return True
    return False


def _extract_event_id(sig_lower: str, metadata: Dict[str, Any]) -> Optional[int]:
    """Extract numeric Windows/Sysmon event ID from metadata or signature text."""
    raw = metadata.get("windows_event_id") or metadata.get("event_id")
    if raw is not None:
        try:
            return int(str(raw).strip())
        except (TypeError, ValueError):
            pass
    for eid in (4625, 4769, 4624, 4648, 4672, 4698, 4697, 4768, 5140, 5145):
        if str(eid) in sig_lower:
            return eid
    for prefix in ("sysmon:", "sysmon "):
        for eid in (13, 12, 11, 10, 22, 8, 7, 3, 1):
            token = f"{prefix}{eid}"
            idx = sig_lower.find(token)
            if idx != -1:
                after = sig_lower[idx + len(token) : idx + len(token) + 1]
                if not after or not after.isdigit():
                    return eid
    return None


def map_attack_to_mitre(
    attack_type: Optional[str] = None,
    verdict: Optional[str] = None,
    features: Optional[Dict[str, Any]] = None,
) -> List[MitreTechniqueMapping]:
    """Map a detected attack classification or behavioral anomaly to verified MITRE ATT&CK techniques."""
    mappings: List[MitreTechniqueMapping] = []
    seen_ids = set()

    attack_norm = (attack_type or "").lower().strip()

    # 1. Check known attack patterns
    for rule in ATTACK_RULE_MAPPINGS:
        if any(p in attack_norm for p in rule["patterns"]):
            for tid in rule["technique_ids"]:
                _add_unique(
                    mappings,
                    seen_ids,
                    technique_id=tid,
                    rationale=rule["rationale"],
                    confidence=rule["confidence"],
                )

    # 2. Check behavioral anomalies without explicit known attack label
    if not mappings and verdict == "unknown_anomaly":
        features = features or {}
        pkt_count = features.get("total_fwd_packets", 0) + features.get("total_backward_packets", 0)
        bytes_per_s = features.get("flow_bytes_per_s", 0)
        syn_count = features.get("syn_flag_count", 0)
        rst_count = features.get("rst_flag_count", 0)

        if syn_count > 0 and rst_count > 0:
            _add_unique(
                mappings,
                seen_ids,
                technique_id="T1046",
                rationale="Behavioral anomaly exhibits TCP SYN-RST probe characteristics indicative of Network Service Discovery.",
                confidence=0.75,
            )
        elif bytes_per_s > 1000000 or pkt_count > 500:
            _add_unique(
                mappings,
                seen_ids,
                technique_id="T1498",
                rationale="Behavioral anomaly exhibits volumetric packet/byte rates deviating strongly from baseline.",
                confidence=0.70,
            )

    return mappings


def map_event_to_mitre(
    source_type: str,
    raw_signature: str = "",
    action: str = "",
    process_name: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> List[MitreTechniqueMapping]:
    """Deterministically map a heterogeneous SOC event to MITRE ATT&CK techniques and kill-chain stage.

    Supports source types: ``firewall``, ``auth``, ``dns``, and ``endpoint``.
    Returns an empty list for clean/benign/routine events.
    """
    src = (source_type or "").lower().strip()
    sig_lower = (raw_signature or "").lower().strip()
    action_lower = (action or "").lower().strip()
    proc_lower = (process_name or "").lower().strip()
    meta = metadata or {}

    if _is_benign_event(src, sig_lower, proc_lower):
        return []

    mappings: List[MitreTechniqueMapping] = []
    seen_ids: set = set()
    event_id = _extract_event_id(sig_lower, meta)

    # ------------------------------------------------------------------
    # 1. FIREWALL TELEMETRY
    # ------------------------------------------------------------------
    if src == "firewall":
        if event_id == 3 or "sysmon:3" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1071",
                "Sysmon Event ID 3 network connection matching Command and Control Application Layer Protocol.",
                confidence=0.80,
            )
        elif any(k in sig_lower for k in ("tunnel", "exfil")):
            _add_unique(
                mappings,
                seen_ids,
                "T1572",
                "High-volume outbound payload or protocol tunneling indicative of exfiltration.",
                confidence=0.90,
                kill_chain_stage=7,
                tactic_override=("TA0010", "Exfiltration"),
            )
        elif any(k in sig_lower for k in ("ddos", "flood", "hulk", "goldeneye", "slowloris", "slowhttptest")):
            _add_unique(
                mappings,
                seen_ids,
                "T1498",
                "Volumetric or resource-exhaustion traffic matching Network Denial of Service.",
                confidence=0.95,
            )
        elif "dos" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1499",
                "Denial-of-service traffic matching Endpoint Denial of Service (UNSW-NB15 DoS).",
                confidence=0.92,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1498",
                "Volumetric or resource-exhaustion traffic matching Network Denial of Service.",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("patator", "brute force", "bruteforce")) and "web attack" not in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1110",
                "Repeated network authentication attempts (FTP/SSH-Patator) matching Brute Force.",
                confidence=0.93,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1110.001",
                "Automated password guessing (Patator) matching Brute Force: Password Guessing.",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("infiltration",)):
            _add_unique(
                mappings,
                seen_ids,
                "T1021",
                "Infiltration network activity matching Lateral Movement via Remote Services.",
                confidence=0.88,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1071",
                "Infiltration command channel matching Application Layer Protocol.",
                confidence=0.82,
            )
        elif any(k in sig_lower for k in ("smb", "lateral", "east-west")) or (
            meta.get("dst_port") in (445, "445")
            and "probe" in sig_lower
            and not any(s in sig_lower for s in ("nessus", "vulnerability", "opportunistic", "portscan", "port scan"))
        ):
            _add_unique(
                mappings,
                seen_ids,
                "T1021.002",
                "East-west SMB probe over port 445 matching Lateral Movement via Remote Services.",
                confidence=0.88,
            )
        elif any(k in sig_lower for k in ("c2", "bot", "beacon", "ares")):
            _add_unique(
                mappings,
                seen_ids,
                "T1071.001",
                "Periodic outbound communication channel matching Web Protocol Command and Control.",
                confidence=0.90,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1071",
                "Periodic outbound communication channel matching Application Layer Protocol.",
                confidence=0.88,
            )
        elif any(k in sig_lower for k in ("backdoor",)):
            _add_unique(
                mappings,
                seen_ids,
                "T1053",
                "Backdoor persistence activity detected matching Scheduled Task/Job (UNSW-NB15 Backdoor mapping).",
                confidence=0.88,
            )
        elif any(k in sig_lower for k in ("worms", "worm")):
            _add_unique(
                mappings,
                seen_ids,
                "T1210",
                "Self-propagating worm network activity matching Exploitation of Remote Services.",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("shellcode",)):
            _add_unique(
                mappings,
                seen_ids,
                "T1059",
                "Network shellcode payload matching Command and Scripting Interpreter (UNSW-NB15 Shellcode).",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("sqli", "sql injection", "rce", "web attack", "exploit", "xss", "heartbleed", "fuzzer")):
            _add_unique(
                mappings,
                seen_ids,
                "T1190",
                "Malicious application payload targeting a public-facing service (Exploit Public-Facing Application).",
                confidence=0.92,
            )
        elif sig_lower == "generic" or "generic" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1059",
                "Generic cipher/protocol attack signature mapped to Execution (UNSW-NB15 Generic).",
                confidence=0.78,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1190",
                "Generic network attack signature targeting exposed service (UNSW-NB15 Generic).",
                confidence=0.75,
            )
        elif any(k in sig_lower for k in ("portscan", "port scan", "probe", "scan", "recon", "nessus", "analysis")):
            _add_unique(
                mappings,
                seen_ids,
                "T1046",
                "Connection probes or analysis traffic across ports/services matching Network Service Discovery.",
                confidence=0.92,
            )
        elif any(k in sig_lower for k in ("rdp",)) or meta.get("dst_port") in (3389, "3389"):
            if action_lower in ("deny", "alert", "block"):
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1021.001",
                    "Suspicious Remote Desktop Protocol (RDP) network activity matching Lateral Movement.",
                    confidence=0.80,
                )

    # ------------------------------------------------------------------
    # 2. AUTH / IDENTITY TELEMETRY
    # ------------------------------------------------------------------
    elif src == "auth":
        if event_id == 4625 or any(k in sig_lower for k in ("failed logon", "password spray", "brute force", "bruteforce")):
            _add_unique(
                mappings,
                seen_ids,
                "T1110",
                "Windows Security 4625 failed authentication / password spray matching Brute Force.",
                confidence=0.92,
            )
        elif event_id == 4769 and (
            "0x17" in str(meta.get("ticket_encryption_type", "")).lower()
            or "rc4" in sig_lower
            or "0x17" in sig_lower
            or "kerberoast" in sig_lower
        ):
            _add_unique(
                mappings,
                seen_ids,
                "T1558.003",
                "Kerberos TGS request with RC4 encryption (0x17) indicative of Kerberoasting.",
                confidence=0.95,
            )
        elif "kerberoast" in sig_lower or (event_id == 4769 and "rc4" in sig_lower):
            _add_unique(
                mappings,
                seen_ids,
                "T1558.003",
                "Kerberoasting activity detected via suspicious Kerberos TGS ticket request.",
                confidence=0.95,
            )
        elif event_id == 4769:
            _add_unique(
                mappings,
                seen_ids,
                "T1558",
                "Windows Security 4769 Kerberos service ticket request matching Steal or Forge Kerberos Tickets.",
                confidence=0.78,
            )
        elif event_id == 4672 or "special privileges" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1078.002",
                "Windows Security 4672 special privileges assigned to new logon matching Domain Accounts.",
                confidence=0.82,
                kill_chain_stage=6,
                tactic_override=("TA0004", "Privilege Escalation"),
            )
        elif event_id in (5140, 5145) or "network share" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1021.002",
                "Windows Security 5140/5145 network share access matching SMB/Windows Admin Shares.",
                confidence=0.88,
            )
        elif event_id == 4648 or "explicit credentials" in sig_lower or action_lower == "explicit_creds":
            _add_unique(
                mappings,
                seen_ids,
                "T1078",
                "Windows Security 4648 explicit credential logon indicative of lateral movement with valid accounts.",
                confidence=0.90,
                kill_chain_stage=5,
                tactic_override=("TA0008", "Lateral Movement"),
            )
        elif event_id == 4624 or "network logon" in sig_lower or action_lower == "logon_success":
            logon_type = meta.get("logon_type")
            try:
                logon_type_int = int(logon_type) if logon_type is not None else None
            except (TypeError, ValueError):
                logon_type_int = None

            if logon_type_int == 10 or "rdp" in sig_lower or "type 10" in sig_lower:
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1021.001",
                    "Windows Security 4624 Type 10 logon matching Remote Desktop Protocol lateral movement.",
                    confidence=0.90,
                )
            elif logon_type_int == 3 or "network logon" in sig_lower or "type 3" in sig_lower:
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1021.002",
                    "Windows Security 4624 Type 3 network logon matching SMB/Windows Admin Shares lateral movement.",
                    confidence=0.88,
                )
            # Routine interactive logon (Type 2, etc.) returns []
        elif event_id == 4698 or "scheduled task" in sig_lower or action_lower == "task_create":
            _add_unique(
                mappings,
                seen_ids,
                "T1053.005",
                "Windows Security 4698 scheduled task creation matching Persistence.",
                confidence=0.92,
            )
        elif event_id == 4697 or "service installed" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1543.003",
                "Windows Security 4697 Windows service installation matching Persistence.",
                confidence=0.92,
            )

    # ------------------------------------------------------------------
    # 3. DNS TELEMETRY
    # ------------------------------------------------------------------
    elif src == "dns":
        query_name = str(meta.get("query_name", "") or "")
        if any(k in sig_lower for k in ("c2", "beacon")):
            _add_unique(
                mappings,
                seen_ids,
                "T1071.004",
                "DNS query matching Command and Control beaconing over DNS protocol.",
                confidence=0.92,
            )
        elif (
            any(k in sig_lower for k in ("high-entropy", "high entropy", "long", "tunnel", "exfil"))
            or _is_high_entropy_or_long_dns(query_name)
        ):
            _add_unique(
                mappings,
                seen_ids,
                "T1048.003",
                "High-entropy or abnormally long DNS query matching DNS tunneling / exfiltration.",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("backdoor",)):
            _add_unique(
                mappings,
                seen_ids,
                "T1053",
                "Backdoor DNS persistence activity detected matching Scheduled Task/Job (UNSW-NB15 Backdoor mapping).",
                confidence=0.88,
            )
        elif any(k in sig_lower for k in ("worms", "worm")):
            _add_unique(
                mappings,
                seen_ids,
                "T1210",
                "Self-propagating worm DNS activity matching Exploitation of Remote Services.",
                confidence=0.90,
            )
        elif any(k in sig_lower for k in ("ddos", "dos")):
            _add_unique(
                mappings,
                seen_ids,
                "T1499",
                "Denial-of-service traffic over DNS port matching Endpoint Denial of Service.",
                confidence=0.88,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1498",
                "Volumetric denial-of-service traffic over DNS port matching Network Denial of Service.",
                confidence=0.85,
            )
        elif any(k in sig_lower for k in ("shellcode",)):
            _add_unique(
                mappings,
                seen_ids,
                "T1059",
                "Shellcode signature over DNS port matching Command and Scripting Interpreter.",
                confidence=0.85,
            )
        elif any(k in sig_lower for k in ("fuzzer", "exploit", "heartbleed")):
            _add_unique(
                mappings,
                seen_ids,
                "T1190",
                "Exploit/fuzzer traffic over DNS port matching Exploit Public-Facing Application.",
                confidence=0.85,
            )
        elif sig_lower == "generic" or "generic" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1059",
                "Generic attack signature over DNS port mapped to Execution (UNSW-NB15 Generic).",
                confidence=0.75,
            )
            _add_unique(
                mappings,
                seen_ids,
                "T1190",
                "Generic attack signature over DNS port mapped to Initial Access (UNSW-NB15 Generic).",
                confidence=0.72,
            )
        elif any(k in sig_lower for k in ("zone recon", "dns recon", "recon", "scan", "enum", "axfr", "analysis")):
            _add_unique(
                mappings,
                seen_ids,
                "T1046",
                "External DNS zone or service enumeration matching Discovery.",
                confidence=0.85,
            )
        # Routine DNS queries and NXDOMAIN typos return []

    # ------------------------------------------------------------------
    # 4. ENDPOINT TELEMETRY
    # ------------------------------------------------------------------
    elif src == "endpoint":
        target_image = str(meta.get("target_image", "") or "").lower()
        combined = f"{sig_lower} {proc_lower} {target_image}"

        if event_id == 4698 or "scheduled task" in sig_lower or "schtasks" in proc_lower or action_lower == "task_create":
            _add_unique(
                mappings,
                seen_ids,
                "T1053.005",
                "Scheduled task creation (WinSecurity 4698 / schtasks) matching Persistence.",
                confidence=0.92,
            )
        elif event_id == 4697 or "service installed" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1543.003",
                "Windows service installation (WinSecurity 4697) matching Persistence.",
                confidence=0.92,
            )
        elif event_id in (5140, 5145) or "network share" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1021.002",
                "Windows Security 5140/5145 network share access matching SMB/Windows Admin Shares.",
                confidence=0.88,
            )
        elif event_id in (12, 13) or "registry object event" in sig_lower or "registry value set" in sig_lower:
            if "run key" in sig_lower or "currentversion\\run" in sig_lower:
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1547.001",
                    "Registry Run key modification matching Persistence.",
                    confidence=0.88,
                )
            else:
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1112",
                    "Sysmon Event ID 12/13 registry modification matching Defense Evasion: Modify Registry.",
                    confidence=0.86,
                )
        elif event_id == 10 or "processaccess" in sig_lower:
            if "lsass" in target_image or "lsass" in sig_lower or any(
                k in f"{proc_lower} {sig_lower}" for k in ("procdump", "mimikatz", "comsvcs")
            ):
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1003.001",
                    "Sysmon Event ID 10 process access targeting LSASS memory.",
                    confidence=0.95,
                )
            else:
                _add_unique(
                    mappings,
                    seen_ids,
                    "T1055",
                    "Sysmon Event ID 10 cross-process access (non-LSASS target) matching Process Injection.",
                    confidence=0.82,
                )
        elif event_id == 11 or "filecreate" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1105",
                "Sysmon Event ID 11 file creation matching Ingress Tool Transfer.",
                confidence=0.82,
            )
        elif event_id == 7 or "image loaded" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1574",
                "Sysmon Event ID 7 image loaded matching Hijack Execution Flow.",
                confidence=0.80,
            )
        elif event_id == 3 or "sysmon:3" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1071",
                "Sysmon Event ID 3 network connection matching Application Layer Protocol.",
                confidence=0.80,
            )
        elif any(k in combined for k in ("lsass", "procdump", "mimikatz", "comsvcs")):
            _add_unique(
                mappings,
                seen_ids,
                "T1003.001",
                "Process access or credential dumping tool targeting LSASS memory.",
                confidence=0.95,
            )
        elif "rclone" in combined or "cloud archive exfiltration" in sig_lower or "exfil" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1567",
                "Cloud transfer tool (rclone) or archive upload matching Exfiltration Over Web Service.",
                confidence=0.95,
            )
        elif "psexec" in combined or "paexec" in combined:
            _add_unique(
                mappings,
                seen_ids,
                "T1570",
                "PsExec remote execution / tool transfer matching Lateral Tool Transfer.",
                confidence=0.93,
            )
        elif "wmic" in combined:
            _add_unique(
                mappings,
                seen_ids,
                "T1047",
                "Windows Management Instrumentation (WMIC) execution matching Lateral Movement.",
                confidence=0.90,
                kill_chain_stage=5,
                tactic_override=("TA0008", "Lateral Movement"),
            )
        elif "powershell" in combined or "pwsh" in combined:
            _add_unique(
                mappings,
                seen_ids,
                "T1059.001",
                "PowerShell execution (potentially encoded/spawned by web service) matching Command and Scripting Interpreter.",
                confidence=0.92,
            )
        elif "certutil" in combined or "bitsadmin" in combined or "urlcache" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1105",
                "Living-off-the-land download utility (certutil/bitsadmin) matching Ingress Tool Transfer.",
                confidence=0.90,
            )
        elif "whoami" in combined or "account discovery" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1033",
                "System owner/user enumeration (whoami) matching Discovery.",
                confidence=0.88,
            )
        elif "nltest" in combined or "domain trust" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1482",
                "Domain trust enumeration (nltest) matching Discovery.",
                confidence=0.90,
            )
        elif "bloodhound" in combined or "sharphound" in combined or "active directory enumeration" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1087.002",
                "Active Directory account/group enumeration (BloodHound) matching Domain Account Discovery.",
                confidence=0.93,
            )
        elif "cmd.exe" in combined or "windows command shell" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1059.003",
                "Suspicious Windows command shell execution.",
                confidence=0.80,
            )
        elif "inject" in sig_lower or "createremotethread" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1055",
                "Suspicious process injection behavior matching Defense Evasion.",
                confidence=0.88,
            )
        elif "run key" in sig_lower or "currentversion\\run" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1547.001",
                "Registry Run key modification matching Persistence.",
                confidence=0.88,
            )
        elif "exploit" in sig_lower and "client" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1203",
                "Exploitation for client execution detected on endpoint.",
                confidence=0.85,
            )
        elif "remote service" in sig_lower and "exploit" in sig_lower:
            _add_unique(
                mappings,
                seen_ids,
                "T1210",
                "Exploitation of remote service detected.",
                confidence=0.85,
            )

    return mappings


def convert_to_alert_mitre_mappings(mappings: List[MitreTechniqueMapping]) -> List[MitreAttackMapping]:
    """Convert MitreTechniqueMapping list into the existing Pydantic MitreAttackMapping schema."""
    return [
        MitreAttackMapping(
            tactic_id=m.tactic_id,
            tactic_name=m.tactic_name,
            technique_id=m.technique_id,
            technique_name=m.technique_name,
            confidence=m.confidence,
        )
        for m in mappings
    ]
