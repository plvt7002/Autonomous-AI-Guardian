"""Configuration-driven MITRE ATT&CK technique and tactic mapping engine.

Technique IDs and names are verified against the official MITRE ATT&CK Enterprise Matrix (v14.1).
"""

from typing import Any, Dict, List, Optional
from aegis.config.logging import get_logger
from aegis.intelligence.schemas import MitreTechniqueMapping
from aegis.schemas.alert import MitreAttackMapping

logger = get_logger("intelligence.attack_mapping")

# Official MITRE ATT&CK Enterprise Catalog
MITRE_ATTACK_CATALOG: Dict[str, Dict[str, Any]] = {
    "T1046": {
        "technique_name": "Network Service Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "description": "Adversaries may attempt to get a listing of services running on network hosts.",
        "url": "https://attack.mitre.org/techniques/T1046/",
    },
    "T1098": {
        "technique_name": "Account Manipulation",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "description": "Adversaries may manipulate accounts to maintain access to victim systems.",
        "url": "https://attack.mitre.org/techniques/T1098/",
    },
    "T1110": {
        "technique_name": "Brute Force",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries may use brute force techniques to attempt access to accounts.",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1110.001": {
        "technique_name": "Brute Force: Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "description": "Adversaries may systematically guess passwords to authenticate.",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
    },
    "T1498": {
        "technique_name": "Network Denial of Service",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "description": "Adversaries may perform Network DoS attacks to degrade or block the availability of targeted services.",
        "url": "https://attack.mitre.org/techniques/T1498/",
    },
    "T1498.001": {
        "technique_name": "Network Denial of Service: Direct Network Flood",
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "description": "Adversaries may flood targets with volumetric network traffic (SYN flood, UDP flood, ICMP flood).",
        "url": "https://attack.mitre.org/techniques/T1498/001/",
    },
    "T1190": {
        "technique_name": "Exploit Public-Facing Application",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "description": "Adversaries may attempt to exploit vulnerabilities in Internet-facing software or web applications.",
        "url": "https://attack.mitre.org/techniques/T1190/",
    },
    "T1071": {
        "technique_name": "Application Layer Protocol",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols to blend in with normal network traffic.",
        "url": "https://attack.mitre.org/techniques/T1071/",
    },
    "T1071.001": {
        "technique_name": "Application Layer Protocol: Web Protocols",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "description": "Adversaries may communicate using application layer web protocols (HTTP/HTTPS) for C2.",
        "url": "https://attack.mitre.org/techniques/T1071/001/",
    },
    "T1572": {
        "technique_name": "Protocol Tunneling",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "description": "Adversaries may tunnel network communication and C2 traffic over non-standard protocols.",
        "url": "https://attack.mitre.org/techniques/T1572/",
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
                if tid in MITRE_ATTACK_CATALOG and tid not in seen_ids:
                    cat = MITRE_ATTACK_CATALOG[tid]
                    mappings.append(
                        MitreTechniqueMapping(
                            technique_id=tid,
                            technique_name=cat["technique_name"],
                            tactic_id=cat["tactic_id"],
                            tactic_name=cat["tactic_name"],
                            rationale=rule["rationale"],
                            confidence=rule["confidence"],
                            source="MITRE ATT&CK",
                        )
                    )
                    seen_ids.add(tid)

    # 2. Check behavioral anomalies without explicit known attack label
    if not mappings and verdict == "unknown_anomaly":
        # Check feature heuristics if available
        features = features or {}
        pkt_count = features.get("total_fwd_packets", 0) + features.get("total_backward_packets", 0)
        bytes_per_s = features.get("flow_bytes_per_s", 0)
        syn_count = features.get("syn_flag_count", 0)
        rst_count = features.get("rst_flag_count", 0)

        if syn_count > 0 and rst_count > 0:
            cat = MITRE_ATTACK_CATALOG["T1046"]
            mappings.append(
                MitreTechniqueMapping(
                    technique_id="T1046",
                    technique_name=cat["technique_name"],
                    tactic_id=cat["tactic_id"],
                    tactic_name=cat["tactic_name"],
                    rationale="Behavioral anomaly exhibits TCP SYN-RST probe characteristics indicative of Network Service Discovery.",
                    confidence=0.75,
                    source="MITRE ATT&CK",
                )
            )
        elif bytes_per_s > 1000000 or pkt_count > 500:
            cat = MITRE_ATTACK_CATALOG["T1498"]
            mappings.append(
                MitreTechniqueMapping(
                    technique_id="T1498",
                    technique_name=cat["technique_name"],
                    tactic_id=cat["tactic_id"],
                    tactic_name=cat["tactic_name"],
                    rationale="Behavioral anomaly exhibits volumetric packet/byte rates deviating strongly from baseline.",
                    confidence=0.70,
                    source="MITRE ATT&CK",
                )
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
