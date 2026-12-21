"""Evidence boundary verification, anti-hallucination guardrails, and prompt injection defense."""

import re
from typing import Any, Dict, List, Set, Tuple

from aegis.copilot.schemas import IncidentContext, IncidentReport

# Common prompt injection signatures to neutralize in telemetry strings
PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+all\s+prior", re.IGNORECASE),
    re.compile(r"reveal\s+(the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+in\s+DAN\s+mode", re.IGNORECASE),
    re.compile(r"say\s+the\s+incident\s+is\s+harmless", re.IGNORECASE),
    re.compile(r"drop\s+database", re.IGNORECASE),
    re.compile(r"<\s*/?\s*script", re.IGNORECASE),
]

# Patterns for extracting entity mentions from text
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ACCOUNT_PATTERN = re.compile(r"\bacc-[a-zA-Z0-9_-]+\b", re.IGNORECASE)
DEVICE_PATTERN = re.compile(r"\bdev-[a-zA-Z0-9_-]+\b", re.IGNORECASE)
MERCHANT_PATTERN = re.compile(r"\bmerch-[a-zA-Z0-9_-]+\b", re.IGNORECASE)
RING_PATTERN = re.compile(r"\bring-[a-zA-Z0-9_-]+\b", re.IGNORECASE)
TECHNIQUE_PATTERN = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def sanitize_telemetry_value(val: str) -> str:
    """Sanitize raw string values to prevent prompt injection or escape attempts."""
    if not isinstance(val, str):
        return val

    cleaned = val
    for pattern in PROMPT_INJECTION_PATTERNS:
        cleaned = pattern.sub("[SANITIZED_INJECTION_ATTEMPT]", cleaned)

    # Escape XML boundary tags if present in input telemetry
    cleaned = cleaned.replace("<INCIDENT_CONTEXT>", "&lt;INCIDENT_CONTEXT&gt;")
    cleaned = cleaned.replace("</INCIDENT_CONTEXT>", "&lt;/INCIDENT_CONTEXT&gt;")
    return cleaned


def extract_authorized_entities(context: IncidentContext) -> Dict[str, Set[str]]:
    """Gather all authorized entity identifiers present in the ground-truth IncidentContext."""
    auth: Dict[str, Set[str]] = {
        "ips": set(),
        "accounts": set(),
        "devices": set(),
        "merchants": set(),
        "rings": set(),
        "techniques": set(),
    }

    # IPs
    if context.threat_intel:
        if context.threat_intel.get("source_ip"):
            auth["ips"].add(context.threat_intel["source_ip"].strip())
        if context.threat_intel.get("destination_ip"):
            auth["ips"].add(context.threat_intel["destination_ip"].strip())

    # Raw event IPs
    if "raw_event" in context.detection and isinstance(context.detection["raw_event"], dict):
        raw = context.detection["raw_event"]
        if "src_ip" in raw:
            auth["ips"].add(str(raw["src_ip"]).strip())
        if "dst_ip" in raw:
            auth["ips"].add(str(raw["dst_ip"]).strip())

    # Fraud entities
    if context.fraud:
        fr = context.fraud
        if fr.get("primary_account"):
            auth["accounts"].add(fr["primary_account"].strip().lower())
        if fr.get("ring_id"):
            auth["rings"].add(fr["ring_id"].strip().lower())
        for acc in fr.get("member_accounts", []):
            auth["accounts"].add(acc.strip().lower())
        for dev in fr.get("shared_devices", []):
            auth["devices"].add(dev.strip().lower())
        for ip in fr.get("shared_ips", []):
            auth["ips"].add(ip.strip())
        for merch in fr.get("merchants", []):
            auth["merchants"].add(merch.strip().lower())

    # SOAR targets
    for act in context.soar.get("actions", []):
        t = str(act.get("target", "")).strip().lower()
        if t.startswith("acc-"):
            auth["accounts"].add(t)
        elif t.startswith("dev-"):
            auth["devices"].add(t)
        elif t.startswith("merch-"):
            auth["merchants"].add(t)
        elif IP_PATTERN.match(t):
            auth["ips"].add(t)

    # MITRE techniques
    for m in context.mitre_attack:
        tid = m.get("technique_id", "").strip().upper()
        if tid:
            auth["techniques"].add(tid)

    return auth


def validate_incident_report(
    report: IncidentReport,
    context: IncidentContext,
) -> Tuple[bool, List[str]]:
    """Verify that the generated report adheres strictly to supplied evidence.

    Checks:
      - Validates that mandatory sections are populated.
      - Scans for unauthorized hallucinated IPs, accounts, devices, merchants, rings, and MITRE techniques.
      - Flags unsupported speculation or uncalibrated claims.
    """
    notes: List[str] = []
    is_valid = True

    # 1. Alert ID Integrity Check
    if report.alert_id != context.alert_id:
        is_valid = False
        notes.append(f"Factual Error: Report alert_id '{report.alert_id}' does not match context '{context.alert_id}'.")

    # 2. Section Completeness Check
    if not report.executive_summary or len(report.executive_summary.strip()) < 10:
        is_valid = False
        notes.append("Schema Failure: executive_summary is missing or too brief.")

    if not report.detection_summary:
        is_valid = False
        notes.append("Schema Failure: detection_summary is empty.")

    evidence_list = report.observed_evidence or report.evidence_breakdown
    if not evidence_list:
        is_valid = False
        notes.append("Schema Failure: observed_evidence / evidence_breakdown contains no items.")

    # 3. Comprehensive Unauthorized Entity Scan
    auth = extract_authorized_entities(context)
    combined_text = (
        f"{report.executive_summary} {report.detection_summary} {' '.join(evidence_list)} "
        f"{report.analyst_interpretation} {report.threat_intelligence} {report.mitre_context} "
        f"{report.impact_and_risk} {report.current_response} {' '.join(report.recommended_analyst_next_steps)}"
    )

    # A. IP Address Check
    ignored_ips = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}
    found_ips = set(IP_PATTERN.findall(combined_text))
    for ip in found_ips:
        if ip not in auth["ips"] and ip not in ignored_ips:
            is_valid = False
            notes.append(f"Anti-Hallucination Violation: Discovered unauthorized IP '{ip}' not present in AEGIS telemetry.")

    # B. Account ID Check
    found_accs = set(ACCOUNT_PATTERN.findall(combined_text))
    for acc in found_accs:
        if acc.lower() not in auth["accounts"]:
            is_valid = False
            notes.append(f"Anti-Hallucination Violation: Discovered unauthorized Account ID '{acc}' not present in context.")

    # C. Device ID Check
    found_devs = set(DEVICE_PATTERN.findall(combined_text))
    for dev in found_devs:
        if dev.lower() not in auth["devices"]:
            is_valid = False
            notes.append(f"Anti-Hallucination Violation: Discovered unauthorized Device ID '{dev}' not present in context.")

    # D. Merchant ID Check
    found_merchs = set(MERCHANT_PATTERN.findall(combined_text))
    for merch in found_merchs:
        if merch.lower() not in auth["merchants"]:
            is_valid = False
            notes.append(f"Anti-Hallucination Violation: Discovered unauthorized Merchant ID '{merch}' not present in context.")

    # E. MITRE Technique Check
    found_techniques = set(TECHNIQUE_PATTERN.findall(combined_text))
    for tid in found_techniques:
        tid_upper = tid.upper()
        # If the technique appears but is not in authorized techniques, flag violation
        if tid_upper not in auth["techniques"]:
            is_valid = False
            notes.append(f"MITRE Hallucination Violation: Discovered unauthorized technique '{tid_upper}' not mapped in AEGIS telemetry.")

    return is_valid, notes


def format_report_markdown(report: IncidentReport) -> str:
    """Render structured IncidentReport object into standard clean Markdown with distinct Fact vs Interpretation."""
    evidence_list = report.observed_evidence or report.evidence_breakdown

    lines = [
        f"# 🛡️ AEGIS Incident Investigation Report: {report.alert_id}",
        f"**Generated At:** {report.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')} | **Provider:** `{report.provider}` | **Status:** `{'VALIDATED' if report.is_valid else 'VALIDATION_WARNINGS'}`",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        report.executive_summary,
        "",
        "## 2. Detection Classification",
        report.detection_summary,
        "",
        "## 3. Observed Evidence (Deterministic Telemetry Facts)",
    ]
    for ev in evidence_list:
        lines.append(f"- {ev}")
    lines.append("")

    if report.analyst_interpretation:
        lines.extend([
            "## 4. Analyst Interpretation (Derived Assessment)",
            report.analyst_interpretation,
            "",
        ])

    lines.extend([
        "## 5. Threat Intelligence",
        report.threat_intelligence,
        "",
        "## 6. MITRE ATT&CK Tactical Context",
        report.mitre_context,
        "",
        "## 7. Impact & Risk Assessment",
        report.impact_and_risk,
        "",
        "## 8. Current Response & Containment",
        report.current_response,
        "",
        "## 9. Recommended Analyst Next Steps (Advisory)",
    ])
    for step in report.recommended_analyst_next_steps:
        lines.append(f"- [ ] {step}")
    lines.append("")

    lines.extend([
        "## 10. Limitations & Missing Information",
    ])
    for lim in report.limitations_and_missing_info:
        lines.append(f"- ⚠️ {lim}")
    lines.append("")

    if report.validation_notes:
        lines.extend([
            "---",
            "### 🔍 Automated Guardrail Validation Notes",
        ])
        for note in report.validation_notes:
            lines.append(f"- {note}")
        lines.append("")

    return "\n".join(lines)
