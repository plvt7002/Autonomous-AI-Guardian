"""Transparent, deterministic Alert Severity scoring engine (0-100 scale)."""

from typing import Any, Dict, List, Optional
from aegis.intelligence.schemas import MitreTechniqueMapping, SeverityCalculation, ThreatIntelResult, ThreatVerdict
from aegis.schemas.alert import AlertSeverity, MitreAttackMapping


def calculate_alert_severity(
    verdict: str,
    detection_confidence: float = 0.8,
    anomaly_score: float = 0.0,
    threat_intel_results: Optional[List[ThreatIntelResult]] = None,
    mitre_mappings: Optional[List[Any]] = None,
) -> SeverityCalculation:
    """Calculate transparent 0-100 composite threat severity and map to AlertSeverity level.

    Formula Breakdown:
      1. Base Score (Verdict):
         - known_attack:    40.0 pts
         - unknown_anomaly: 35.0 pts
         - benign:           0.0 pts
      2. Detection Confidence:  up to +20.0 pts (confidence * 20.0)
      3. Anomaly Deviation:     up to +15.0 pts (anomaly_score * 15.0)
      4. Threat Intelligence:
         - Malicious IOC:       +25.0 pts
         - Suspicious IOC:      +15.0 pts
         - Known Benign IOC:    -10.0 pts
         - Unknown/Unavailable:   0.0 pts
      5. MITRE ATT&CK Impact:
         - Impact (TA0040) / C2 (TA0011):               +10.0 pts
         - Credential Access (TA0006) / Initial Access:  +8.0 pts
         - Discovery (TA0007):                           +5.0 pts
         - Other / Unmapped:                              0.0 pts

    Clamped strictly to [0.0, 100.0].
    """
    breakdown: Dict[str, float] = {}

    # 1. Base Score
    v_norm = verdict.lower().strip()
    if v_norm in ["known_attack", "attack"]:
        base_score = 40.0
    elif v_norm in ["unknown_anomaly", "anomaly"]:
        base_score = 35.0
    else:
        base_score = 0.0
    breakdown["base_verdict_score"] = base_score

    # 2. Detection Confidence (0 - 20)
    conf = max(0.0, min(1.0, float(detection_confidence)))
    conf_score = round(conf * 20.0, 2)
    breakdown["confidence_score"] = conf_score

    # 3. Anomaly Score (0 - 15)
    anom = max(0.0, min(1.0, float(anomaly_score)))
    anom_score = round(anom * 15.0, 2)
    breakdown["anomaly_score"] = anom_score

    # 4. Threat Intelligence Contribution (-10 to +25)
    ti_score = 0.0
    if threat_intel_results:
        verdicts = [r.verdict for r in threat_intel_results]
        if any(v in [ThreatVerdict.MALICIOUS, "malicious"] for v in verdicts):
            ti_score = 25.0
        elif any(v in [ThreatVerdict.SUSPICIOUS, "suspicious"] for v in verdicts):
            ti_score = 15.0
        elif all(v in [ThreatVerdict.BENIGN, "benign"] for v in verdicts):
            ti_score = -10.0
    breakdown["threat_intel_score"] = ti_score

    # 5. MITRE ATT&CK Contribution (0 to 10)
    mitre_score = 0.0
    if mitre_mappings:
        tactic_ids = set()
        for m in mitre_mappings:
            if hasattr(m, "tactic_id"):
                tactic_ids.add(m.tactic_id)
            elif isinstance(m, dict) and "tactic_id" in m:
                tactic_ids.add(m["tactic_id"])

        if "TA0040" in tactic_ids or "TA0011" in tactic_ids:  # Impact / C2
            mitre_score = 10.0
        elif "TA0006" in tactic_ids or "TA0001" in tactic_ids:  # Credential Access / Initial Access
            mitre_score = 8.0
        elif "TA0007" in tactic_ids:  # Discovery
            mitre_score = 5.0
        else:
            mitre_score = 3.0
    breakdown["mitre_tactic_score"] = mitre_score

    # Compute Total and Clamp
    raw_total = base_score + conf_score + anom_score + ti_score + mitre_score
    clamped_total = round(max(0.0, min(100.0, raw_total)), 1)

    # Severity Level Mapping
    if clamped_total >= 75.0:
        level = AlertSeverity.CRITICAL
    elif clamped_total >= 50.0:
        level = AlertSeverity.HIGH
    elif clamped_total >= 25.0:
        level = AlertSeverity.MEDIUM
    else:
        level = AlertSeverity.LOW

    formula_str = (
        f"Score = Base({base_score:.1f}) + Conf({conf_score:.1f}) + Anom({anom_score:.1f}) + "
        f"TI({ti_score:+.1f}) + MITRE({mitre_score:.1f}) = {clamped_total}/100 -> {level.value}"
    )

    return SeverityCalculation(
        score=clamped_total,
        level=level,
        breakdown=breakdown,
        formula=formula_str,
    )
