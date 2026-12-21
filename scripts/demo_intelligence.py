#!/usr/bin/env python3
"""Threat Intelligence and MITRE ATT&CK Enrichment Demonstration CLI for AEGIS.

Demonstrates:
  Detection Result → IOC Extraction → Local Cache Lookup → MITRE ATT&CK → Severity Engine → Enriched Alert

NOTICE:
  This demonstration uses synthetic local intelligence explicitly tagged as [DEMO / SYNTHETIC].
  It operates completely offline with zero external network dependencies.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.config.logging import setup_logging
from aegis.detection.inference import AegisDetectionEngine
from aegis.intelligence.cache import SQLiteIOCCache
from aegis.intelligence.enrich import ThreatIntelEnricher
from aegis.streaming.serializers import CustomJSONEncoder


def main():
    setup_logging()

    print("================================================================================")
    print("🛡️ AEGIS THREAT INTELLIGENCE & MITRE ATT&CK ENRICHMENT DEMO")
    print("   [DEMO / SYNTHETIC INTELLIGENCE — OFFLINE EXECUTION]")
    print("================================================================================")

    # 1. Initialize Detection and Intelligence engines
    print("⚙️ Initializing Detection Engine and SQLite IOC Cache...")
    engine = AegisDetectionEngine.load_from_models_dir()
    cache = SQLiteIOCCache.get_instance()
    cache.seed_demo_intelligence()
    enricher = ThreatIntelEnricher(cache=cache)

    # 2. Simulated Incoming Threat Event with Synthetic Testnet IOC (RFC 5737)
    sample_event = {
        "event_id": "demo-evt-recon-50",
        "features": {
            "destination_port": 4444,
            "flow_duration": 45,
            "total_fwd_packets": 2,
            "total_backward_packets": 0,
            "total_length_of_fwd_packets": 80,
            "total_length_of_bwd_packets": 0,
            "syn_flag_count": 1,
            "rst_flag_count": 1,
            "packet_length_mean": 44.0,
            "average_packet_size": 44.0,
        },
        "metadata": {
            "src_ip": "203.0.113.50",
            "dst_ip": "10.0.0.15",
            "protocol": "TCP",
            "description": "Multi-Port Syn-Rst Probe from external infrastructure",
        },
    }

    print("\n📥 [INGESTION] Received Telemetry Event:")
    print(f"   • Event ID:        {sample_event['event_id']}")
    print(f"   • Source IP (IOC): {sample_event['metadata']['src_ip']} [Synthetic Benchmark IOC]")
    print(f"   • Destination:     {sample_event['metadata']['dst_ip']}:{sample_event['features']['destination_port']}")
    print(f"   • Protocol:        {sample_event['metadata']['protocol']}")

    # 3. Detection Phase
    t_ingest = time.perf_counter()
    det_result = engine.detect_event(sample_event["features"], event_id=sample_event["event_id"])
    t_detect = time.perf_counter()
    detection_latency_ms = (t_detect - t_ingest) * 1000.0

    print("\n🔍 [STAGE 1: DETECTION ENGINE]")
    print(f"   • Verdict:             {det_result.verdict.upper()}")
    print(f"   • Classified Attack:   {det_result.attack_type}")
    print(f"   • Model Confidence:    {det_result.confidence * 100:.1f}%")
    print(f"   • Anomaly Score:       {det_result.anomaly_score * 100:.1f}%")
    print(f"   • Detection Latency:   {detection_latency_ms:.2f} ms")

    # 4. Conversion to Alert
    alert = det_result.to_alert()
    if alert is None:
        print("❌ Event evaluated as benign; no alert generated.")
        return

    # Attach network context
    alert.metadata["src_ip"] = sample_event["metadata"]["src_ip"]
    alert.metadata["dst_ip"] = sample_event["metadata"]["dst_ip"]
    alert.metadata["network_context"] = sample_event["metadata"]

    # 5. Enrichment Phase (IOC Extraction -> Local Cache -> MITRE ATT&CK -> Severity Engine)
    t_enrich_start = time.perf_counter()
    enriched_alert = enricher.enrich(alert)
    t_enrich_end = time.perf_counter()
    enrichment_latency_ms = (t_enrich_end - t_enrich_start) * 1000.0

    print("\n🧠 [STAGE 2: THREAT INTELLIGENCE ENRICHMENT]")
    if enriched_alert.threat_intel:
        ti = enriched_alert.threat_intel
        print(f"   • Indicator Value:     {ti.source_ip}")
        print(f"   • Source/Provider:     LOCAL_DEMO_INTELLIGENCE (Local Cache)")
        print(f"   • Reputation Score:    {ti.reputation_score:.1f}/100")
        print(f"   • Associated Actors:   {', '.join(ti.threat_actors) if ti.threat_actors else 'None'}")
        print("   • Observed Evidence:")
        for ev in ti.ioc_matches:
            print(f"       - {ev}")

    print("\n🗺️ [STAGE 3: MITRE ATT&CK FRAMEWORK MAPPING]")
    for m in enriched_alert.mitre_attack:
        print(f"   • [{m.technique_id}] {m.technique_name}")
        print(f"       Tactic:     {m.tactic_name} ({m.tactic_id})")
        print(f"       Confidence: {m.confidence * 100:.0f}%")

    enrich_meta = enriched_alert.metadata.get("enrichment", {})
    print("\n⚖️ [STAGE 4: COMPOSITE SEVERITY SCORING ENGINE]")
    print(f"   • Numeric Severity:    {enrich_meta.get('severity_score', 'N/A')}/100")
    print(f"   • Final Alert Level:   {enriched_alert.severity.value}")
    print(f"   • Scoring Formula:     {enrich_meta.get('severity_formula')}")
    print(f"   • Enrichment Latency:  {enrichment_latency_ms:.2f} ms")

    print("\n🚨 [STAGE 5: FINAL ENRICHED ALERT JSON]")
    print(f"   • Alert ID:            {enriched_alert.id}")
    print(f"   • Event ID:            {enriched_alert.event_id}")
    print(f"   • Alert Status:        {enriched_alert.status.value}")
    print(f"   • Title:               {enriched_alert.title}")

    print("\n================================================================================")
    print("✅ PHASE 4 THREAT INTELLIGENCE & MITRE ENRICHMENT DEMO COMPLETE")
    print("================================================================================")


if __name__ == "__main__":
    main()
