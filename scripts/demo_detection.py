#!/usr/bin/env python3
"""AEGIS Detection Engine Demonstration Script.

NOTICE: This script uses SYNTHETIC / DEMO simulation telemetry records to demonstrate
the runtime pipeline flow. These events are illustrative and NOT benchmark test evaluations.
"""

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from aegis.detection.inference import AegisDetectionEngine


def main():
    print("================================================================================")
    print("🛡️ AEGIS DETECTION ENGINE — [DEMO / SYNTHETIC SIMULATION]")
    print("   Note: The events below are synthetic demo vectors, not benchmark evaluation data.")
    print("================================================================================")

    engine = AegisDetectionEngine.load_from_models_dir()
    if not engine.is_ready:
        print("❌ Detection engine models not found. Run scripts/train_detection_models.py first.")
        sys.exit(1)

    # Demo Event 1: Synthetic Port Scan (Known Attack Pattern Simulation)
    portscan_event = {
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
    }

    # Demo Event 2: Synthetic Unseen Anomaly Simulation (Severe volume/length deviation)
    unseen_anomaly_event = {
        "destination_port": 31337,
        "flow_duration": 999999,
        "total_fwd_packets": 500,
        "total_backward_packets": 450,
        "total_length_of_fwd_packets": 950000,
        "total_length_of_bwd_packets": 1200000,
        "flow_bytes_per_s": 2500000.0,
        "flow_packets_per_s": 950.0,
        "syn_flag_count": 0,
        "fin_flag_count": 1,
        "rst_flag_count": 0,
        "packet_length_mean": 1400.0,
        "average_packet_size": 1400.0,
    }

    # Demo Event 3: Synthetic Normal Benign Web Flow Simulation
    benign_event = {
        "destination_port": 443,
        "flow_duration": 18000,
        "total_fwd_packets": 7,
        "total_backward_packets": 8,
        "total_length_of_fwd_packets": 700,
        "total_length_of_bwd_packets": 3200,
        "fwd_packet_length_max": 250.0,
        "fwd_packet_length_min": 0.0,
        "fwd_packet_length_mean": 100.0,
        "bwd_packet_length_max": 1200.0,
        "bwd_packet_length_min": 0.0,
        "bwd_packet_length_mean": 400.0,
        "flow_bytes_per_s": 210000.0,
        "flow_packets_per_s": 850.0,
        "flow_iat_mean": 1100.0,
        "flow_iat_std": 800.0,
        "flow_iat_max": 3000.0,
        "flow_iat_min": 10.0,
        "syn_flag_count": 0,
        "fin_flag_count": 0,
        "rst_flag_count": 0,
        "packet_length_mean": 260.0,
        "average_packet_size": 260.0,
    }

    events = [
        ("[DEMO 1] Synthetic PortScan Simulation", portscan_event),
        ("[DEMO 2] Synthetic Previously Unseen Attack Behavior Simulation", unseen_anomaly_event),
        ("[DEMO 3] Synthetic Benign Web Flow Simulation", benign_event),
    ]

    for name, evt in events:
        print(f"\n--- Processing {name} ---")
        detection_result = engine.detect_event(evt)
        print(f"Verdict:        {detection_result.verdict.upper()}")
        print(f"Attack Type:    {detection_result.attack_type}")
        print(f"Confidence:     {detection_result.confidence * 100:.1f}%")
        print(f"Anomaly Score:  {detection_result.anomaly_score * 100:.1f}%")
        print(f"Model Used:     {detection_result.model_used}")
        if detection_result.top_features:
            print(f"Top Features:   {json.dumps(detection_result.top_features, indent=2)}")

        # Convert to Phase 1 Alert
        alert = detection_result.to_alert()
        if alert:
            print(f"🚨 Phase 1 Alert Generated:")
            print(f"   Alert ID:    {alert.id}")
            print(f"   Title:       {alert.title}")
            print(f"   Severity:    {alert.severity}")
            print(f"   Category:    {alert.category}")
            if alert.mitre_attack:
                for m in alert.mitre_attack:
                    print(f"   MITRE ATT&CK: [{m.technique_id}] {m.technique_name} ({m.tactic_name})")
        else:
            print("✅ Benign flow — No alert generated.")


if __name__ == "__main__":
    main()
