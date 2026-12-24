# TRACE — Telemetry Reconstruction & Autonomous Correlation Engine

**TRACE** (Telemetry Reconstruction & Autonomous Correlation Engine) is a multi-source Security Operations Center (SOC) alert correlation and attack-path reconstruction platform built on **FastAPI**, **NetworkX**, and **React** (`@xyflow/react`). It ingests heterogeneous firewall, authentication, DNS, and endpoint telemetry into a unified schema, collapses alert storms via entity-aware deduplication, maps events onto the MITRE ATT&CK kill chain, reconstructs causal directed acyclic attack graphs (DAGs), generates evidence-bounded incident narratives, and stages human-approvable SOAR containment playbooks.

---

## Core Capabilities

- **Multi-Source Telemetry Normalization (`backend/ingestion/`, `backend/parsers/`)**  
  Normalizes raw CSV, JSON, and JSONL logs across four telemetry sources — `firewall`, `auth`, `dns`, and `endpoint` — into a strict `NormalizedSecurityEvent` schema with parsers for CIC-IDS2017, UNSW-NB15, OTRF Mordor (Sysmon / Windows Security), and pre-normalized JSONL streams.
- **Entity-Aware Deduplication & Noise Suppression (`backend/core/clustering.py`)**  
  Two-stage sliding-window clustering (`window_seconds=300`, `entity_window_seconds=900` by default) merges repetitive alerts into deterministic SHA-256 `AlertCluster` objects, preserves all underlying `event_id` references, elevates cluster severity to the maximum observed level, and suppresses routine `LOW`/`MEDIUM` scanner/benign signatures while preserving entity-linked `LOW` telemetry.
- **MITRE ATT&CK Kill-Chain Mapping (`aegis/intelligence/attack_mapping.py`)**  
  Maps alerts and telemetry signatures to MITRE ATT&CK tactics and techniques (Enterprise Matrix v14.1) and orders them across seven normalized cyber kill-chain stages:
  1. Reconnaissance / Discovery
  2. Initial Access / Execution
  3. Command and Control
  4. Credential Access
  5. Lateral Movement
  6. Persistence / Defense Evasion
  7. Collection / Exfiltration / Impact
- **Causal DAG Attack-Path Reconstruction (`backend/core/attack_graph.py`)**  
  Builds a valid directed acyclic graph (`networkx.DiGraph`) linking correlated signal clusters strictly by temporal ordering, entity pivots (shared IPs, hosts, users, or processes), and kill-chain stage progression. Outputs React Flow JSON (`nodes`, `edges`, `timeline`, and `root_cause_summary`). No synthetic fallback edges are fabricated when source data omits IP or host entities.
- **Evidence-Bounded Copilot Narrative Synthesis (`backend/core/copilot_bridge.py`, `aegis/copilot/`)**  
  Explicitly discloses which narrative provider generated the summary:
  - `HttpLLMProvider`: activated only when a valid `COPILOT_API_KEY` or `OPENAI_API_KEY` is configured in `.env`.
  - `OfflineTemplateProvider`: deterministic offline fallback used whenever no key is configured, when upstream requests fail, or when LLM output fails evidence-bounded guardrails.
- **Human-Approvable SOAR Containment (`backend/core/soar_bridge.py`, `aegis/soar/`)**  
  Translates reconstructed attack-chain entities into sandboxed containment playbooks supporting:
  - `BLOCK_IP` — perimeter block on attacker / exfiltration IPs (automated)
  - `ISOLATE_HOST` — isolate compromised internal hosts (analyst approval required)
  - `DISABLE_USER` — disable compromised accounts (analyst approval required)
  - `MFA_REQUIRED` — enforce MFA step-up on impacted accounts (automated)
  - `NOTIFY` — analyst notification action

---

## Dashboard Preview

Screenshots of the TRACE SOC Workbench (`docs/screenshots/`):

| Overview | Attack Graph |
| :---: | :---: |
| ![TRACE Overview Dashboard](docs/screenshots/overview.png) | ![TRACE Causal Attack Graph](docs/screenshots/attack_graph.png) |

| SOAR Containment | Benchmark Evaluation |
| :---: | :---: |
| ![TRACE SOAR Containment Playbooks](docs/screenshots/containment.png) | ![TRACE Validation Benchmarks](docs/screenshots/benchmarks.png) |

---

## System Architecture

```mermaid
flowchart LR
    subgraph Sources["Telemetry Sources"]
        S1["Firewall / NetFlow (CIC-IDS2017, UNSW-NB15)"]
        S2["Auth & Endpoint (OTRF Mordor JSON)"]
        S3["Multi-Source Replay / Custom Upload"]
    end

    subgraph Backend["FastAPI Correlation Backend (backend.main:app)"]
        ING["Ingestion & Parsers (NormalizedSecurityEvent)"]
        CL["Entity-Aware Clustering (backend/core/clustering.py)"]
        MIT["MITRE ATT&CK Mapper (Stages 1-7)"]
        DAG["NetworkX Causal DAG (backend/core/attack_graph.py)"]
        COP["Copilot Bridge (HttpLLMProvider / OfflineTemplateProvider)"]
        SOAR["SOAR Engine (BLOCK_IP, ISOLATE_HOST, DISABLE_USER, MFA_REQUIRED, NOTIFY)"]
    end

    subgraph UI["React SOC Workbench (@xyflow/react)"]
        GRAPH["Attack Graph Canvas"]
        TIME["Timeline & Narrative Panel"]
        PLAY["SOAR Approval Panel"]
        MET["Validation Metrics Tab"]
    end

    S1 --> ING
    S2 --> ING
    S3 --> ING
    ING --> CL
    CL --> MIT
    MIT --> DAG
    DAG --> COP
    DAG --> SOAR
    DAG --> GRAPH
    COP --> TIME
    SOAR --> PLAY
    CL --> MET
    DAG --> MET
```

---

## Quickstart

### Option 1: Local Development

Start the FastAPI backend (port `8000`):

```bash
./scripts/run_dev.sh api
```

In a second terminal, start the React workbench (Vite dev server on port `5173`):

```bash
npm --prefix frontend run dev
```

- **SOC Workbench UI:** `http://localhost:5173`
- **FastAPI Interactive Docs:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

### Option 2: Docker Compose

Build and start both the FastAPI backend and the Nginx-served React frontend with one command:

```bash
docker compose up --build
```

- **SOC Workbench UI:** `http://localhost:3000`
- **FastAPI Interactive Docs:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

---

## Datasets & Provenance Disclosure

Every benchmark preset in the workbench and CLI harness is explicitly labeled as **real** or **simulated**:

| Dataset | Preset ID | Provenance | Source & Notes |
| :--- | :--- | :---: | :--- |
| **CIC-IDS2017** | `cicids2017` | `real` | Canadian Institute for Cybersecurity, University of New Brunswick. Balanced deterministic slice across 7 official capture CSVs in `data/raw/`. **Standard 79-column exports omit IP and host columns**, so entity-based graph pivoting cannot form edges without inventing links. |
| **UNSW-NB15** | `unsw_nb15` | `real` | UNSW Canberra Cyber. Official `UNSW_NB15_testing-set.csv` in `data/raw/`. **Standard 45-column split omits source/destination IP and host columns** (`is_sm_ips_ports` is a boolean flag, not an IP address). |
| **OTRF Mordor / Security Datasets** | `mordor_real` | `real` | Real `mordor_covenant_smb_CreateRequest.json` Sysmon & Windows Security JSON capture in `data/raw/`. Contains host, user, and IP telemetry enabling causal edge reconstruction. |
| **Multi-Source APT Replay** | `mordor_apt` | `simulated` | Synthetic 5,395-event multi-stage intrusion burst (`data/replay/multistage_attack_burst.jsonl`, ground truth in `data/replay/multistage_attack_ground_truth.json`, deterministic seed `2026`). Covers 125 campaign events across 7 kill-chain stages mixed with 5,270 background noise events. |

---

## Benchmark Evaluation

Numbers below are reproduced verbatim from `.venv/bin/python evaluate.py --include-simulated` (with default `--benign-limit 2000 --per-attack-limit 150`, `window_seconds=300`, `entity_window_seconds=900`):

| Dataset | Provenance | Raw Alerts | Clustered Incidents | Alert Compression Ratio | Stage Recall (GT) / Preservation | MITRE Mapping Agreement (Rule-Aligned) | Correlation Runtime (ms) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CIC-IDS2017 Balanced Multi-Attack Slice (7 CSVs) | real | 3713 | 28 (14 sig / 14 noise) | 132.61x (99.25%) | 100.00% (6/6 preserv.) | 100.00% (1718/1718) | 4.577 |
| UNSW-NB15 Real CSV (UNSW_NB15_testing-set.csv) | real | 3244 | 17 (14 sig / 3 noise) | 190.82x (99.48%) | 100.00% (5/5 preserv.) | 100.00% (1244/1244) | 4.282 |
| OTRF Mordor Real Capture (mordor_covenant_smb_CreateRequest.json) | real | 506 | 32 (32 sig / 0 noise) | 15.81x (93.68%) | 100.00% (4/4 preserv.) | 100.00% (419/419) | 2.356 |
| Multi-Source APT Replay (Simulated) | simulated | 5395 | 104 (88 sig / 16 noise) | 51.88x (98.07%) | 100.00% (7/7 GT recall) | 100.00% (1704/1704) | 21.883 |

### Graph Topology & Data Notes
| Dataset | Nodes | Edges | Valid DAG | Detected Stages | Notes |
| :--- | ---: | ---: | :---: | :--- | :--- |
| CIC-IDS2017 Balanced Multi-Attack Slice (7 CSVs) | 14 | 0 | Yes | [1, 2, 3, 4, 5, 7] | No IP columns in source CSV; No host column in source CSV |
| UNSW-NB15 Real CSV (UNSW_NB15_testing-set.csv) | 14 | 0 | Yes | [1, 2, 5, 6, 7] | No IP columns in source CSV; No host column in source CSV |
| OTRF Mordor Real Capture (mordor_covenant_smb_CreateRequest.json) | 32 | 53 | Yes | [3, 4, 5, 6] | OK |
| Multi-Source APT Replay (Simulated) | 88 | 147 | Yes | [1, 2, 3, 4, 5, 6, 7] | OK |

### Honest Known Gaps & Methodological Notes

- **IP-less CSV exports are NetFlow clustering & MITRE benchmarks (0 edges):** Standard 79-column CIC-IDS2017 and 45-column UNSW-NB15 CSV splits omit source/destination IP and host identifiers. Rather than synthesizing fake entity links or ungrounded temporal edges, `build_attack_graph` reports `0` edges on those datasets while still producing clustered stage nodes and valid DAGs. Real host/network telemetry with entity identifiers (such as OTRF Mordor JSON: 32 nodes, 53 edges) and the simulated multi-source APT replay (88 nodes, 147 edges) provide connected causal paths and SOAR containment actions.
- **MITRE Mapping Agreement (Rule-Aligned) scope:** Deterministic parser-to-mapper ATT&CK Enterprise v14.1 validation comparing `map_event_to_mitre()` against parser label maps (not an independent human-annotated technique corpus). Similarly, **Stage Recall (GT)** is computed against the external `data/replay/multistage_attack_ground_truth.json` file only for `multistage_replay`, while real public datasets without an external campaign ground-truth file are reported explicitly as **Stage Preservation Rate** (`preserv.`).

---

## API Endpoints (`backend.main:app`)

| Method | Path | Description |
| :---: | :--- | :--- |
| `GET` | `/` | Backend root metadata and documentation links |
| `GET` | `/health` | Health check and ingested event count (also mounted at `/api/v1/health`) |
| `POST` | `/api/ingest` | Ingest normalized events, dataset preset (`mordor_apt`, `mordor_real`, `cicids2017`, `unsw_nb15`), or local file and run full correlation + DAG + SOAR pipeline |
| `POST` | `/api/ingest/upload` | Upload custom JSON, JSONL, or CSV telemetry with automatic or explicit parser selection |
| `GET` | `/api/attack-graph` | Retrieve reconstructed causal attack graph (React Flow JSON), timeline, root-cause narrative, and staged playbook actions |
| `POST` | `/api/playbook/approve` | Approve or reject a pending SOAR containment action (`action_id`, `approved_by`, `decision`, `reason`) |
| `GET` | `/api/metrics` | Validation metrics: alert compression, attack-stage recall, MITRE mapping accuracy, runtime breakdown, and SOAR containment counts |
| `GET` | `/api/v1/events` | Query normalized events (`source_type`, `severity`, `mitre_technique`, `host`, `user`, `limit`, `offset`) |
| `GET` | `/api/v1/events/stats` | Aggregated statistics over the normalized event store |
| `POST` | `/api/v1/events/ingest` | Push a list of pre-normalized `NormalizedSecurityEvent` records |
| `POST` | `/api/v1/ingest/{parser_name}` | Parse and ingest a local file via `cicids2017`, `unsw_nb15`, or `mordor` parser |
| `POST` | `/api/v1/replay/load` | Load the bundled multi-stage replay JSONL dataset |
| `DELETE` | `/api/v1/events` | Clear the in-memory normalized event store |
| `GET` | `/api/v1/mitre/catalog` | Return the retained MITRE ATT&CK catalog |
| `POST` | `/api/v1/mitre/map` | Map an attack type/verdict/features payload to MITRE ATT&CK techniques |
| `GET` | `/api/v1/soar/status` | SOAR engine status, active playbooks, and sandbox containment counts |
| `POST` | `/api/v1/soar/evaluate` | Evaluate SOAR playbooks against an alert |
| `GET` | `/api/v1/soar/actions` | List logged SOAR mitigation actions (filterable by `status`) |
| `POST` | `/api/v1/soar/actions/{action_id}/approve` | Approve a pending SOAR action |
| `POST` | `/api/v1/soar/actions/{action_id}/reject` | Reject a pending SOAR action |
| `GET` | `/api/v1/copilot/status` | Active Copilot provider (`HttpLLMProvider` vs `OfflineTemplateProvider`) and disclosure |
| `POST` | `/api/v1/copilot/summarize` | Generate an evidence-bounded incident narrative for an alert |

---

## Copilot Configuration (`.env`)

By default, TRACE runs offline using `OfflineTemplateProvider`. To enable live LLM summarization via `HttpLLMProvider`, configure either `COPILOT_API_KEY` or `OPENAI_API_KEY` in `.env` (placeholder values such as `mock` or `sk-placeholder` are ignored automatically):

```env
COPILOT_API_KEY=your-real-api-key
# or OPENAI_API_KEY=your-real-api-key
COPILOT_MODEL=gpt-4o-mini
COPILOT_API_URL=https://api.openai.com/v1/chat/completions
COPILOT_TIMEOUT_SECONDS=10.0
```

If an upstream LLM call fails or its output fails guardrail validation, the bridge falls back to `OfflineTemplateProvider` and records the fallback reason in the API response's `disclosure` field.

---

## Testing & Verification

```bash
# Run unit and integration test suite
.venv/bin/python -m pytest -v

# Benchmark real public datasets (CIC-IDS2017, UNSW-NB15, OTRF Mordor)
.venv/bin/python evaluate.py

# Include the simulated 5,395-event multi-source APT replay
.venv/bin/python evaluate.py --include-simulated

# Export JSON or both Markdown + JSON
.venv/bin/python evaluate.py --include-simulated --format both --output eval_report.md

# Build the React frontend bundle
npm --prefix frontend run build
```
