# 🛡️ AEGIS — Autonomous AI Guardian

> **Autonomous AI Guardian for Threat Intelligence, Anomaly Detection, Fraud Mitigation & Network Defense**  
> *Built for rapid, resilient hackathon demonstration.*

---

## 📌 Architecture Overview

AEGIS operates an autonomous real-time telemetry and threat response pipeline:

```
[ Dataset / Simulated Telemetry ]
              ↓
  [ Ingest / Replay Producer ]
              ↓
[ Kafka Topic: aegis.events ] (or Local In-Memory Streaming Fallback)
              ↓
  [ AEGIS Detection Consumer ]
      ├── Path A: Supervised Classifier (Known Attacks)
      └── Path B: Isolation Forest + PyTorch Autoencoder (Behavioral Anomalies)
              ↓
    [ Unified Decision Engine ]
              ↓
[ Kafka Topic: aegis.alerts ] (Alert JSON with detection latency attached)
              ↓
[ Threat Intelligence Enrichment & SOAR ] (Phase 4)
              ↓
        [ SOC Dashboard ]
```

---

## 📁 Project Structure

```
cyber/
├── aegis/                          # Core AEGIS Python Package
│   ├── api/                        # FastAPI Web API
│   │   ├── routes/
│   │   │   ├── health.py           # /health, /status, /api/v1/health
│   │   │   ├── alerts.py           # /api/v1/alerts (CRUD & listing)
│   │   │   ├── detection.py        # /api/v1/detection (predict, predict-alert, batch)
│   │   │   ├── streaming.py        # /api/v1/streaming (status, publish-event)
│   │   │   ├── intelligence.py     # /api/v1/intelligence (status, enrich, ioc)
│   │   │   ├── soar.py             # /api/v1/soar (status, evaluate, actions, approve, reject, blocklist, isolated-hosts)
│   │   │   └── fraud.py            # /api/v1/fraud (status, analyze, rings, graph, accounts)
│   │   └── main.py                 # Application factory and lifespan
│   ├── config/                     # Configuration and structured logging
│   │   ├── logging.py
│   │   └── settings.py
│   ├── detection/                  # Multi-Stage Detection Engine (Phase 2)
│   │   ├── preprocessing.py        # CIC-IDS2017 cleaner, label normalizer, splitter
│   │   ├── supervised.py           # Supervised classifier with SHAP explainability
│   │   ├── anomaly.py              # StandardScaler, IsolationForest & PyTorch Autoencoder
│   │   ├── inference.py            # Unified AegisDetectionEngine (implements BaseDetector)
│   │   ├── metrics.py              # Empirical evaluation (Precision, Recall, F1, FPR, AUC)
│   │   └── schemas.py              # DetectionResult, Verdicts, FeatureExplanations
│   ├── intelligence/               # Threat Intelligence & MITRE ATT&CK (Phase 4)
│   │   ├── cache.py                # SQLite IOC Cache (data/ioc_cache.db)
│   │   ├── ioc.py                  # Extraction, private IP filter, RFC 1918 rules
│   │   ├── otx.py                  # AlienVault OTX API integration (optional)
│   │   ├── attack_mapping.py       # MITRE ATT&CK Enterprise Matrix catalog
│   │   ├── severity.py             # Transparent 0-100 composite severity engine
│   │   └── enrich.py               # ThreatIntelEnricher pipeline
│   ├── soar/                       # SOAR Playbook Engine & Mitigation Actions (Phase 5)
│   │   ├── actions.py              # BlockIP, IsolateHost, MFARequired, FreezeAccount, Notify
│   │   ├── approval.py             # Human-in-the-loop analyst approve/reject workflows
│   │   ├── engine.py               # SOAREngine (deterministic playbook decision & execution)
│   │   ├── playbooks.py            # Configuration-driven response playbooks catalog
│   │   ├── schemas.py              # SOAR playbook, condition, and action schemas
│   │   └── state.py                # Thread-safe SQLite sandbox state store (data/soar_sandbox.db)
│   ├── fraud/                      # Fraud Ring Detection & Graph Neural Network (Phase 6)
│   │   ├── graph.py                # Heterogeneous EntityGraph builder (Account, Device, Card, IP, Merchant)
│   │   ├── features.py             # Graph structural & topological feature extraction without label leakage
│   │   ├── model.py                # PyTorch Geometric GraphSAGE model & tensor data conversion
│   │   ├── detector.py             # UnifiedFraudDetector (GraphSAGE + deterministic GraphBaseline)
│   │   ├── rings.py                # Coordinated fraud ring discovery & evidence extraction
│   │   ├── schemas.py              # Transaction, FraudRing, Visualization & Status schemas
│   │   └── service.py              # FraudService coordinating ingestion, scoring, and SOAR mitigation
│   ├── streaming/                  # Real-Time Streaming Pipeline (Phase 3)
│   │   ├── config.py               # Broker probe & active backend resolver
│   │   ├── consumer.py             # AegisDetectionConsumer (detection + enrich + soar)
│   │   ├── local_broker.py         # Thread-safe in-memory message broker fallback
│   │   ├── producer.py             # AegisEventProducer (event replay & publisher)
│   │   ├── serializers.py          # Versioned event envelope & custom JSON serialization
│   │   └── topics.py               # Topic name configuration
│   ├── schemas/                    # Pydantic data schemas (Alert, MITRE, SOAR)
│   ├── interfaces/                 # BaseDetector, BaseEnricher, BaseResponseAction
│   ├── models/                     # Saved model artifacts, weights & scalers
│   └── data/                       # Raw & processed Parquet datasets & SQLite stores
├── dashboard/                      # SOC Operations Dashboard (Streamlit)
│   └── app.py
├── tests/                          # 126 Automated Pytest Test Cases
│   ├── conftest.py
│   ├── test_anomaly.py
│   ├── test_api.py
│   ├── test_audit_validation.py
│   ├── test_config.py
│   ├── test_fraud.py
│   ├── test_inference.py
│   ├── test_intelligence.py
│   ├── test_interfaces.py
│   ├── test_preprocessing.py
│   ├── test_schemas.py
│   ├── test_soar.py
│   ├── test_soar_audit.py
│   ├── test_streaming.py
│   └── test_supervised.py
├── scripts/                        # Automation and demo scripts
│   ├── prepare_cicids2017.py       # Dataset preparation & Parquet generation
│   ├── train_detection_models.py   # Training & empirical evaluation CLI
│   ├── generate_fraud_demo_data.py # Synthetic financial transaction generator
│   ├── train_fraud_gnn.py          # GraphSAGE GNN training script
│   ├── demo_detection.py           # Single-event detection demo
│   ├── demo_intelligence.py        # Threat intel & MITRE enrichment demo
│   ├── demo_soar.py                # SOAR playbooks & sandboxed mitigation demo
│   ├── demo_fraud.py               # Fraud ring & GraphSAGE GNN demo
│   ├── replay_events.py            # Streaming event replay producer CLI
│   ├── run_stream_demo.py          # End-to-end real-time streaming pipeline demo
│   └── run_dev.sh                  # Development runner
├── Dockerfile.api
├── Dockerfile.dashboard
├── docker-compose.yml              # Multi-service composition (Kafka + API + Dashboard)
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## ⚡ Quickstart Guide

### 1. Prerequisites
- Python 3.10+ (Tested on Python 3.13)
- `pip` package manager

### 2. Environment Setup
```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template
cp .env.example .env
```

---

## 📡 Real-Time Streaming Pipeline (Phase 3 & 3.5 Hardening)

AEGIS implements a dual-mode streaming architecture supporting both **Real Kafka Broker** streaming and a **Local In-Process Broker Fallback** (for development environments where Docker or a local Kafka daemon is unavailable).

### Broker Architecture & Semantics

| Backend | Scope | Use Case | Cross-Process IPC |
| :--- | :--- | :--- | :--- |
| **`local` (InMemoryStreamingBroker)** | Single Python Process | Fast deterministic unit tests & local E2E demo | ❌ No (process-local queue) |
| **`kafka` (Apache Kafka / KRaft)** | Multi-Process / Distributed | Multi-container microservices & production pipeline | ✅ Yes (TCP `localhost:9092`) |

> [!NOTE]
> **Kafka Verification Status**: Kafka client libraries (`kafka-python-ng`) and streaming adapters are fully implemented and import-verified. Because the current development machine does not have Docker CLI installed, live broker execution has not been verified on this specific host. A minimal single-node KRaft `docker-compose.yml` is provided for Docker-enabled environments.

### Option 1: Local In-Process Streaming (Zero External Dependencies)
```bash
# Run complete real-time streaming demonstration (3 events: Benign -> PortScan -> Anomaly)
python scripts/run_stream_demo.py --local

# Replay events with in-process detection consumer in a single command
python scripts/replay_events.py --count 50 --rate 20 --backend local --consume

# Replay events to verify in-process queue publishing only
python scripts/replay_events.py --count 50 --rate 20 --backend local
```

### Option 2: Real Kafka Broker Streaming (Docker Environment)
```bash
# 1. Start Kafka via Docker Compose (when Docker is available)
docker compose up -d kafka

# 2. Run streaming demonstration against Kafka broker
python scripts/run_stream_demo.py --kafka

# 3. Replay dataset events into Kafka topic aegis.events
python scripts/replay_events.py --count 100 --rate 20 --backend kafka
```

---

---

## 🧠 Threat Intelligence & MITRE ATT&CK Enrichment (Phase 4)

AEGIS features an offline-first threat intelligence enrichment pipeline that enhances detection alerts with indicator reputation, MITRE tactics/techniques, and composite severity scoring.

```
Detection Alert
      ↓
IOC Extraction (Source/Destination IPs, Domains, Hashes)
      ↓
Local SQLite Cache Lookup (data/ioc_cache.db)
      ↓
Optional AlienVault OTX Lookup (when OTX_ENABLED=True & API key present)
      ↓
MITRE ATT&CK Mapping (Enterprise Matrix v14.1)
      ↓
Transparent Severity Scoring (0–100 scale)
      ↓
Enriched Alert JSON
```

### Intelligence Source Transparency
- **Real vs Demo Distinction**:
  - `LOCAL_DEMO_INTELLIGENCE`: Synthetic benchmark threat intelligence pre-seeded for offline demonstration and deterministic evaluation. All synthetic indicators are explicitly tagged as `DEMO / SYNTHETIC`.
  - `AlienVault_OTX`: Real-world community threat pulses queried via AlienVault OTX API when `OTX_ENABLED=True` and `OTX_API_KEY` is provided.
  - `LOCAL_CACHE`: Fast SQLite-persisted local lookup for previously queried indicators.
- **Private IP Policy**: By default, RFC 1918 / loopback / link-local addresses are never queried against external APIs (`QUERY_PRIVATE_IPS_EXTERNALLY=False`).

### Verified MITRE ATT&CK Technique Mappings
Technique IDs and tactics are verified against the official MITRE ATT&CK Enterprise Matrix:

| Attack Category / Behavior | MITRE Technique ID | Technique Name | Tactic |
| :--- | :--- | :--- | :--- |
| **PortScan / Probe** | `T1046` | Network Service Discovery | Discovery (`TA0007`) |
| **Brute Force (SSH/FTP)** | `T1110`, `T1110.001` | Brute Force: Password Guessing | Credential Access (`TA0006`) |
| **DoS / DDoS** | `T1498`, `T1498.001` | Network Denial of Service: Direct Network Flood | Impact (`TA0040`) |
| **Web Application Attack** | `T1190` | Exploit Public-Facing Application | Initial Access (`TA0001`) |
| **Botnet / C2 Beaconing** | `T1071`, `T1071.001` | Application Layer Protocol: Web Protocols | Command and Control (`TA0011`) |
| **Protocol Tunneling** | `T1572` | Protocol Tunneling | Command and Control (`TA0011`) |

### Transparent 0–100 Severity Formula
Alert severity is calculated deterministically:
$$\text{Score} = \text{Base} + \text{Confidence Bonus} + \text{Anomaly Bonus} + \text{Threat Intel Bonus} + \text{MITRE Bonus}$$

- **Base Score**: `known_attack` = 40.0, `unknown_anomaly` = 35.0, `benign` = 0.0
- **Detection Confidence**: up to +20.0 pts ($\text{confidence} \times 20.0$)
- **Anomaly Score**: up to +15.0 pts ($\text{anomaly\_score} \times 15.0$)
- **Threat Intelligence**: `malicious` = +25.0, `suspicious` = +15.0, `benign` = -10.0, `unknown/unavailable` = 0.0
- **MITRE Tactic**: Impact/C2 = +10.0, Credential/Initial Access = +8.0, Discovery = +5.0

**Tier Mapping**:
- `0.0 – 24.9`: **LOW**
- `25.0 – 49.9`: **MEDIUM**
- `50.0 – 74.9`: **HIGH**
- `75.0 – 100.0`: **CRITICAL**

### Running the Threat Intelligence Demo
```bash
python scripts/demo_intelligence.py
```

---

## ⚡ SOAR Playbook Engine & Automated Mitigation (Phase 5)

AEGIS features a configuration-driven SOAR (Security Orchestration, Automation, and Response) engine that translates enriched alerts into deterministic mitigation actions while enforcing safe sandboxing and human-in-the-loop analyst approvals.

```
Enriched Alert
      ↓
Playbook Evaluation (Deterministic Rule Matcher)
      ↓
Policy & Approval Gate
      ├── Auto-Approval Policy (Low-Impact, Reversible) → Instant Execution
      └── Analyst-Approval Policy (High-Impact Containment) → PENDING_APPROVAL State
      ↓
Safe Sandbox State Store (SQLite: data/soar_sandbox.db)
      ↓
Action Audit Record & Measured Execution Latency (t_action)
      ↓
Updated Enriched Alert
```

### 1. Reversible Autonomous vs Human-in-the-Loop Actions
AEGIS balances speed of containment with operational safety:

| Action Type | Implementation | Approval Mode | Safety Rationale |
| :--- | :--- | :--- | :--- |
| **`BLOCK_IP`** | `BlockIPAction` | **AUTO** | Fast, reversible containment of malicious scanning and brute-force IPs in sandbox blocklist. |
| **`NOTIFY`** | `NotifyAction` | **AUTO** | Dispatches high-fidelity alert metadata to SOC alerting channel without system disruption. |
| **`MFA_REQUIRED`**| `MFARequiredAction` | **AUTO** | Challenges suspicious logins with step-up verification before account suspension. |
| **`ISOLATE_HOST`**| `IsolateHostAction` | **ANALYST** | High-impact endpoint network containment requiring explicit analyst verification (`approve_action`). |
| **`FREEZE_ACCOUNT`**| `FreezeAccountAction` | **ANALYST**| High-impact financial/user identity freeze requiring fraud specialist authorization. |

> [!IMPORTANT]
> **Safe Sandbox Operation**: Mitigation actions are executed strictly within an internal SQLite state store (`data/soar_sandbox.db`). AEGIS does **not** execute destructive iptables, firewall, or kernel operations against the local development operating system.

### 2. Built-in Playbook Catalog
- **`block_high_confidence_portscan`**: Autonomous IP blocking and SOC notification on high-confidence PortScan probes ($\ge 80\%$ confidence, severity $\ge 70$).
- **`isolate_high_risk_c2`**: Analyst-approved host isolation for detected Command and Control beaconing (MITRE `T1071`, severity $\ge 75$).
- **`block_dos_flood`**: Autonomous IP perimeter block for denial-of-service network floods (MITRE `T1498`, severity $\ge 70$).
- **`credential_bruteforce_defense`**: Autonomous IP block and Step-Up MFA challenge on credential brute-force attacks (MITRE `T1110`, severity $\ge 70$).
- **`critical_behavioral_anomaly`**: Analyst-approved containment for high-deviation unknown behavioral anomalies (anomaly score $\ge 0.75$, severity $\ge 85$).
- **`fraud_protection`**: Analyst-approved account freeze and MFA challenge on detected fraud clusters (category `FRAUD`, severity $\ge 65$).
- **`standard_soc_notification`**: Informational notification for moderate-severity events (severity $\ge 25$) without containment disruption.

### 3. Running the SOAR Demo
```bash
python scripts/demo_soar.py
```

---

## 🕸️ Fraud Ring Detection & Graph Neural Network (Phase 6)

AEGIS features an entity-relationship graph intelligence engine designed to detect coordinated money-mule rings and syndicate fraud patterns across transacting accounts, shared devices, IP addresses, and payment cards.

```
Financial Transactions
      ↓
Heterogeneous Entity Graph (Accounts, Devices, Cards, IPs, Merchants)
      ↓
Graph Risk Scoring
      ├── Primary: GraphSAGE GNN (PyTorch Geometric)
      └── Fallback: Deterministic Graph Baseline (NetworkX)
      ↓
Suspicious Subgraph & Coordinated Fraud Ring Discovery
      ↓
Fraud Alert JSON (AlertCategory.FRAUD_RING + FraudContext)
      ↓
SOAR Engine (fraud_protection Playbook)
      ├── MFA_REQUIRED (Auto Sandbox Challenge)
      └── FREEZE_ACCOUNT (Analyst-Gated Approval Workflow)
```

### 1. Dual Backend Graph Architecture
- **Primary Backend (`graphsage`)**: 2-layer GraphSAGE GNN with inductive neighborhood aggregation (`SAGEConv` $\rightarrow$ `ReLU` $\rightarrow$ `Dropout` $\rightarrow$ `SAGEConv` $\rightarrow$ `Sigmoid`).
- **Deterministic Baseline (`graph_baseline`)**: NetworkX topology-based heuristic scoring weighing shared device density, IP colocation, merchant fan-out, and transaction velocity. Zero PyG dependency.

### 2. Coordinated Fraud Ring Discovery
- Bipartite projection identifying clusters of accounts connected through shared physical hardware, proxy IPs, or direct P2P transfers.
- Computes composite syndicate risk score ($0.0 - 1.0$) and extracts graph topological evidence statements (e.g. `Device Sharing: 3 devices shared across 3 accounts`).

### 3. Running Fraud Demos & Training
```bash
# 1. Generate synthetic financial transaction dataset (75 normal + 30 syndicate txs)
python scripts/generate_fraud_demo_data.py

# 2. Train GraphSAGE GNN model on synthetic graph benchmark
python scripts/train_fraud_gnn.py

# 3. Run complete end-to-end fraud ring discovery and SOAR mitigation demo
python scripts/demo_fraud.py
```

---

## ⏱️ Latency & Explainability Performance

The streaming pipeline accurately records:
- `t_event`: Flow generation timestamp.
- `t_ingest`: Ingestion timestamp into the streaming broker.
- `t_detect`: Ingestion timestamp into the detection consumer.
- `t_enrich`: Completion timestamp for threat intelligence and MITRE enrichment.
- `t_action`: Completion timestamp for SOAR mitigation actions.
- **`detection_latency_ms`**: Computed strictly from actual timestamps `(t_detect - t_ingest)` (~50–55 ms on CPU with SHAP).
- **`enrichment_latency_ms`**: Computed strictly from actual timestamps `(t_enrich - t_detect)` (~0.5–1.5 ms via SQLite cache).
- **`action_latency_ms`**: Computed strictly from actual timestamps `(t_action - t_enrich)` (~0.5–2.5 ms via SQLite sandbox).

> [!NOTE]
> **Latency Measurement Notice**: Current `action_latency_ms` is measured within the local in-process SQLite sandbox store. It reflects playbook evaluation and local state transaction overhead and does not represent production network/firewall propagation or remote EDR agent latency.

---

## 🚀 Running the API & Dashboard

### Run both API and Dashboard in parallel:
```bash
./scripts/run_dev.sh all
```

### Or run individually:
**1. FastAPI Server**:
```bash
python -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 --reload
```
- API Docs: `http://localhost:8000/docs`
- Fraud Status: `GET http://localhost:8000/api/v1/fraud/status`
- Analyze Transactions: `POST http://localhost:8000/api/v1/fraud/analyze`
- Discovered Fraud Rings: `GET http://localhost:8000/api/v1/fraud/rings`
- Graph Visualization Data: `GET http://localhost:8000/api/v1/fraud/graph`
- Account Graph Profile: `GET http://localhost:8000/api/v1/fraud/accounts/{account_id}`
- SOAR Status: `GET http://localhost:8000/api/v1/soar/status`
- SOAR Alert Evaluation: `POST http://localhost:8000/api/v1/soar/evaluate`
- SOAR Actions Log: `GET http://localhost:8000/api/v1/soar/actions`
- Approve Mitigation Action: `POST http://localhost:8000/api/v1/soar/actions/{action_id}/approve`
- Reject Mitigation Action: `POST http://localhost:8000/api/v1/soar/actions/{action_id}/reject`
- Sandbox Blocklist: `GET http://localhost:8000/api/v1/soar/blocklist`
- Sandbox Isolated Hosts: `GET http://localhost:8000/api/v1/soar/isolated-hosts`
- Threat Intel Status: `GET http://localhost:8000/api/v1/intelligence/status`
- Streaming Status Endpoint: `GET http://localhost:8000/api/v1/streaming/status`

**2. Streamlit Dashboard**:
```bash
python -m streamlit run dashboard/app.py --server.port 8501
```
- SOC Dashboard: `http://localhost:8501`

---

## 🧪 Running Automated Tests

```bash
pytest -v
```
*Current test suite: **126 passing tests, 1 skipped (live Kafka)** covering Fraud Ring Discovery, GraphSAGE GNN, NetworkX Graph Baseline, SOAR playbooks, sandboxed response actions, human-in-the-loop analyst approvals, action idempotency, state persistence, failure resilience, Threat Intelligence, SQLite caching, OTX resilience, MITRE ATT&CK mapping, severity scoring, streaming pipeline, alert ID uniqueness, event ID preservation, preprocessing, supervised classification, PyTorch autoencoder anomaly detection, and FastAPI endpoints.*
