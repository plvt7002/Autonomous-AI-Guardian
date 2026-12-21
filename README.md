# 🛡️ AEGIS — Autonomous AI Guardian

> **Autonomous AI Guardian for Threat Intelligence, Anomaly Detection, Fraud Mitigation & Network Defense**  
> *An end-to-end, offline-first cybersecurity & fraud-defense platform combining supervised ML, deep anomaly detection, MITRE ATT&CK enrichment, SOAR automation, GraphSAGE fraud-ring discovery, and an evidence-bounded AI Analyst Copilot.*

---

## 🌟 Why AEGIS?

Modern Security Operations Centers (SOCs) struggle with alert fatigue, disconnected tooling, and slow manual triage across network intrusions and financial fraud. **AEGIS** unifies the entire detection-to-response lifecycle in a single modular Python platform:

1. **Real-Time Telemetry Streaming** — Dual-mode ingestion via Apache Kafka (KRaft) or a zero-dependency in-process local broker fallback.
2. **Hybrid Dual-Path Detection** — Combines a **Supervised Classifier** (with SHAP feature explainability) for known attacks and an **Isolation Forest + PyTorch Autoencoder** ensemble for zero-day / behavioral anomalies.
3. **Threat Intelligence & MITRE ATT&CK Enrichment** — Enriches alerts with SQLite-cached IOC reputation, optional AlienVault OTX lookups, MITRE ATT&CK Enterprise Matrix mappings, and a transparent 0–100 composite severity score.
4. **SOAR Playbook Engine (Safe Sandbox)** — Evaluates deterministic playbooks to execute reversible auto-mitigations (`BLOCK_IP`, `MFA_REQUIRED`, `NOTIFY`) and gate high-impact actions (`ISOLATE_HOST`, `FREEZE_ACCOUNT`) behind human-in-the-loop analyst approval.
5. **Graph Neural Network Fraud-Ring Detection** — Models accounts, devices, cards, IPs, and merchants as a heterogeneous graph scored by a **PyTorch Geometric GraphSAGE** model (with a deterministic NetworkX baseline fallback) to uncover coordinated money-mule syndicates.
6. **Evidence-Bounded AI Analyst Copilot** — Synthesizes structured incident reports grounded strictly in verified alert, MITRE, SOAR, and fraud-graph context (with offline template, mock, and OpenAI-compatible HTTP LLM providers).
7. **Interactive SOC Dashboard & REST API** — FastAPI backend (`/docs`) and Streamlit operations dashboard (`:8501`) with an orchestrated 10-step end-to-end demo.

---

## 📌 Architecture Overview

```
[ Network Flows / Financial Transactions ]
              ↓
  [ Ingest / Replay Producer ]
              ↓
[ Kafka Topic: aegis.events ]  (or Local In-Memory Broker Fallback)
              ↓
  [ AEGIS Detection Consumer ]
      ├── Path A: Supervised Classifier + SHAP (Known Attacks)
      └── Path B: Isolation Forest + PyTorch Autoencoder (Behavioral Anomalies)
              ↓
    [ Unified Decision Engine ] ──► [ Fraud Service: GraphSAGE GNN / NetworkX ]
              ↓
[ Kafka Topic: aegis.alerts ]
              ↓
[ Threat Intel & MITRE ATT&CK Enricher ] (SQLite Cache + Optional OTX)
              ↓
[ SOAR Playbook Engine ] (Auto-Mitigation + Analyst Approval Gate → SQLite Sandbox)
              ↓
[ AI Analyst Copilot ] (Evidence-Bounded Incident Reports)
              ↓
[ FastAPI REST API + Streamlit SOC Dashboard ]
```

---

## 📁 Project Structure

```
Autonomous-AI-Guardian/
├── aegis/                          # Core AEGIS Python package
│   ├── api/                        # FastAPI web server
│   │   ├── routes/
│   │   │   ├── health.py           # /health, /status, /api/v1/health
│   │   │   ├── alerts.py           # /api/v1/alerts (CRUD & listing)
│   │   │   ├── detection.py        # /api/v1/detection (predict, predict-alert, batch)
│   │   │   ├── streaming.py        # /api/v1/streaming (status, publish-event)
│   │   │   ├── intelligence.py     # /api/v1/intelligence (status, enrich, ioc)
│   │   │   ├── soar.py             # /api/v1/soar (evaluate, actions, approve/reject, blocklist)
│   │   │   ├── fraud.py            # /api/v1/fraud (analyze, rings, graph, accounts)
│   │   │   └── copilot.py          # /api/v1/copilot (status, investigate, reports)
│   │   └── main.py                 # Application factory & lifespan
│   ├── config/                     # Settings (.env) & structured logging
│   ├── copilot/                    # AI Analyst Copilot (context, guardrails, providers, SQLite cache)
│   ├── detection/                  # Preprocessing, supervised ML + SHAP, IsolationForest + Autoencoder
│   ├── fraud/                      # Heterogeneous EntityGraph, GraphSAGE GNN, ring discovery
│   ├── intelligence/               # IOC extraction, SQLite cache, AlienVault OTX, MITRE ATT&CK, severity
│   ├── interfaces/                 # Abstract base classes (BaseDetector, BaseEnricher, BaseResponseAction)
│   ├── schemas/                    # Pydantic schemas (Alert, MITRE, SOAR)
│   ├── soar/                       # Playbooks, approval workflow, sandboxed actions & SQLite state
│   └── streaming/                  # Kafka + Local in-memory broker, producer, consumer, serializers
├── dashboard/                      # Streamlit SOC Dashboard & demo orchestrator
│   ├── app.py                      # Main Streamlit UI
│   ├── api_client.py               # FastAPI client wrapper
│   ├── demo_runner.py              # 10-step end-to-end hackathon demo orchestrator
│   └── graph_viz.py                # Interactive fraud-ring graph visualization
├── data/                           # Processed Parquet splits & demo JSON datasets
│   ├── processed/                  # CIC-IDS2017 train/val/test Parquet files
│   ├── real_demo_flows.json        # Sample network flows for live demo
│   └── synthetic_fraud_transactions.json
├── models/                         # Pre-trained ML/DL weights, scalers & metrics
│   └── real_cicids2017/            # Models trained on CIC-IDS2017
├── round2_assets/screenshots/      # Dashboard & architecture screenshots
├── scripts/                        # Training, data prep, streaming & demo CLIs
├── tests/                          # Automated pytest suite across all modules
├── Dockerfile.api                  # Container image for FastAPI service
├── Dockerfile.dashboard            # Container image for Streamlit dashboard
├── docker-compose.yml              # Multi-service stack (Kafka KRaft + API + Dashboard)
├── requirements.txt
└── .env.example
```

---

## ⚡ Quickstart

### 1. Prerequisites
- **Python 3.10+** (tested on Python 3.13)
- **pip** (and optionally **Docker** for Kafka / containerized deployment)

### 2. Installation
```bash
# Clone the repository
git clone https://github.com/plvt7002/Autonomous-AI-Guardian.git
cd Autonomous-AI-Guardian

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure environment variables
cp .env.example .env
```

### 3. Run the Full 10-Step End-to-End Demo
Run the master demonstration script to see normal telemetry, PortScan detection, MITRE enrichment, autonomous IP blocking, zero-day anomaly detection, human-in-the-loop host isolation, GraphSAGE fraud-ring discovery, account freeze approval, and AI Copilot report generation:
```bash
python scripts/run_full_demo.py
```

### 4. Launch the API & SOC Dashboard
```bash
# Start both FastAPI (:8000) and Streamlit (:8501)
./scripts/run_dev.sh all
```
Or run them individually:
```bash
# FastAPI server (Swagger UI at http://localhost:8000/docs)
python -m uvicorn aegis.api.main:app --host 0.0.0.0 --port 8000 --reload

# Streamlit SOC Dashboard (http://localhost:8501)
python -m streamlit run dashboard/app.py --server.port 8501
```

### 5. Docker Compose (Optional: Kafka + API + Dashboard)
```bash
docker compose up -d
```

---

## 🔍 Core Subsystems

### 1. Real-Time Streaming Pipeline (`aegis/streaming/`)
AEGIS supports both **Apache Kafka (KRaft)** and a **Local In-Memory Broker** fallback so the entire pipeline runs seamlessly with zero external services during development:

| Backend | Scope | Use Case |
| :--- | :--- | :--- |
| **`local` (`InMemoryStreamingBroker`)** | Single Python process | Fast deterministic tests & local E2E demos |
| **`kafka` (Apache Kafka / KRaft)** | Multi-process / distributed | Containerized microservices (`localhost:9092`) |

```bash
# Local in-process streaming demo (Benign -> PortScan -> Anomaly)
python scripts/run_stream_demo.py --local

# Replay events into local consumer
python scripts/replay_events.py --count 50 --rate 20 --backend local --consume

# Kafka streaming (requires Docker / Kafka broker)
docker compose up -d kafka
python scripts/run_stream_demo.py --kafka
```

---

### 2. Multi-Stage Detection Engine (`aegis/detection/`)
- **Supervised Path**: Trained classifier (`supervised_classifier.joblib`) with **SHAP** feature explanations for known intrusion families.
- **Anomaly Path**: `StandardScaler` + **Isolation Forest** + **PyTorch Autoencoder** trained on benign traffic to catch previously unseen behavioral deviations.
- **Dataset Note**: Processed Parquet splits and pre-trained models are included in `data/processed/` and `models/`. Raw CIC-IDS2017 CSVs (`data/raw/`) are excluded from Git due to GitHub's 100 MB file limit; to retrain from raw CSVs, place them in `data/raw/` and run:
  ```bash
  python scripts/prepare_cicids2017.py
  python scripts/train_detection_models.py
  ```

---

### 3. Threat Intelligence & MITRE ATT&CK Enrichment (`aegis/intelligence/`)
Enriches detection alerts with indicator reputation, MITRE ATT&CK Enterprise Matrix techniques, and a deterministic `0–100` severity score:
- **Offline-First Cache**: SQLite-backed IOC cache (`data/ioc_cache.db`) with pre-seeded synthetic benchmark indicators (`LOCAL_DEMO_INTELLIGENCE`).
- **Optional Live Intel**: Queries **AlienVault OTX** when `OTX_ENABLED=True` and `OTX_API_KEY` is configured (RFC 1918 / loopback / link-local IPs are never sent externally by default).
- **MITRE Mappings**: Maps detections to verified techniques such as `T1046` (PortScan), `T1110` (Brute Force), `T1498` (Network DoS), `T1190` (Web Attack), `T1071` (C2 Beaconing), and `T1572` (Protocol Tunneling).
- **Severity Formula**:
  $$\text{Score} = \text{Base} + \text{Confidence Bonus} + \text{Anomaly Bonus} + \text{Threat Intel Bonus} + \text{MITRE Bonus}$$
  Tiers: `0–24.9` **LOW**, `25–49.9` **MEDIUM**, `50–74.9` **HIGH**, `75–100` **CRITICAL**.

```bash
python scripts/demo_intelligence.py
```

---

### 4. SOAR Playbook Engine (`aegis/soar/`)
Evaluates enriched alerts against deterministic playbooks and executes mitigations inside a safe SQLite sandbox (`data/soar_sandbox.db`) without modifying host OS firewall rules:

| Action | Approval Mode | Purpose |
| :--- | :--- | :--- |
| `BLOCK_IP` | **AUTO** | Adds malicious source IPs to the sandbox blocklist |
| `NOTIFY` | **AUTO** | Dispatches alert metadata to the SOC notification log |
| `MFA_REQUIRED` | **AUTO** | Triggers step-up MFA challenge on suspicious accounts |
| `ISOLATE_HOST` | **ANALYST** | High-impact host containment requiring human approval |
| `FREEZE_ACCOUNT` | **ANALYST** | High-impact financial/user freeze requiring specialist approval |

```bash
python scripts/demo_soar.py
```

---

### 5. Fraud Ring Detection & GraphSAGE GNN (`aegis/fraud/`)
Detects coordinated money-mule rings across **Accounts, Devices, Cards, IPs, and Merchants**:
- **Primary**: 2-layer **PyTorch Geometric GraphSAGE** (`SAGEConv` → `ReLU` → `Dropout` → `SAGEConv` → `Sigmoid`).
- **Fallback**: Deterministic **NetworkX** graph baseline weighing shared device density, IP colocation, merchant fan-out, and transaction velocity.

```bash
python scripts/generate_fraud_demo_data.py
python scripts/train_fraud_gnn.py
python scripts/demo_fraud.py
```

---

### 6. AI Analyst Copilot (`aegis/copilot/`)
Generates structured, evidence-bounded incident reports (`IncidentReport`) from verified alert, MITRE, SOAR, and fraud-graph context, cached in SQLite (`data/copilot_reports.db`):
- Supports `OfflineTemplateProvider` (zero external API keys required), `MockLLMProvider`, and `HttpLLMProvider` (OpenAI-compatible endpoints via `COPILOT_ENABLED=True`).

```bash
python scripts/demo_copilot.py
```

---

## 🌐 Key API Endpoints

| Domain | Endpoints |
| :--- | :--- |
| **Health & Alerts** | `GET /health`, `GET /api/v1/alerts` |
| **Detection** | `POST /api/v1/detection/predict`, `POST /api/v1/detection/predict-alert` |
| **Streaming** | `GET /api/v1/streaming/status`, `POST /api/v1/streaming/publish-event` |
| **Intelligence** | `GET /api/v1/intelligence/status`, `POST /api/v1/intelligence/enrich` |
| **SOAR** | `GET /api/v1/soar/status`, `POST /api/v1/soar/evaluate`, `GET /api/v1/soar/actions`, `POST /api/v1/soar/actions/{id}/approve`, `POST /api/v1/soar/actions/{id}/reject`, `GET /api/v1/soar/blocklist`, `GET /api/v1/soar/isolated-hosts` |
| **Fraud** | `GET /api/v1/fraud/status`, `POST /api/v1/fraud/analyze`, `GET /api/v1/fraud/rings`, `GET /api/v1/fraud/graph`, `GET /api/v1/fraud/accounts/{account_id}` |
| **Copilot** | `GET /api/v1/copilot/status`, `POST /api/v1/copilot/investigate` |

---

## 🧪 Automated Tests

The `tests/` directory contains 22 test modules covering preprocessing, supervised classification, autoencoder anomaly detection, inference, streaming, threat intelligence, MITRE mapping, SOAR playbooks & approvals, fraud graph & GNN, AI Copilot, API routes, and dashboard orchestration.

```bash
pytest -v
```
