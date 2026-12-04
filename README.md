# SentinelX — Intelligent Cyber Defense Platform

**SentinelX** is a full-stack cybersecurity intelligence, threat detection, and Security Operations (SOC) platform built on Python, FastAPI, Scikit-Learn/XGBoost, SQLite, and React + Apache ECharts. It combines supervised machine learning, unsupervised anomaly detection, deterministic risk scoring, passive network monitoring, rule-based intrusion detection, NIST NVD vulnerability management, VirusTotal/AbuseIPDB threat intelligence, and Gemini-powered AI analyst investigations.

---

## Key Features & Capabilities

- **How It Works (Interactive Architecture Guide)**: Visual 6-stage pipeline walkthrough, core engine explorer, 8-step `SID_DEMO_002` threat simulation, risk formula breakdown, and capability/limitation matrix.
- **SOC Overview & Dynamic CSV Analysis**: Explore the 9,537-session baseline dataset or upload custom CSVs (per-user isolated via SHA-256 `X-Client-Token`) analyzed with the exact same ML, risk-scoring, and anomaly pipelines.
- **Supervised ML Threat Detection**: Live single-session and batch CSV prediction across **XGBoost**, **Random Forest**, **Logistic Regression**, and **Soft Voting Ensemble** using 12 engineered features.
- **Unsupervised Anomaly Detection**: **Isolation Forest** + **Local Outlier Factor (LOF)** with consensus anomaly flagging.
- **Composite Risk Scoring (0–100)**: Transparent 6-signal weighted scoring (`Low 0–25`, `Medium 25–50`, `High 50–75`, `Critical 75–100`).
- **Passive Network Monitoring & Rule-Based IDS**: Local interface byte/packet counters and active socket telemetry via `psutil` over WebSocket (`WS /ws/network-monitor`), paired with 10 configurable IDS rules (`port_scan`, `brute_force`, `traffic_flood`, `network_behavior`).
- **Vulnerability Intelligence & Threat Intel**: Authorized asset inventory, NIST NVD v2 CVE lookups, VirusTotal v3 & AbuseIPDB v2 enrichment with SSRF protection and SQLite TTL caching.
- **Security Posture, Incident Response & SecOps**: Unified risk register, 0–100 posture score, point-in-time snapshots, alert correlation, and enterprise PDF report exports (`fpdf2`).
- **Gemini AI Security Analyst**: Context-grounded investigation briefs and analyst chat using the `google-genai` SDK with strict prompt-injection isolation.

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 18, Vite 5, Apache ECharts (`echarts-for-react`), Lucide Icons, Web Audio API (`soundManager`) |
| **Backend** | Python 3.10+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2.0 (SQLite WAL mode) |
| **Machine Learning** | Scikit-Learn, XGBoost, Pandas, NumPy, Joblib, Isolation Forest, Local Outlier Factor |
| **Integrations & Reporting** | Google `google-genai`, VirusTotal v3, AbuseIPDB v2, NIST NVD API v2, `psutil`, `fpdf2` |

---

## Project Architecture

```text
SentinelX/
├── Data/
│   └── cybersecurity_intrusion_data.csv   # 9,537 baseline network sessions
├── src/
│   ├── data_pipeline.py                   # Cleaning & 12-feature engineering
│   ├── risk_scorer.py                     # Weighted 0–100 composite risk scoring
│   ├── ml_models.py                       # RF, XGBoost, LR, Voting Ensemble training
│   ├── anomaly_detection.py               # Isolation Forest + LOF
│   ├── kpi_reports.py                     # Chart & KPI generation
│   └── export_data.py                     # Dashboard JSON export
├── backend/
│   ├── main.py                            # FastAPI routes & WebSocket endpoints
│   ├── config.py                          # Environment-based Settings
│   ├── db.py                              # SQLAlchemy engine & SQLite WAL setup
│   ├── models.py                          # 24 ORM tables
│   ├── schemas.py                         # Pydantic request/response schemas
│   ├── services/                          # ML, Dataset, Network, IDS, NVD, TI, Posture, SecOps, AI, PDF
│   └── tests/                             # Unit & security hardening test suites
├── dashboard/                             # React + Vite + ECharts frontend
│   ├── src/components/                    # Sidebar, GlobalSoundControl, DatasetBar, PageHeader, etc.
│   ├── src/pages/                         # 15 SOC & educational pages (including HowItWorks.jsx)
│   └── src/utils/                         # soundManager.js, echarts.js, url.js
├── models/                                # Trained .pkl artifacts (git-ignored) + metrics_summary.json
├── main.py                                # Full ML training & report pipeline
├── .env.example                           # Environment variable template
└── requirements.txt                       # Python dependencies
```

---

## Installation & Setup

### 1. Clone & Python Environment
```bash
git clone https://github.com/Sunderganesh7/SentinelX.git
cd SentinelX

python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 2. Environment Variables
Copy `.env.example` to `.env` and configure your keys (never commit `.env`):
```bash
cp .env.example .env
```
| Variable | Purpose |
|---|---|
| `GEMINI_API_KEY` | Enables Gemini AI Security Analyst & executive summaries |
| `VIRUSTOTAL_API_KEY` | Enables VirusTotal v3 IP, domain, and hash enrichment |
| `ABUSEIPDB_API_KEY` | Enables AbuseIPDB v2 IP reputation checks |
| `NVD_API_KEY` | Optional NIST NVD API v2 key for higher rate limits |
| `SOC_API_KEY` | Optional `X-API-Key` guard (min 16 chars required if `APP_ENV=production`) |

### 3. Generate Models & Dashboard Data (First-Time Setup)
```bash
python main.py
python src/export_data.py
```

### 4. Install Frontend Dependencies
```bash
cd dashboard
npm install
```

---

## Running the Application

Open two terminals from the repository root:

**Terminal 1 — FastAPI Backend (`http://127.0.0.1:8000`):**
```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

**Terminal 2 — React Frontend (`http://localhost:3000`):**
```bash
cd dashboard
npm run dev
```

Open **http://localhost:3000** in your browser. Interactive FastAPI Swagger docs are available at **http://127.0.0.1:8000/docs**.

---

## Key API Endpoints

| Group | Endpoints |
|---|---|
| **Health & Overview** | `GET /api/health`, `GET /api/overview`, `GET /api/sessions` |
| **ML & Dynamic CSVs** | `POST /api/predict`, `POST /api/predict/csv`, `POST /api/datasets/upload`, `GET /api/datasets` |
| **Network & IDS** | `POST /api/network/start`, `POST /api/network/stop`, `WS /ws/network-monitor`, `GET /api/ids/alerts`, `POST /api/ids/auth-logs` |
| **Threat Intel & AI** | `GET /api/threat-intel/ip/{ip}`, `POST /api/ai/analyze`, `POST /api/ai/chat` |
| **Vulnerabilities, Posture & SecOps** | `POST /api/vulnerabilities/scan`, `GET /api/security-posture/overview`, `POST /api/security-posture/snapshot`, `GET /api/security-operations/overview` |

---

## Testing

```bash
# Backend unit & security hardening tests
python -m unittest discover -s backend/tests

# Frontend production build
cd dashboard && npm run build
```
