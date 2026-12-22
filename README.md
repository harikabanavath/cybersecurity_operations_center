# Autonomous Cybersecurity Operations Center

## Project overview

The Autonomous Cybersecurity Operations Center (SOC) is a locally runnable defensive monitoring MVP for a synthetic digital identity and authentication ecosystem. It ingests security events, detects suspicious behavior with configurable rules and Isolation Forest anomaly detection, correlates alerts, investigates high-risk detections with four specialized agents, and presents the environment through a dark Streamlit/Plotly dashboard.

The system uses synthetic identities and documentation-only IP ranges. It does not connect to real identity infrastructure or execute response actions.

## Problem statement

Security teams need to process large event streams, distinguish normal activity from suspicious behavior, prioritize alerts, and produce explainable investigation records. This project demonstrates that workflow locally: generate telemetry, detect and score behavior, correlate findings, investigate high-risk alerts, and present analyst-ready evidence while keeping response decisions human-controlled.

## Architecture

```mermaid
flowchart LR
    G[Synthetic Event Generator] --> I[FastAPI Event Ingestion]
    I --> DB[(SQLite)]
    DB --> D[Detection Engine]
    D --> R[Rule Detectors]
    D --> M[Isolation Forest]
    R --> F[Risk Fusion]
    M --> F
    F --> A[Persisted Alerts]
    A --> O[Investigation Orchestrator]
    O --> T[Triage Agent]
    T --> TA[Threat Analyst Agent]
    TA --> E[Evidence Agent]
    E --> RA[Response Agent]
    RA --> IR[(Investigation Reports)]
    DB --> API[FastAPI APIs]
    A --> API
    IR --> API
    API --> UI[Streamlit + Plotly SOC Dashboard]
```

## Technology stack

Python 3.11+, FastAPI, Uvicorn, Streamlit, SQLite, Pydantic, Pandas, NumPy, Scikit-learn, Plotly, Pytest, and HTTPX.

## System workflow

```mermaid
sequenceDiagram
    participant Gen as Generator
    participant API as FastAPI
    participant DB as SQLite
    participant Det as Detection Engine
    participant Orch as Investigation Orchestrator
    participant UI as SOC Dashboard
    Gen->>API: POST synthetic events
    API->>DB: Persist event records
    UI->>API: POST /detections/run
    API->>Det: Load events and baseline
    Det->>DB: Persist detections and model metadata
    UI->>API: POST /investigations/{detection_id}
    API->>Orch: Start high-risk investigation
    Orch->>Orch: Triage -> threat analysis -> evidence -> response
    Orch->>DB: Persist unified report
    UI->>API: Retrieve report, timeline, and agent outputs
```

## Detection methodology

Rules are configurable through `DetectionConfig` and produce a detection ID, event IDs, rule name, severity, timestamp, explanation, and evidence:

- Brute force: failed authentication events from the same source and actor within a time window.
- Geographic anomaly: one actor accessing the system from multiple synthetic regions.
- API abuse: request frequency at or above the configured threshold.
- Privilege escalation: suspicious privilege escalation or administrative access attempts.
- Unauthorized access: repeated restricted-resource attempts by one actor/source.

Detections are suspicious findings, not automatic proof of malicious activity. Risk fusion uses deterministic severity bases (low 20, medium 45, high 70, critical 90), adds corroboration for multiple events, and adds a small ML corroboration increment.

## ML model explanation

An `IsolationForest` is trained on generated baseline normal activity. Features are failed-authentication frequency, request frequency, access-time deviation, unique resources, geographic deviation, and privilege-level-change indicator. The model returns raw decision-function anomaly scores, applies a configurable threshold, safely normalizes invalid numeric values, and persists model metadata in SQLite.

## Multi-agent architecture

1. **Triage agent** checks severity/risk, retrieves related events, and assigns priority.
2. **Threat analyst agent** classifies behavior, correlates events, explains reasoning, and maps applicable MITRE ATT&CK techniques.
3. **Evidence agent** collects direct event records, builds a timeline, identifies patterns, and distinguishes evidence from inference.
4. **Response agent** produces prioritized defensive recommendations and explanations.

The response agent is recommendation-only: it never executes commands, blocks IPs, modifies accounts, or accesses external infrastructure. The optional `ExplanationProvider` interface has a deterministic local fallback that does not claim LLM usage.

## API documentation

Interactive FastAPI documentation is available at `/docs` and `/redoc`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Backend health check |
| POST | `/events` | Ingest a JSON array of events |
| GET | `/events` | Retrieve events with pagination and type/severity filters |
| POST | `/detections/run` | Run rules and ML detection |
| GET | `/detections` | Retrieve detections; optional severity filter |
| GET | `/detections/anomalies` | Retrieve persisted ML anomaly detections |
| GET | `/detections/stats` | Retrieve detection totals and risk statistics |
| POST | `/investigations/{detection_id}` | Start a high-risk investigation |
| GET | `/investigations/{incident_id}` | Retrieve the unified report |
| GET | `/investigations/{incident_id}/timeline` | Retrieve the incident timeline |
| GET | `/investigations/{incident_id}/agents` | Retrieve all agent outputs |

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

No paid APIs, cloud accounts, or external credentials are required.

## Execution

Start the backend:

```powershell
uvicorn backend.main:app --reload
```

Generate 1,000 synthetic events:

```powershell
python -m scripts.generate_events --count 1000
```

Run detection:

```powershell
curl -X POST http://127.0.0.1:8000/detections/run
```

Start the dashboard in a second terminal:

```powershell
streamlit run frontend/app.py
```

Set `SOC_API_URL` when the backend runs elsewhere:

```powershell
$env:SOC_API_URL = "http://127.0.0.1:8000"
streamlit run frontend/app.py
```

## Screenshots and demonstration walkthrough

Capture the following states from the running Streamlit dashboard and store them under `docs/screenshots/` using the suggested names.

### 1. Generate 1,000 synthetic security events

Run `python -m scripts.generate_events --count 1000`. The Overview page should show a non-zero event total and synthetic data mode, while Threat Monitoring shows the populated event feed.

Suggested screenshot: `docs/screenshots/01-generated-events.png`

### 2. Trigger a simulated brute-force incident

Generate a correlated `multiple_failed_login_attempts` burst, then run `POST /detections/run`. The dashboard should show repeated failed authentication activity and a high-risk brute-force alert.

Suggested screenshot: `docs/screenshots/02-bruteforce-alert.png`

### 3. Show ML anomaly detection results

Open Security Analytics to capture the ML anomaly score distribution and the visual distinction between rule detections and ML anomalies. The raw results are also available from `GET /detections/anomalies`.

Suggested screenshot: `docs/screenshots/03-ml-anomalies.png`

### 4. Run the four-agent investigation

Open Incident Investigation, select the high-risk alert, and click Start investigation. Capture the triage, threat analyst, evidence, and response findings with confidence values and MITRE mapping.

Suggested screenshot: `docs/screenshots/04-four-agent-investigation.png`

### 5. Display the final incident report and recommendations

Open Response Center to capture the persisted report status, prioritized recommendations, explanations, supporting evidence, and timeline.

Suggested screenshot: `docs/screenshots/05-final-report.png`

## Testing

```powershell
pytest -q
python -m compileall -q backend frontend scripts tests
```

Tests cover event generation, persistence, rule detection, Isolation Forest scoring, risk fusion, baseline false-positive behavior, agent orchestration, report persistence, and low-risk rejection.

## Limitations and future improvements

- Data is synthetic and does not represent production identity-provider schemas.
- SQLite is for local development, not high-volume multi-writer deployments.
- Detection currently processes loaded batches rather than a streaming queue.
- Isolation Forest baselines should be versioned and monitored per environment.
- MITRE mappings are a small rule-based subset, not a complete ATT&CK knowledge graph.
- Dashboard refresh is polling-based, not WebSocket/SSE streaming.
- Authentication, authorization, RBAC, audit logging, and multi-user workflows are not implemented.
- Response recommendations require human review and are never executed automatically.
- Future work includes streaming ingestion, PostgreSQL/Timescale storage, alert deduplication, entity resolution, analyst feedback loops, model monitoring, report export, and production deployment packaging.
