# Autonomous Cybersecurity Operations Center

Production-inspired, locally runnable defensive cybersecurity monitoring MVP. This first milestone provides the modular backend foundation, SQLite persistence schema, Pydantic domain/API models, structured logging setup, and a FastAPI health endpoint. Detection, correlation, and investigation agents are intentionally deferred.

## Requirements

- Python 3.11+

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

## Run the backend

```powershell
uvicorn backend.main:app --reload
```

Open `http://127.0.0.1:8000/health`; expected response:

```json
{"status":"ok","service":"soc-backend"}
```

## Run the dashboard

In another terminal with the virtual environment active:

```powershell
streamlit run frontend/app.py
```

## Test

```powershell
pytest
```

SQLite is initialized automatically at `data/soc.db` when the API starts. Set `DATABASE_PATH` in `.env` to use another location.

## Synthetic event generation

All generated data uses documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`) and synthetic identities. It never connects to identity infrastructure or sends traffic.

Populate the local database with 1,000 events:

```powershell
python -m scripts.generate_events --count 1000
```

API examples:

```powershell
curl -X POST http://127.0.0.1:8000/events -H "Content-Type: application/json" -d "[...]"
curl "http://127.0.0.1:8000/events?limit=25&offset=0&severity=high"
```
