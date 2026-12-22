"""HTTP routes for the SOC backend."""

from fastapi import APIRouter, HTTPException, Query

from backend.config import get_settings
from backend.models.schemas import Detection, DetectionRunResponse, DetectionStats, EventListResponse, HealthResponse, IngestResponse, SecurityEventCreate
from backend.agents.types import InvestigationReport, AgentFinding
from backend.services.investigation_service import InvestigationOrchestrator
from uuid import UUID
from backend.detection.engine import DetectionEngine
from backend.services.event_service import ingest_events, list_events

router = APIRouter()


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", service="soc-backend")


@router.post("/events", response_model=IngestResponse, status_code=201, tags=["events"])
def ingest(payload: list[SecurityEventCreate]) -> IngestResponse:
    saved = ingest_events(payload, get_settings().database_path)
    return IngestResponse(accepted=len(saved), event_ids=[event.event_id for event in saved])


@router.get("/events", response_model=EventListResponse, tags=["events"])
def get_events(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
               event_type: str | None = None, severity: str | None = None) -> EventListResponse:
    items, total = list_events(get_settings().database_path, limit, offset, event_type, severity)
    return EventListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post("/detections/run", response_model=DetectionRunResponse, tags=["detections"])
def run_detection() -> DetectionRunResponse:
    settings = get_settings(); events, _ = list_events(settings.database_path, 1000, 0)
    baseline = [e for e in events if e.event_type == "successful_authentication"]
    results = DetectionEngine().detect(events, baseline=baseline, database_path=settings.database_path)
    return DetectionRunResponse(detections=results, processed_events=len(events))


@router.get("/detections", response_model=list[Detection], tags=["detections"])
def get_detections(severity: str | None = None) -> list[Detection]:
    return DetectionEngine.list_detections(get_settings().database_path, severity)


@router.get("/detections/anomalies", response_model=list[Detection], tags=["detections"])
def get_anomaly_scores() -> list[Detection]:
    """Return persisted ML anomaly detections, including their raw scores."""
    return [d for d in DetectionEngine.list_detections(get_settings().database_path) if d.anomaly_score is not None]


@router.get("/detections/stats", response_model=DetectionStats, tags=["detections"])
def detection_stats() -> DetectionStats:
    detections = DetectionEngine.list_detections(get_settings().database_path)
    counts = {}; [counts.__setitem__(d.severity, counts.get(d.severity, 0) + 1) for d in detections]
    return DetectionStats(total=len(detections), by_severity=counts, average_risk_score=round(sum(d.risk_score for d in detections) / len(detections), 2) if detections else 0)


@router.post("/investigations/{detection_id}", response_model=InvestigationReport, tags=["investigations"])
def start_investigation(detection_id: UUID) -> InvestigationReport:
    detections = DetectionEngine.list_detections(get_settings().database_path)
    alert = next((d for d in detections if d.detection_id == detection_id), None)
    if not alert: raise HTTPException(status_code=404, detail="detection not found")
    try: return InvestigationOrchestrator().investigate(alert, get_settings().database_path)
    except ValueError as exc: raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/investigations/{incident_id}", response_model=InvestigationReport, tags=["investigations"])
def get_investigation(incident_id: UUID) -> InvestigationReport:
    report = InvestigationOrchestrator.get(incident_id, get_settings().database_path)
    if not report: raise HTTPException(status_code=404, detail="investigation not found")
    return report


@router.get("/investigations/{incident_id}/timeline", tags=["investigations"])
def get_timeline(incident_id: UUID) -> list[dict]:
    report = get_investigation(incident_id); return report.event_timeline


@router.get("/investigations/{incident_id}/agents", response_model=list[AgentFinding], tags=["investigations"])
def get_agent_outputs(incident_id: UUID) -> list[AgentFinding]:
    report = get_investigation(incident_id); return report.agent_findings
