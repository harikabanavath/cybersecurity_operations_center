"""HTTP routes for the SOC backend."""

from fastapi import APIRouter, HTTPException, Query

from backend.config import get_settings
from backend.models.schemas import EventListResponse, HealthResponse, IngestResponse, SecurityEventCreate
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
