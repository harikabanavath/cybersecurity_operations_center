"""Pydantic schemas used by API boundaries."""

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    service: str


class SecurityEventCreate(BaseModel):
    event_id: UUID | None = None
    timestamp: datetime
    source_ip: str
    actor_id: str = Field(min_length=1, max_length=150)
    event_type: str = Field(min_length=1, max_length=100)
    resource: str
    authentication_status: Literal["success", "failure", "not_applicable"]
    request_frequency: int = Field(ge=0)
    geographic_region: str
    device_id: str
    severity: str = "low"
    metadata: dict[str, Any] = Field(default_factory=dict)


class SecurityEvent(SecurityEventCreate):
    model_config = ConfigDict(from_attributes=True)
    event_id: UUID
    created_at: datetime


class EventListResponse(BaseModel):
    items: list[SecurityEvent]
    total: int
    limit: int
    offset: int


class IngestResponse(BaseModel):
    accepted: int
    event_ids: list[UUID]


class Detection(BaseModel):
    detection_id: UUID
    rule_name: str
    event_ids: list[UUID]
    severity: str
    detection_timestamp: datetime
    explanation: str
    evidence: dict[str, Any]
    anomaly_score: float | None = None
    risk_score: float = Field(ge=0, le=100)
    reasons: list[str] = []


class DetectionRunResponse(BaseModel):
    detections: list[Detection]
    processed_events: int


class DetectionStats(BaseModel):
    total: int
    by_severity: dict[str, int]
    average_risk_score: float


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    severity: str = "medium"
    description: str = ""


class Incident(IncidentCreate):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    status: str = "open"
    created_at: datetime
    updated_at: datetime
