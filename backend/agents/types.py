"""Typed structures shared by investigation agents."""
from datetime import datetime
from typing import Any
from uuid import UUID
from pydantic import BaseModel, Field
from backend.models.schemas import Detection, SecurityEvent

class AgentFinding(BaseModel):
    agent: str
    summary: str
    findings: list[str] = []
    evidence: list[dict[str, Any]] = []
    confidence: float = Field(ge=0, le=1)
    metadata: dict[str, Any] = {}

class InvestigationReport(BaseModel):
    incident_id: UUID
    initial_alert: Detection
    threat_classification: str
    severity: str
    risk_score: float
    agent_findings: list[AgentFinding]
    supporting_evidence: list[dict[str, Any]]
    event_timeline: list[dict[str, Any]]
    mitre_attack_mapping: list[dict[str, str]]
    recommended_response_actions: list[dict[str, str]]
    confidence_score: float = Field(ge=0, le=1)
    investigation_status: str
    created_at: datetime

class InvestigationContext(BaseModel):
    alert: Detection
    events: list[SecurityEvent]
    findings: list[AgentFinding] = []
