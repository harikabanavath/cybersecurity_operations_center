from pathlib import Path
import pytest
from backend.database.connection import initialize_database
from backend.detection.engine import DetectionEngine
from backend.services.event_service import ingest_events
from backend.services.investigation_service import InvestigationOrchestrator
from backend.services.synthetic_events import SyntheticEventGenerator

def test_orchestration_outputs_and_persistence(tmp_path: Path):
    db = tmp_path / "investigation.db"; initialize_database(db)
    events = SyntheticEventGenerator(10).scenario("brute-force", 6)
    ingest_events(events, db)
    alert = DetectionEngine().detect(events)[0]
    report = InvestigationOrchestrator().investigate(alert, db)
    assert report.investigation_status == "completed"
    assert {f.agent for f in report.agent_findings} == {"triage", "threat_analyst", "evidence", "response"}
    assert report.event_timeline and report.recommended_response_actions
    assert InvestigationOrchestrator.get(report.incident_id, db).incident_id == report.incident_id

def test_low_risk_is_rejected(tmp_path: Path):
    db = tmp_path / "investigation.db"; initialize_database(db)
    events = SyntheticEventGenerator(11).normal_activity(1); ingest_events(events, db)
    alert = DetectionEngine()._make("test", events, "low", "test", {})
    with pytest.raises(ValueError): InvestigationOrchestrator().investigate(alert, db)
