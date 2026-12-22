"""Investigation orchestration and persistence."""
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4
from backend.agents.types import AgentFinding, InvestigationContext, InvestigationReport
from backend.agents.triage import TriageAgent
from backend.agents.threat_analyst import ThreatAnalystAgent
from backend.agents.evidence import EvidenceAgent
from backend.agents.response import ResponseAgent
from backend.database.connection import get_connection
from backend.models.schemas import Detection
from backend.services.event_service import get_events_by_ids

class InvestigationOrchestrator:
    def __init__(self):
        self.agents = [TriageAgent(), ThreatAnalystAgent(), EvidenceAgent(), ResponseAgent()]

    def investigate(self, alert: Detection, database_path: Path) -> InvestigationReport:
        if alert.risk_score < 70 and alert.severity not in {"high", "critical"}:
            raise ValueError("only high-risk alerts may start an investigation")
        context = InvestigationContext(alert=alert, events=get_events_by_ids(database_path, alert.event_ids))
        findings = []
        for agent in self.agents:
            finding = agent.run(context); findings.append(finding); context.findings = findings
        analyst = next(f for f in findings if f.agent == "threat_analyst")
        evidence = next(f for f in findings if f.agent == "evidence")
        response = next(f for f in findings if f.agent == "response")
        report = InvestigationReport(incident_id=uuid4(), initial_alert=alert,
            threat_classification=analyst.metadata.get("threat_category", "Suspicious Activity"), severity=alert.severity,
            risk_score=alert.risk_score, agent_findings=findings, supporting_evidence=evidence.evidence,
            event_timeline=evidence.metadata.get("timeline", []), mitre_attack_mapping=[{"technique": analyst.metadata["mitre_technique"], "source": "rule mapping"}] if analyst.metadata.get("mitre_technique") else [],
            recommended_response_actions=response.metadata["actions"], confidence_score=sum(f.confidence for f in findings)/len(findings),
            investigation_status="completed", created_at=datetime.now(timezone.utc))
        self._save(report, database_path); return report

    @staticmethod
    def _save(report, database_path):
        with get_connection(database_path) as conn:
            conn.execute("INSERT INTO investigations VALUES (?, ?, ?, ?, ?)", (str(report.incident_id), report.initial_alert.model_dump_json(), report.model_dump_json(), report.investigation_status, report.created_at.isoformat()))

    @staticmethod
    def get(incident_id: UUID, database_path: Path):
        with get_connection(database_path) as conn:
            row = conn.execute("SELECT report FROM investigations WHERE incident_id = ?", (str(incident_id),)).fetchone()
        return InvestigationReport.model_validate_json(row[0]) if row else None
