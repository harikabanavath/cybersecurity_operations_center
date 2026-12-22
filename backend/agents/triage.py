from backend.agents.types import AgentFinding, InvestigationContext

class TriageAgent:
    def run(self, context: InvestigationContext) -> AgentFinding:
        alert = context.alert
        priority = "immediate" if alert.risk_score >= 85 or alert.severity == "critical" else "high"
        return AgentFinding(agent="triage", summary=f"{priority.title()} priority investigation for {alert.rule_name}.",
            findings=[f"Alert severity is {alert.severity}.", f"Risk score is {alert.risk_score:.1f}/100.", f"{len(context.events)} related event(s) retrieved."],
            evidence=[{"type": "alert", "rule_name": alert.rule_name, "risk_score": alert.risk_score}], confidence=1.0,
            metadata={"priority": priority, "event_count": len(context.events)})
