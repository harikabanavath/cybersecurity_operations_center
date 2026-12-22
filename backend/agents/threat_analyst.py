from backend.agents.types import AgentFinding, InvestigationContext

class ThreatAnalystAgent:
    def run(self, context: InvestigationContext) -> AgentFinding:
        name = context.alert.rule_name
        mapping = {"brute_force": ("Credential Access", "T1110"), "api_abuse": ("Impact", "T1499"),
                   "privilege_escalation": ("Privilege Escalation", "T1548"), "unauthorized_access": ("Initial Access", "T1078"),
                   "geographic_anomaly": ("Credential Access", "T1078")}
        category, technique = mapping.get(name, ("Suspicious Activity", ""))
        reason = f"The {name} rule is supported by {len(context.events)} correlated event(s) sharing alert context."
        return AgentFinding(agent="threat_analyst", summary=f"Potential {category} activity.", findings=[reason],
            evidence=[{"event_id": str(e.event_id), "event_type": e.event_type} for e in context.events], confidence=0.82,
            metadata={"threat_category": category, "mitre_technique": technique, "classification_is_suspicious_not_confirmed": True})
