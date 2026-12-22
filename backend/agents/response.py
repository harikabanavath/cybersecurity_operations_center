from backend.agents.types import AgentFinding, InvestigationContext

class ResponseAgent:
    def run(self, context: InvestigationContext) -> AgentFinding:
        actions = [
            {"priority": "1", "action": "Review and validate the correlated event timeline", "why": "Confirm whether the alert reflects expected activity."},
            {"priority": "2", "action": "Apply organization-approved containment procedures if confirmed", "why": "Limit potential impact while preserving evidence."},
            {"priority": "3", "action": "Rotate or revalidate affected credentials through approved workflows", "why": "Reduce credential misuse risk when authentication abuse is confirmed."},
            {"priority": "4", "action": "Document analyst decision and close or escalate the incident", "why": "Maintain an auditable investigation outcome."},
        ]
        return AgentFinding(agent="response", summary="Prepared a defensive recommendation plan; no actions were executed.",
            findings=["Recommendations require human authorization and validation."], evidence=[], confidence=0.9,
            metadata={"actions": actions, "execution_mode": "recommendations_only"})
