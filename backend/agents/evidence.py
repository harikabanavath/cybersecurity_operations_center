from backend.agents.types import AgentFinding, InvestigationContext

class EvidenceAgent:
    def run(self, context: InvestigationContext) -> AgentFinding:
        events = sorted(context.events, key=lambda event: event.timestamp)
        timeline = [{"timestamp": e.timestamp.isoformat(), "event_id": str(e.event_id), "event_type": e.event_type,
                     "actor_id": e.actor_id, "source_ip": e.source_ip, "resource": e.resource, "evidence_type": "direct"} for e in events]
        return AgentFinding(agent="evidence", summary=f"Built a timeline of {len(events)} related event(s).",
            findings=["Event records are direct evidence; behavioral interpretation remains inferred."], evidence=timeline,
            confidence=0.95 if events else 0.2, metadata={"timeline": timeline, "pattern_count": len({e.event_type for e in events})})
