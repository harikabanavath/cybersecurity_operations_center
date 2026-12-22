"""Optional natural-language provider interface with a safe local fallback."""
from typing import Protocol

class ExplanationProvider(Protocol):
    def explain(self, prompt: str) -> str: ...

class LocalExplanationProvider:
    used_llm = False
    def explain(self, prompt: str) -> str:
        return "Deterministic local explanation: the alert is suspicious based on correlated telemetry; it is not confirmed malicious activity."
