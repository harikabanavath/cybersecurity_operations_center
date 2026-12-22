"""Synthetic-only event generation for demos and local testing."""

from datetime import datetime, timedelta, timezone
import random
from uuid import uuid4

from backend.models.schemas import SecurityEventCreate

EVENT_TYPES = ["successful_authentication", "failed_authentication", "multiple_failed_login_attempts",
    "unusual_geographic_access", "unusual_api_request_frequency", "privilege_escalation_attempt",
    "unauthorized_resource_access", "suspicious_service_to_service_communication",
    "unusual_access_outside_normal_hours", "repeated_requests_single_device_or_ip"]
REGIONS = ["IN-South", "IN-West", "US-East", "EU-West", "APAC-Singapore"]
RESOURCES = ["identity.login", "profile.read", "consent.records", "token.exchange", "admin.roles", "kyc.documents"]


class SyntheticEventGenerator:
    def __init__(self, seed: int | None = 42):
        self.random = random.Random(seed)

    def _event(self, timestamp, event_type, actor, ip, device, region, severity="low", frequency=1, **metadata):
        auth = "success" if event_type == "successful_authentication" else ("failure" if "auth" in event_type or "login" in event_type else "not_applicable")
        return SecurityEventCreate(event_id=uuid4(), timestamp=timestamp, source_ip=ip, actor_id=actor,
            event_type=event_type, resource=self.random.choice(RESOURCES), authentication_status=auth,
            request_frequency=frequency, geographic_region=region, device_id=device, severity=severity,
            metadata=metadata)

    def normal_activity(self, count: int, start: datetime | None = None) -> list[SecurityEventCreate]:
        start = start or datetime.now(timezone.utc) - timedelta(hours=24)
        return [self._event(start + timedelta(minutes=self.random.randint(0, 1439)),
            self.random.choices(["successful_authentication", "failed_authentication"], [0.94, 0.06])[0],
            f"user-{self.random.randint(1000,9999)}", f"192.0.2.{self.random.randint(1,254)}",
            f"device-{self.random.randint(100,999)}", self.random.choice(REGIONS), frequency=self.random.randint(1,5)) for _ in range(count)]

    def scenario(self, name: str, count: int = 20, start: datetime | None = None) -> list[SecurityEventCreate]:
        start = start or datetime.now(timezone.utc) - timedelta(minutes=count)
        actor, ip, device, region = "user-scenario-001", "198.51.100.42", "device-scenario-001", "EU-West"
        configs = {
            "brute-force": ("multiple_failed_login_attempts", "high", "credential stuffing pattern"),
            "credential-misuse": ("unusual_geographic_access", "high", "known user from unusual region"),
            "privilege-escalation": ("privilege_escalation_attempt", "critical", "role change outside workflow"),
            "api-abuse": ("unusual_api_request_frequency", "high", "burst exceeds baseline"),
            "unauthorized-access": ("unauthorized_resource_access", "high", "access denied by policy"),
        }
        if name not in configs: raise ValueError(f"unknown scenario: {name}")
        event_type, severity, note = configs[name]
        return [self._event(start + timedelta(seconds=i * 5), event_type, actor, ip, device, region, severity,
            120 if name == "api-abuse" else 1, scenario=name, scenario_note=note, correlation_id="corr-001") for i in range(count)]

    def burst(self, count: int, scenario: str = "brute-force") -> list[SecurityEventCreate]:
        return self.scenario(scenario, count)
