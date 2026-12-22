"""Deterministic rule and Isolation Forest threat detection."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from uuid import UUID, uuid4

import numpy as np
from sklearn.ensemble import IsolationForest

from backend.database.connection import get_connection
from backend.models.schemas import Detection, SecurityEvent

FEATURE_NAMES = ["failed_auth_frequency", "request_frequency", "access_time_deviation",
                 "unique_resources", "geographic_deviation", "privilege_level_change"]


@dataclass
class DetectionConfig:
    brute_force_window_minutes: int = 10
    brute_force_failures: int = 5
    api_frequency_threshold: int = 60
    restricted_attempts: int = 3
    anomaly_threshold: float = -0.10


class DetectionEngine:
    def __init__(self, config: DetectionConfig | None = None):
        self.config = config or DetectionConfig()
        self.model: IsolationForest | None = None

    def extract_features(self, events: list[SecurityEvent]) -> np.ndarray:
        by_actor = defaultdict(list)
        for event in events: by_actor[event.actor_id].append(event)
        rows = []
        for event in events:
            actor_events = by_actor[event.actor_id]
            failed = sum(e.authentication_status == "failure" for e in actor_events)
            resources = len({e.resource for e in actor_events})
            regions = len({e.geographic_region for e in actor_events})
            hour = event.timestamp.hour + event.timestamp.minute / 60
            deviation = min(abs(hour - 13), 24 - abs(hour - 13)) / 12
            privilege = int("privilege" in event.event_type or "admin" in event.resource)
            rows.append([failed, event.request_frequency, deviation, resources, int(regions > 1), privilege])
        return np.nan_to_num(np.asarray(rows, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)

    def train(self, baseline: list[SecurityEvent], database_path: Path | None = None) -> None:
        if not baseline: raise ValueError("baseline activity is required")
        self.model = IsolationForest(n_estimators=100, contamination="auto", random_state=42)
        self.model.fit(self.extract_features(baseline))
        if database_path:
            with get_connection(database_path) as conn:
                conn.execute("INSERT OR REPLACE INTO model_metadata VALUES (?, ?, ?, ?, ?)",
                    ("isolation_forest", datetime.now(timezone.utc).isoformat(), len(baseline),
                     self.config.anomaly_threshold, json.dumps(FEATURE_NAMES)))

    def score(self, events: list[SecurityEvent]) -> dict[UUID, float]:
        if self.model is None: raise RuntimeError("model must be trained before scoring")
        scores = self.model.decision_function(self.extract_features(events))
        return {event.event_id: float(score) for event, score in zip(events, scores)}

    def detect(self, events: list[SecurityEvent], baseline: list[SecurityEvent] | None = None,
               database_path: Path | None = None) -> list[Detection]:
        if baseline is not None: self.train(baseline, database_path)
        scores = self.score(events) if self.model else {}
        detections = self._rules(events)
        for event in events:
            score = scores.get(event.event_id)
            if score is not None and score < self.config.anomaly_threshold:
                detections.append(self._make("ml_anomaly", [event], "medium", "Isolation Forest flagged unusual feature combination",
                    {"anomaly_score": score}, score))
        for detection in detections: detection.risk_score = self._risk(detection)
        if database_path: self.persist(detections, database_path)
        return detections

    def _rules(self, events):
        out = []; ordered = sorted(events, key=lambda e: e.timestamp)
        groups = defaultdict(list)
        for e in ordered: groups[(e.source_ip, e.actor_id)].append(e)
        for key, group in groups.items():
            fails = [e for e in group if e.authentication_status == "failure"]
            if len(fails) >= self.config.brute_force_failures and (fails[-1].timestamp-fails[0].timestamp) <= timedelta(minutes=self.config.brute_force_window_minutes):
                out.append(self._make("brute_force", fails, "high", "Repeated failed authentication from one source within the configured window", {"failures":len(fails), "source_ip":key[0]}))
            if len({e.geographic_region for e in group}) > 1:
                out.append(self._make("geographic_anomaly", group, "medium", "Actor accessed the system from multiple regions", {"regions":list({e.geographic_region for e in group})}))
            restricted = [e for e in group if e.event_type == "unauthorized_resource_access"]
            if len(restricted) >= self.config.restricted_attempts:
                out.append(self._make("unauthorized_access", restricted, "high", "Repeated restricted-resource access attempts", {"attempts":len(restricted)}))
        for e in ordered:
            if e.request_frequency >= self.config.api_frequency_threshold or e.event_type == "unusual_api_request_frequency":
                out.append(self._make("api_abuse", [e], "high", "Request frequency exceeds configured baseline", {"request_frequency":e.request_frequency}))
            if e.event_type == "privilege_escalation_attempt": out.append(self._make("privilege_escalation", [e], "critical", "Administrative privilege change or access attempt detected", {"resource":e.resource}))
        return out

    def _make(self, name, events, severity, explanation, evidence, anomaly_score=None):
        ids = [e.event_id for e in events]
        return Detection(detection_id=uuid4(), rule_name=name, event_ids=ids, severity=severity,
            detection_timestamp=datetime.now(timezone.utc), explanation=explanation, evidence=evidence,
            anomaly_score=anomaly_score, risk_score=0, reasons=[explanation])

    @staticmethod
    def _risk(detection):
        base = {"low": 20, "medium": 45, "high": 70, "critical": 90}[detection.severity]
        corroboration = min(10, max(0, len(detection.event_ids) - 1) * 2)
        anomaly = 10 if detection.anomaly_score is not None else 0
        return float(min(100, base + corroboration + anomaly))

    @staticmethod
    def persist(detections, database_path):
        with get_connection(database_path) as conn:
            for d in detections:
                conn.execute("INSERT OR REPLACE INTO detections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (str(d.detection_id), d.rule_name, json.dumps([str(x) for x in d.event_ids]), d.severity,
                     d.detection_timestamp.isoformat(), d.explanation, json.dumps(d.evidence), d.anomaly_score,
                     d.risk_score, json.dumps(d.reasons)))

    @staticmethod
    def list_detections(database_path, severity=None):
        with get_connection(database_path) as conn:
            query = "SELECT * FROM detections" + (" WHERE severity = ?" if severity else "") + " ORDER BY detection_timestamp DESC"
            rows = conn.execute(query, [severity] if severity else []).fetchall()
        return [Detection(detection_id=UUID(r[0]), rule_name=r[1], event_ids=[UUID(x) for x in json.loads(r[2])], severity=r[3], detection_timestamp=datetime.fromisoformat(r[4]), explanation=r[5], evidence=json.loads(r[6]), anomaly_score=r[7], risk_score=r[8], reasons=json.loads(r[9])) for r in rows]
