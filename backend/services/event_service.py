"""Event ingestion and retrieval services."""

import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

from backend.database.connection import get_connection
from backend.models.schemas import SecurityEvent, SecurityEventCreate


def ingest_events(events: list[SecurityEventCreate], database_path: Path) -> list[SecurityEvent]:
    now = datetime.now(timezone.utc)
    saved: list[SecurityEvent] = []
    with get_connection(database_path) as connection:
        for event in events:
            event_id = event.event_id or uuid4()
            created_at = now
            connection.execute(
                """INSERT INTO security_events
                (event_id, source_ip, actor_id, event_type, resource, authentication_status,
                 request_frequency, geographic_region, device_id, severity, timestamp, metadata, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (str(event_id), event.source_ip, event.actor_id, event.event_type, event.resource,
                 event.authentication_status, event.request_frequency, event.geographic_region,
                 event.device_id, event.severity, event.timestamp.isoformat(), json.dumps(event.metadata),
                 created_at.isoformat()),
            )
            saved.append(SecurityEvent(**event.model_dump(exclude={"event_id"}), event_id=event_id, created_at=created_at))
    return saved


def list_events(database_path: Path, limit: int, offset: int, event_type: str | None = None,
                severity: str | None = None) -> tuple[list[SecurityEvent], int]:
    filters, params = [], []
    if event_type:
        filters.append("event_type = ?"); params.append(event_type)
    if severity:
        filters.append("severity = ?"); params.append(severity)
    where = f" WHERE {' AND '.join(filters)}" if filters else ""
    with get_connection(database_path) as connection:
        total = connection.execute("SELECT COUNT(*) FROM security_events" + where, params).fetchone()[0]
        rows = connection.execute("SELECT * FROM security_events" + where + " ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                                  params + [limit, offset]).fetchall()
    return [_row_to_event(row) for row in rows], total


def get_events_by_ids(database_path: Path, event_ids: list[UUID]) -> list[SecurityEvent]:
    if not event_ids:
        return []
    placeholders = ",".join("?" for _ in event_ids)
    with get_connection(database_path) as connection:
        rows = connection.execute(f"SELECT * FROM security_events WHERE event_id IN ({placeholders})",
                                  [str(event_id) for event_id in event_ids]).fetchall()
    return [_row_to_event(row) for row in rows]


def _row_to_event(row) -> SecurityEvent:
    return SecurityEvent(event_id=UUID(row["event_id"]), timestamp=datetime.fromisoformat(row["timestamp"]),
        source_ip=row["source_ip"], actor_id=row["actor_id"], event_type=row["event_type"],
        resource=row["resource"], authentication_status=row["authentication_status"],
        request_frequency=row["request_frequency"], geographic_region=row["geographic_region"],
        device_id=row["device_id"], severity=row["severity"], metadata=json.loads(row["metadata"]),
        created_at=datetime.fromisoformat(row["created_at"]))
