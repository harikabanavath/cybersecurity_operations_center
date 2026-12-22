from datetime import datetime, timezone
from pathlib import Path

from backend.database.connection import initialize_database
from backend.services.event_service import ingest_events, list_events
from backend.services.synthetic_events import SyntheticEventGenerator


def test_generation_is_consistent():
    events = SyntheticEventGenerator(1).scenario("brute-force", 5)
    assert len({event.event_id for event in events}) == 5
    assert all(event.metadata["correlation_id"] == "corr-001" for event in events)


def test_persistence_and_filtering(tmp_path: Path):
    db = tmp_path / "events.db"; initialize_database(db)
    saved = ingest_events(SyntheticEventGenerator(2).scenario("api-abuse", 3), db)
    items, total = list_events(db, 10, 0, severity="high")
    assert len(saved) == total == len(items) == 3
    assert items[0].request_frequency == 120
