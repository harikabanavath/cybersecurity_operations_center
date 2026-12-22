"""Populate local SQLite with synthetic events. Usage: python scripts/generate_events.py --count 1000"""
import argparse
from backend.config import get_settings
from backend.database.connection import initialize_database
from backend.services.event_service import ingest_events
from backend.services.synthetic_events import SyntheticEventGenerator

parser = argparse.ArgumentParser(); parser.add_argument("--count", type=int, default=1000)
args = parser.parse_args(); generator = SyntheticEventGenerator(seed=7)
normal = generator.normal_activity(max(0, args.count - 100))
scenarios = ["brute-force", "credential-misuse", "privilege-escalation", "api-abuse", "unauthorized-access"]
events = normal + [event for scenario in scenarios for event in generator.scenario(scenario, 20)]
events = events[:args.count]
settings = get_settings(); initialize_database(settings.database_path)
saved = ingest_events(events, settings.database_path)
print(f"Inserted {len(saved)} synthetic events into {settings.database_path}")
