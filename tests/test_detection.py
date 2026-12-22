from pathlib import Path
from backend.database.connection import initialize_database
from backend.detection.engine import DetectionConfig, DetectionEngine
from backend.services.synthetic_events import SyntheticEventGenerator


def test_rules_and_fusion(tmp_path: Path):
    db = tmp_path / "d.db"; initialize_database(db); generator = SyntheticEventGenerator(3)
    events = generator.scenario("brute-force", 6)
    detections = DetectionEngine(DetectionConfig(brute_force_failures=5)).detect(events, database_path=db)
    assert any(d.rule_name == "brute_force" and d.risk_score >= 70 for d in detections)


def test_ml_scores_and_normal_activity(tmp_path: Path):
    db = tmp_path / "d.db"; initialize_database(db); generator = SyntheticEventGenerator(4)
    baseline = generator.normal_activity(40); suspicious = generator.scenario("api-abuse", 3)
    engine = DetectionEngine(); engine.train(baseline, db); scores = engine.score(suspicious)
    assert len(scores) == 3 and all(isinstance(value, float) for value in scores.values())
    normal_detections = engine.detect(baseline)
    assert not any(d.rule_name == "brute_force" for d in normal_detections)
