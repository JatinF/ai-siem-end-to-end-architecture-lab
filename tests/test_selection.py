import json
from pathlib import Path

from siem_lab.events import generate_labeled
from siem_lab.selection import DATASET, SELECTION_SEED, evaluate_selection

ROOT = Path(__file__).resolve().parents[1]
SELECTION = ROOT / "benchmarks" / "selection-seed-29.json"
PUBLISHED = ROOT / "benchmarks" / "latest.json"


def test_default_labeled_seed_is_unchanged() -> None:
    left = generate_labeled(40)
    right = generate_labeled(40, seed=17)
    other = generate_labeled(40, seed=29)
    assert [event.user for event in left] == [event.user for event in right]
    assert [event.user for event in left] != [event.user for event in other]


def test_selection_file_matches_the_frozen_protocol() -> None:
    fresh = json.loads(json.dumps(evaluate_selection()))
    saved = json.loads(SELECTION.read_text(encoding="utf-8"))
    assert fresh == saved
    assert saved["dataset"] == DATASET
    assert saved["seed"] == SELECTION_SEED
    published = json.loads(PUBLISHED.read_text(encoding="utf-8"))
    locked = saved["locked_seed17_not_used_for_selection"]
    assert locked["used_for_selection"] is False
    assert locked["served_detector"] == published["served_detector"]
    detection = published["detection"]
    rules = detection["rules"]
    model = detection["isolation_forest"]
    assert locked["rules_precision"] == rules["precision"]
    assert locked["rules_recall"] == rules["recall"]
    assert locked["rules_false_positive_rate"] == rules["false_positive_rate"]
    assert locked["isolation_forest_precision"] == model["precision"]
    assert locked["isolation_forest_false_positive_rate"] == model["false_positive_rate"]
    assert locked["threshold"] == detection["threshold"]
    names = [row["name"] for row in saved["candidates_validation"]]
    assert names == [
        "rules",
        "forest-p1-base",
        "forest-p5-base",
        "forest-p10-base",
        "forest-p1-burst",
        "forest-p5-burst",
        "forest-p10-burst",
    ]
    assert "selected_test" in saved
    assert saved["production_alerting_threshold_acceptable"] is False
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert saved["selected"] in readme
    assert "production_alerting_threshold_acceptable" in readme
    assert json.dumps(saved["selected_test"]["precision"]) in readme
    assert json.dumps(saved["selected_test"]["false_positive_rate"]) in readme
