import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_readme_quotes_this_measurement() -> None:
    payload = json.loads((ROOT / "benchmarks" / "latest.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    report = (ROOT / "analyst-ui" / "report.html").read_text(encoding="utf-8")
    rules = payload["detection"]["rules"]
    model = payload["detection"]["isolation_forest"]
    assert payload["saturation"] in readme
    assert payload["served_detector"] in readme
    assert str(payload["hardware"]["free_physical_memory_kb"]) in readme
    assert json.dumps(payload["workloads"][2]["achieved_events_per_second"]) in readme
    assert json.dumps(rules["precision"]) in readme
    assert json.dumps(rules["recall"]) in readme
    assert json.dumps(rules["false_positive_rate"]) in readme
    assert json.dumps(model["precision"]) in readme
    assert json.dumps(model["false_positive_rate"]) in readme
    assert json.dumps(payload["detection"]["threshold"]) in readme
    assert payload["served_detector"] in report
    assert payload["hardware"]["system"] == "Windows"
    assert "source" not in payload["hardware"]
