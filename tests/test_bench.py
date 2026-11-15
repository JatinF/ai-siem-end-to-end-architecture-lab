import pytest
from tests.factory import make_event

from siem_lab.bench import (
    _demo,
    _hardware,
    _hardware_from_stdout,
    _queries,
    _saturation,
    _stats,
    _workload,
)
from siem_lab.lab import Lab
from siem_lab.report import render


def test_percentile_index() -> None:
    values = [float(item) for item in range(11)]
    stats = _stats(values)
    assert stats["p50"] == 5
    assert stats["p95"] == 9
    assert stats["calls"] == 11


def test_hardware_missing_powershell(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*_args: object, **_kwargs: object) -> object:
        raise FileNotFoundError

    monkeypatch.setattr("siem_lab.bench.subprocess.run", boom)
    assert _hardware() == {"source": "unavailable"}


def test_hardware_unusable_output(monkeypatch: pytest.MonkeyPatch) -> None:
    class Done:
        stdout = "not-json"

    monkeypatch.setattr("siem_lab.bench.subprocess.run", lambda *_args, **_kwargs: Done())
    assert _hardware() == {"source": "unavailable"}


def test_hardware_parser_uses_the_fixture_text() -> None:
    stdout = "\n".join(
        [
            '{"Name":"Example","NumberOfCores":1,"NumberOfLogicalProcessors":1}',
            '{"FreePhysicalMemory":1,"TotalVisibleMemorySize":2}',
        ]
    )
    parsed = _hardware_from_stdout(stdout)
    assert parsed["processor"] == "Example"
    assert parsed["cores"] == 1
    assert parsed["free_physical_memory_kb"] == 1


def test_helpers_do_not_write_the_benchmark_file() -> None:
    event = make_event(1, action="privilege_change", outcome="success", label="attack")
    _lab, summary = _demo([event])
    assert summary["incident_id"] == "SYN-INC-0001"
    assert summary["status"] == "investigating"
    row = _workload(20)
    assert row["accepted"] == 20
    assert row["includes_model_fit"] is False
    lab = Lab()
    events = [make_event(index, user=f"SYN-USER-{index}") for index in range(5)]
    lab.ingest(events)
    queries = _queries(lab, events)
    assert queries["opensearch"] == "not-run"
    assert queries["keyed_lookups"]["calls"] == 200
    text = _saturation(
        [
            {"events": 10, "targets": {"100": True, "1000": False}},
            {"events": 11, "targets": "nope"},
        ]
    )
    assert "sustained 100; missed 1000" in text


def test_report_escapes_the_notice() -> None:
    lab = Lab()
    lab.ingest([make_event(1, action="privilege_change", outcome="success", label="attack")])
    html = render(
        lab,
        {"notice": "<note>", "served_detector": "rules", "saturation": "none"},
    )
    assert "&lt;note&gt;" in html
    assert "SYN-INC" not in html
    assert "privilege_change" in html
