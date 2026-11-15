"""Measure the in-process path. Model fitting stays outside the throughput loop."""

from __future__ import annotations

import argparse
import json
import platform
import random
import subprocess
import time
from pathlib import Path
from typing import Any

from siem_lab.events import DATASET, NOTICE, TENANT, generate_labeled, generate_load
from siem_lab.lab import Lab
from siem_lab.ml import compare
from siem_lab.models import Event
from siem_lab.report import render
from siem_lab.rules import RuleEngine

TARGETS = (100, 1_000, 5_000)
LOAD_SIZES = (2_000, 10_000, 30_000)
PETABYTE = 10**15


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("benchmarks/latest.json"))
    parser.add_argument("--report", type=Path, default=Path("analyst-ui/report.html"))
    args = parser.parse_args(argv)
    labeled = generate_labeled(3000)
    comparison = compare(labeled)
    demo_lab, demo = _demo(labeled)
    workloads = [_workload(size) for size in LOAD_SIZES]
    load_events = generate_load(LOAD_SIZES[-1])
    query_lab = Lab()
    query_lab.ingest(load_events)
    encoded = sum(len(json.dumps(event.as_dict()).encode("utf-8")) for event in load_events)
    bytes_per_event = encoded / len(load_events)
    payload: dict[str, Any] = {
        "notice": NOTICE,
        "dataset": DATASET,
        "deployment": "NO-GO",
        "price": "none",
        "tokens": 0,
        "transport": "in-process-log",
        "kafka": "not-run",
        "flink": "not-run",
        "opensearch": "not-run",
        "minio": "not-run",
        "postgres": "not-run",
        "grafana": "not-run",
        "prometheus_server": "not-run",
        "kubernetes": "not-run",
        "docker_local": "not-run",
        "mlflow": "not-run",
        "react_build": "not-run",
        "hosted_llm": "not-run",
        "petabyte": "not-run",
        "detection": comparison.as_dict(),
        "served_detector": comparison.served_detector,
        "demo_incident": demo,
        "workloads": workloads,
        "saturation": _saturation(workloads),
        "queries": _queries(query_lab, load_events),
        "cardinality": {
            "events": len(load_events),
            "distinct_users": len({event.user for event in load_events}),
            "distinct_devices": len({event.device for event in load_events}),
            "distinct_src_ips": len({event.src_ip for event in load_events}),
        },
        "encoded_json_bytes": encoded,
        "bytes_per_event": bytes_per_event,
        "events_per_decimal_petabyte": PETABYTE / bytes_per_event,
        "petabyte_note": (
            "Design arithmetic from encoded JSON bytes on the load sample. Not a load test."
        ),
        "hardware": _hardware(),
        "python": platform.python_version(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(render(demo_lab, payload), encoding="utf-8")
    print(
        json.dumps(
            {
                "served_detector": comparison.served_detector,
                "saturation": payload["saturation"],
            }
        )
    )
    return 0


def _demo(events: list[Event]) -> tuple[Lab, dict[str, object]]:
    lab = Lab()
    accepted = lab.ingest(events)
    incident = lab.cases.open_incident(TENANT, [next(iter(lab.cases.findings))], None, "analyst")
    lab.cases.assign(TENANT, incident.incident_id, "SYN-ANALYST-1", "analyst")
    lab.cases.add_note(
        TENANT,
        incident.incident_id,
        "Evidence copied from the finding.",
        "analyst",
    )
    lab.cases.set_status(TENANT, incident.incident_id, "investigating", "analyst")
    body = incident.as_dict()
    summary = {
        "accepted": accepted,
        "findings": len(lab.cases.findings),
        "alerts": len(lab.cases.alerts),
        "incident_id": body["incident_id"],
        "status": body["status"],
        "evidence_event_ids": body["evidence_event_ids"],
    }
    return lab, summary


def _workload(size: int) -> dict[str, object]:
    events = generate_load(size)
    lab = Lab(engine=RuleEngine())
    started = time.perf_counter()
    accepted = lab.ingest(events)
    elapsed = time.perf_counter() - started
    achieved = accepted / elapsed if elapsed else 0.0
    targets = {str(target): achieved >= target for target in TARGETS}
    return {
        "events": size,
        "accepted": accepted,
        "duplicates": lab.log.duplicates,
        "dead_letters": len(lab.log.dead_letters),
        "findings": len(lab.cases.findings),
        "elapsed_seconds": elapsed,
        "achieved_events_per_second": achieved,
        "targets": targets,
        "includes_model_fit": False,
    }


def _queries(lab: Lab, events: list[Event]) -> dict[str, object]:
    rng = random.Random(17)
    keyed: list[float] = []
    for _ in range(200):
        event = events[rng.randrange(len(events))]
        kind = rng.randrange(3)
        started = time.perf_counter()
        if kind == 0:
            lab.index.search(TENANT, user=event.user)
        elif kind == 1:
            lab.index.search(TENANT, device=event.device)
        else:
            lab.index.search(TENANT, src_ip=event.src_ip)
        keyed.append(time.perf_counter() - started)
    ranges: list[float] = []
    epochs = [event.epoch for event in events]
    for _ in range(50):
        left = epochs[rng.randrange(len(epochs))]
        right = epochs[rng.randrange(len(epochs))]
        start, end = (left, right) if left <= right else (right, left)
        started = time.perf_counter()
        lab.index.search(TENANT, start=start, end=end)
        ranges.append(time.perf_counter() - started)
    return {
        "index": "in-process-postings",
        "opensearch": "not-run",
        "keyed_lookups": _stats(keyed),
        "time_range_lookups": _stats(ranges),
        "rng": "random.Random(17)",
    }


def _saturation(workloads: list[dict[str, object]]) -> str:
    parts: list[str] = []
    for row in workloads:
        targets = row["targets"]
        if not isinstance(targets, dict):
            continue
        held = [str(name) for name, ok in targets.items() if ok]
        missed = [str(name) for name, ok in targets.items() if not ok]
        held_text = ", ".join(held) if held else "none"
        missed_text = ", ".join(missed) if missed else "none"
        parts.append(f"{row['events']} events: sustained {held_text}; missed {missed_text}")
    return "; ".join(parts)


def _stats(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {
        "min": ordered[0],
        "p50": ordered[len(ordered) // 2],
        "p95": ordered[int(0.95 * (len(ordered) - 1))],
        "max": ordered[-1],
        "calls": float(len(ordered)),
    }


def _hardware() -> dict[str, Any]:
    script = (
        "Get-CimInstance Win32_Processor | "
        "Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors | "
        "ConvertTo-Json -Compress; "
        "Get-CimInstance Win32_OperatingSystem | "
        "Select-Object FreePhysicalMemory,TotalVisibleMemorySize | ConvertTo-Json -Compress"
    )
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return {"source": "unavailable"}
    return _hardware_from_stdout(completed.stdout)


def _hardware_from_stdout(stdout: str) -> dict[str, Any]:
    lines = [line.strip() for line in stdout.splitlines() if line.strip().startswith("{")]
    if len(lines) < 2:
        return {"source": "unavailable"}
    cpu = json.loads(lines[0])
    memory = json.loads(lines[1])
    return {
        "processor": cpu.get("Name"),
        "cores": cpu.get("NumberOfCores"),
        "logical_processors": cpu.get("NumberOfLogicalProcessors"),
        "free_physical_memory_kb": memory.get("FreePhysicalMemory"),
        "total_visible_memory_kb": memory.get("TotalVisibleMemorySize"),
        "system": platform.system(),
    }


if __name__ == "__main__":
    raise SystemExit(main())
