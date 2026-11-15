import json
from pathlib import Path

import yaml

from siem_lab.schema import REQUIRED

ROOT = Path(__file__).resolve().parents[1]
BANNED = ("kafka", "pyflink", "opensearchpy", "openai", "anthropic")


def test_schema_required_fields_match() -> None:
    document = json.loads((ROOT / "schemas" / "security_event.json").read_text(encoding="utf-8"))
    assert document["required"] == list(REQUIRED)


def test_unapplied_service_markers() -> None:
    template = json.loads(
        (ROOT / "search" / "index-templates" / "security-events.json").read_text(encoding="utf-8")
    )
    dashboard = json.loads(
        (ROOT / "observability" / "grafana" / "dashboard.json").read_text(encoding="utf-8")
    )
    helm = yaml.safe_load((ROOT / "infrastructure" / "helm" / "values.yaml").read_text("utf-8"))
    postgres = (ROOT / "infrastructure" / "postgres" / "schema.sql").read_text(encoding="utf-8")
    prometheus = (ROOT / "observability" / "prometheus.yml").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert template["applied"] is False
    assert dashboard["loaded"] is False
    assert helm["applied"] is False
    assert "does not open a connection" in postgres
    assert "not loaded" in prometheus
    assert 'profiles: ["external"]' in compose
    assert 'profiles: ["lab"]' in compose


def test_source_does_not_import_banned_clients() -> None:
    offenders: list[str] = []
    for path in (ROOT / "src").rglob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped.startswith(("import ", "from ")):
                continue
            if any(name in stripped for name in BANNED):
                offenders.append(f"{path.name}: {stripped}")
    assert offenders == []
    gates = (ROOT / "src" / "siem_lab" / "gates.py").read_text(encoding="utf-8")
    assert "import socket" not in gates
