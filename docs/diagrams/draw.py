"""Hand-drawn diagrams for this repository: python docs/diagrams/draw.py

Writes docs/diagrams/sketch-*.svg. Edit the specs here, never the SVGs.
Output is deterministic (seeded jitter).
"""

from pathlib import Path

from sketch import write_all

OUT = Path(__file__).resolve().parent

DIAGRAMS = {
    "sketch-architecture": {
        "title": "Simulated AI SIEM: the executed in-process path",
        "subtitle": "One Python process, synthetic events (siem-v1-seed-17). "
        "Dashed boxes are production stand-ins that were not started on this workstation.",
        "rows": [
            {
                "label": "Ingest (one batch = validate → enrich → dedupe → rules → index)",
                "color": "blue",
                "chain": True,
                "boxes": [
                    ("gen", "Synthetic events", "siem-v1-seed-17\n3,000 labeled", "gray"),
                    ("val", "Schema validate", "invalid → dead letter", "blue"),
                    ("enr", "Catalog enrich", "users · devices · assets", "blue"),
                    ("log", "In-process log", "append · replay\nevent-id dedupe", "blue"),
                ],
            },
            {
                "groups": [
                    {
                        "label": "Detection",
                        "color": "orange",
                        "frac": 2,
                        "cols": 2,
                        "boxes": [
                            ("rules", "Rule engine (served)", "failure + source windows\n"
                             "checkpoint restore", "orange"),
                            ("forest", "Isolation Forest", "batch comparison only\n"
                             "not in the throughput loop", "white"),
                        ],
                    },
                    {
                        "label": "Search",
                        "color": "purple",
                        "frac": 1,
                        "cols": 1,
                        "boxes": [
                            ("idx", "Postings index", "user · device · address\n"
                             "time range · one tenant", "purple"),
                        ],
                    },
                ]
            },
            {
                "label": "Analyst workflow",
                "color": "green",
                "chain": True,
                "boxes": [
                    ("find", "8 findings", "evidence ids copied", "green"),
                    ("case", "Case book", "alerts · assets · incidents", "green"),
                    ("inc", "SYN-INC-0001", "status investigating", "green"),
                    ("page", "analyst-ui/report.html", "static page\n(React not built)", "green"),
                ],
            },
            {
                "label": "Production stand-ins (not started here; the CI integration job started "
                "Kafka, Flink, OpenSearch, PostgreSQL, Prometheus and Grafana)",
                "color": "gray",
                "fill": "white",
                "dash": "6 5",
                "boxes": [
                    ("kafka", "Kafka", "← in-process log"),
                    ("flink", "Flink", "← rule engine checkpoint"),
                    ("os", "OpenSearch", "← postings index"),
                    ("pg", "PostgreSQL", "← case book"),
                    ("minio", "MinIO · Parquet", "not-run"),
                ],
            },
        ],
        "edges": [
            ("log", "rules", "events"),
            ("log", "idx", "index"),
            ("rules", "find", "findings"),
            ("forest", "find", "compared, not served", {"dash": "6 5"}),
        ],
        "notes": [
            "In-process throughput: 48,647 / 111,894 / 97,344 events/s on 2k / 10k / 30k "
            "batches. Not Kafka, Flink or OpenSearch throughput."
        ],
    },
    "sketch-detector-decision": {
        "title": "Why the served detector stays rules",
        "subtitle": "Chronological 70 % cut. The bar is frozen in src/siem_lab/decision.py "
        "and was not edited after the scores.",
        "rows": [
            {
                "label": None,
                "chain": True,
                "boxes": [
                    ("data", "3,000 labeled events", "chronological cut 70 %", "gray"),
                    ("train", "Train 2,100 rows", "fit · 5th-percentile\nthreshold", "blue"),
                    ("test", "Test 900 rows", "14 attacks", "blue"),
                ],
            },
            {
                "groups": [
                    {
                        "label": "Rules",
                        "color": "orange",
                        "cols": 1,
                        "boxes": [
                            ("r", "precision 0.583 · recall 0.5", "FPR 0.0056\n"
                             "TP 7 · FP 5 · FN 7", "orange"),
                        ],
                    },
                    {
                        "label": "Isolation Forest",
                        "color": "gray",
                        "cols": 1,
                        "boxes": [
                            ("m", "precision 0.018 · recall 1.0", "FPR 0.865\n"
                             "flagged 780 of 900 rows", "white"),
                        ],
                    },
                ]
            },
            {
                "label": "Decision (frozen bar)",
                "color": "green",
                "boxes": [
                    ("bar", "precision ✗   recall ✓   FPR ✗", "bar: match rules on precision\n"
                     "and recall; FPR within +0.02", "red"),
                    ("serve", "Served detector: rules", "percentile not lowered after\n"
                     "seeing recall 1.0", "green"),
                ],
                "chain": True,
            },
        ],
        "edges": [("test", "r", "score"), ("test", "m", "score"),
                  ("r", "bar"), ("m", "bar")],
        "notes": [
            "Rule misses are by design of the generator: spray evidence cited at the threshold "
            "crossing, 4-account sprays, subtle events. False positives: one NAT burst."
        ],
    },
}

if __name__ == "__main__":
    write_all(DIAGRAMS, OUT)
