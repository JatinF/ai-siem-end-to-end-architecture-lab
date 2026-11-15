"""Run the local measurement. This does not start Kafka, Flink, or OpenSearch."""

from siem_lab.bench import main

if __name__ == "__main__":
    raise SystemExit(main())
