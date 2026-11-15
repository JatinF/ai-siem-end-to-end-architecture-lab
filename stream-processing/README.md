# Stream processing

The executed operators are Python functions: validate, enrich, deduplicate, windowed rules, and index rebuild. Checkpoint state is the rule offset, failure windows, source windows, and dedupe keys.

A Flink job manager was not started on this workstation. Recovery tests for the Python engine call `crash_and_restore` inside the process.

`flink-job` is a Java DataStream job. It reads Kafka, keeps a 600-second list of failed logins keyed by source address, and emits one password-spray finding when five distinct users are in that window. Checkpoint interval is 5 seconds. Delivery is at-least-once. The integration workflow copies the Kafka connector into the Flink image, submits the jar, takes a savepoint after four users, restores it, and expects the fifth user to produce the finding. That workflow was not run on this workstation. On the GitHub-hosted runner, commit `1ccada9` job `integration` 132687810770 passed that check with the other four integration tests, 5 passed in 31.62 seconds.
