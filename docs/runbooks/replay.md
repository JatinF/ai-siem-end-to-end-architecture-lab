# Runbook: replay and checkpoint

A Kafka broker is not part of this runbook. The steps use the in-process log.

## Duplicate delivery

Append the same event id again. The log keeps one copy, increments `duplicates`, and the rule engine does not emit a second finding for the same dedupe key.

## Restore a checkpoint

1. Call `checkpoint` after a prefix of the log has been processed.
2. If later findings must be discarded, call `recover`.
3. Findings with `end_offset` past the checkpoint are removed from the case book. The audit action is `finding_withdrawn`.
4. Processing continues from the saved offset. Compare evidence event ids with a clean run. Finding id strings may differ.

## Search outage

Set the index unavailable. Event search returns 503. Incident create, note, assign, and status still use the case book. Call `rebuild_index` to load a new index from the log. That does not start OpenSearch.

## Do not

Do not point `KAFKA_BOOTSTRAP`, `OPENSEARCH_URL`, or `DATABASE_URL` at a host you do not intend to classify. Gates will not connect, and a non-local value is reported only as `remote-blocked`.
