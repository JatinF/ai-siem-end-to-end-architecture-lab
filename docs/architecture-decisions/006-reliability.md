# ADR 006: Replay, checkpoint, and search loss

## Status

Accepted. The default tests exercise the in-process stand-ins. A Kafka broker and a Flink job manager were not started on this workstation. On `1ccada9`, GitHub Actions `ci` 43673280877 check `integration` 132687810770 started them on the hosted runner and passed the replay, savepoint, and search checks. No cluster rate was measured.

## Decision

Replay reads the log from an offset and returns the same event ids. Appending those events again increments the duplicate counter and does not create a second finding, because dedupe keys are part of checkpointed state.

A checkpoint stores the offset, the failure windows, the source windows, the dedupe keys, and the findings emitted at or before that offset. `crash_and_restore` drops findings whose `end_offset` is past the checkpoint, restores the windows, and processing continues from the saved offset. The case book withdraws findings and alerts past that offset and writes `finding_withdrawn`. Incidents already opened keep the evidence ids they copied. They are not deleted by the rewind.

If the search index is marked unavailable, lookups raise `SearchDown` and the API returns 503. Opening an incident still works, because incident state is not read from the index. `rebuild_index` fills a new index from log replay.

## Consequence

During a search outage, investigations that only need the case book continue, and ad hoc hunting waits for the rebuild. During a rewind, analysts can see a withdrawn finding in the audit. They should not assume the finding id string survived. Kafka replay and Flink recovery, on a real cluster, would need the same contracts: idempotent event ids, checkpointed dedupe keys, and a search index that can be rebuilt without being the workflow store.
