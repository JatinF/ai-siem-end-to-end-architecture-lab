# Stream processing

The executed operators are Python functions: validate, enrich, deduplicate, windowed rules, and index rebuild. Checkpoint state is the rule offset, failure windows, source windows, and dedupe keys.

A Flink job manager was not started. There is no checkpoint stored in a distributed filesystem. Recovery tests call `crash_and_restore` inside the process.
