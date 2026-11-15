# ADR 001: Ingest-time enrichment versus detection-time enrichment

## Status

Accepted. The numbers in the benchmark file were not used to change this split.

## Decision

Normalize these fields before the event is appended:

- Required schema fields, including tenant prefix `SYN-TENANT-` and a label of `attack` or `benign`.
- Asset id, taken from the device catalog. `SYN-DEV-` plus digits becomes `SYN-ASSET-` plus those digits. Anything else becomes `SYN-ASSET-UNCATALOGUED`. A producer-supplied asset id is overwritten.

Compute these only while detecting or scoring, from earlier events in the same stream:

- Prior failed logins for the user, inside 600 seconds.
- Distinct users failing from the same source address, inside 600 seconds.
- Whether the device has been seen earlier in the stream.
- The hour, read from the timestamp already on the event.
- Whether the action is `privilege_change`.

The label is not a feature.

## Why

Identity and asset joins are stable facts about the event. Doing them once at ingest keeps every later consumer on the same asset id. Window counts change as the stream moves, so storing them on the event would freeze a value that the next event must recompute. Leaving them until detection time also keeps the raw log replayable: a restored checkpoint rebuilds the windows instead of trusting a previously written count.

## Consequence

A detection that needs a new join, such as a vulnerability flag, either extends the catalog at ingest or stays a detection-time feature. It does not get a second, conflicting asset id later in the pipeline.
