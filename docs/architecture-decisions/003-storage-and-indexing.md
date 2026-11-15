# ADR 003: Storage and indexing

## Status

Accepted. Query times below are copied from `benchmarks/latest.json`. OpenSearch was not queried.

## Decision

The log is the system of record. The search index is a derived postings map, rebuilt from the log, not a second copy that must be checkpointed with the rule state. Keyword-style lookups are tenant plus user, device, or source address. Time bounds are applied after a keyed lookup, or by a bisect on append order when no key is given. Appends are required to be in time order.

The OpenSearch template in `search/index-templates/security-events.json` uses keyword fields for tenant, user, device, and source address, and a long for epoch. `"applied"` is false.

Historical object storage and Parquet were not implemented. The MinIO service in Compose is on the `external` profile and was not started, including by the integration job. PostgreSQL schema SQL is applied only by the integration job. The in-process case book does not open a connection. A PostgreSQL server was not started on this workstation. On `1ccada9`, the GitHub-hosted runner applied the schema and a second connection read the closed incident back.

## Measured interaction

On 30,000 load events the encoded JSON size was 10127443 bytes, or 337.58143333333334 bytes per event. A decimal petabyte divided by that size is 2962248220009.73 events. That division is not a load test, and the gates table marks `petabyte` as `not-run`. Price is none because no storage bill exists.

The same 30,000 events had 15543 distinct users, 4989 devices, and 29854 source addresses. Two hundred keyed lookups with `random.Random(17)` had p50 2.700020559132099e-06 seconds and p95 5.600013537332416e-06 seconds. Fifty time-range lookups had p50 0.00037799999699927866 seconds and p95 0.0008166999905370176 seconds. The keyed path is a dictionary hit. The time-range path walks a slice. An OpenSearch cluster would add network, merge, and cache costs that this process does not have, which is why these numbers are not quoted as search-cluster latency.

## Consequence

Retention cost is discussed as encoded bytes times time, not as a vendor price. If the index is lost, rebuild it from the log. Do not restore analyst workflow state from the index.
