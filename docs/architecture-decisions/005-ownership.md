# ADR 005: Cross-team ownership

## Status

Accepted for this single codebase. The boundaries are the ones a platform team and a detection team would not share.

## Decision

| Record | Owner | Others may |
| --- | --- | --- |
| Event schema and tenant prefix | Ingest (`schema.py`) | Read the contract. Not redefine required fields in a detector. |
| Asset id | Catalog at ingest | Display the id. Not invent a second id in the case book. |
| Rule thresholds | Detection content (`detection/rules`) | Load them. The engine defaults match the shipped YAML: 5 distinct users and 3 prior failures. |
| Findings | The detector that emitted them | Copy them into an incident. Not rewrite evidence. |
| Alerts and suppression | Case book, with admin role for suppression | Detection does not close or hide an alert by itself. |
| Assets projected for the analyst | Case book, from evidence events | The projection is not the catalog source of truth. |
| Incidents, notes, assignment, status, audit | Case book | Detection does not transition incident status. |
| Search index | Derived from the log | Drop and rebuild. Not a system of record. |
| Served-detector choice | The frozen comparison | Not a per-request override. |

## Consequence

A detection change can add a finding. It cannot reassign an incident or suppress a rule. An analyst change can suppress a noisy rule for new alerts. It cannot change the YAML threshold. Schema changes go through ingest, because every downstream owner reads that contract.
