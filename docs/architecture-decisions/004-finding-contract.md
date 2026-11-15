# ADR 004: Detection-to-analyst contract

## Status

Accepted.

## Decision

Every finding carries:

- `finding_id`, `tenant_id`, `detector`, and `rule_id`
- `evidence_event_ids`, a list of event ids that already exist in the log
- `start`, `end`, and `end_offset`
- `summary`
- `score` and `score_kind`

Rule findings use `score_kind` `rule` and a null score. The batch model uses `decision_function` and sets `score_is_probability` to false. An incident copies `evidence_event_ids` from the findings it cites. The API does not accept an evidence list from the client.

A finding is actionable when an analyst can open each evidence id in the log and see the user, device, address, and outcome that the summary names. The spray summary states the account count and the source address. The suspicious-login summary states the user and the prior-failure count. The privilege summary names the user.

## Consequence

Finding ids can change after a checkpoint rewind, because they are assigned from the length of the restored finding list. Tests and analysts should match evidence ids, not finding ids, across a replay. Suppression is keyed by tenant and rule id. It does not delete the finding. It skips the new alert and writes `finding_suppressed` to the audit trail.
