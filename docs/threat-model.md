# Threat model

This lab does not defend a network. The notes below are the boundaries of the synthetic control plane.

## Assets

The labeled event stream, the finding and incident records, and the lab tokens. Tokens are `lab-analyst`, `lab-admin`, and `lab-other`. They are published fixtures, not secrets for a real tenant.

## Boundaries that are enforced in process

- Tenant ids must start with `SYN-TENANT-`.
- A token is compared with `compare_digest` after a length check. A missing or unknown token is 401.
- Search, findings, alerts, assets, incidents, and audit rows are filtered to the token's tenant. Another tenant's incident id returns 404.
- Incident evidence is copied from findings. The client cannot attach an arbitrary event id.
- Suppression requires the admin role. The analyst role receives 403.
- The label is not passed into the model features.
- Gates do not open a socket. A non-local integration URL is reported as `remote-blocked` and is not included in the response.

## What this does not stop

There is no authentication service, no network policy, and no encryption in transit, because the API is a library exercised by `TestClient`. The static report is a file. Replay can withdraw findings, and an incident opened before the rewind keeps its copied evidence; that is intentional and visible in the audit. The detection content is three rules and one frozen anomaly comparison on synthetic labels. It is not a claim about catching an intrusion.
