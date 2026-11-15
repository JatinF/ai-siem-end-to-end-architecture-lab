-- NOT APPLIED. A PostgreSQL server was not started.
CREATE TABLE incidents (
    incident_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    status text NOT NULL,
    assignee text,
    evidence_event_ids text NOT NULL
);

CREATE TABLE audit_log (
    audit_id bigserial PRIMARY KEY,
    tenant_id text NOT NULL,
    action text NOT NULL
);
