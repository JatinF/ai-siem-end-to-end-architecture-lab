-- Applied by the integration job when DATABASE_URL is set.
-- The in-process CaseBook does not open a connection.
-- Asset rows stay in process memory and are not in this schema.

CREATE TABLE IF NOT EXISTS findings (
    finding_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    detector text NOT NULL,
    rule_id text NOT NULL,
    evidence_event_ids text NOT NULL,
    start_time text NOT NULL,
    end_time text NOT NULL,
    end_offset integer NOT NULL,
    summary text NOT NULL,
    score text NOT NULL,
    score_kind text NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    alert_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    finding_id text NOT NULL,
    rule_id text NOT NULL,
    status text NOT NULL,
    evidence_event_ids text NOT NULL,
    end_offset integer NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    status text NOT NULL,
    assignee text,
    finding_ids text NOT NULL,
    evidence_event_ids text NOT NULL,
    notes text NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id bigserial PRIMARY KEY,
    tenant_id text NOT NULL,
    action text NOT NULL,
    actor text NOT NULL,
    detail text NOT NULL
);

CREATE TABLE IF NOT EXISTS suppressions (
    tenant_id text NOT NULL,
    rule_id text NOT NULL,
    PRIMARY KEY (tenant_id, rule_id)
);
