-- Firewall Rule Auditor — PostgreSQL schema (production-style variant).
-- The runnable demo uses the mirrored SQLite schema in
-- src/firewall_auditor/infra/db.py so it needs no database server.
-- All sample data is synthetic.

CREATE TABLE IF NOT EXISTS firewall_rules (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                TEXT NOT NULL,
    position            INTEGER NOT NULL CHECK (position >= 1),
    direction           TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    action              TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
    protocol            TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp', 'icmp', 'any')),
    source_cidr         CIDR NOT NULL,
    dest_cidr           CIDR NOT NULL,
    port_start          INTEGER CHECK (port_start BETWEEN 1 AND 65535),
    port_end            INTEGER CHECK (port_end BETWEEN 1 AND 65535),
    logging             BOOLEAN NOT NULL DEFAULT TRUE,
    enabled             BOOLEAN NOT NULL DEFAULT TRUE,
    owner               TEXT NOT NULL DEFAULT '',
    justification       TEXT NOT NULL DEFAULT '',
    expiry_date         DATE,
    hit_count           BIGINT NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    last_hit_days_ago   INTEGER CHECK (last_hit_days_ago >= 0),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (port_start IS NULL OR port_end IS NULL OR port_start <= port_end)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_firewall_rules_name_lower
    ON firewall_rules (lower(name));
CREATE INDEX IF NOT EXISTS idx_firewall_rules_position
    ON firewall_rules (direction, position);
CREATE INDEX IF NOT EXISTS idx_firewall_rules_expiry
    ON firewall_rules (expiry_date) WHERE enabled;

CREATE TABLE IF NOT EXISTS audit_runs (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    rule_count      INTEGER NOT NULL,
    finding_count   INTEGER NOT NULL,
    posture_score   INTEGER NOT NULL CHECK (posture_score BETWEEN 0 AND 100)
);

CREATE TABLE IF NOT EXISTS findings (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id              BIGINT NOT NULL REFERENCES audit_runs (id) ON DELETE CASCADE,
    rule_id             BIGINT REFERENCES firewall_rules (id) ON DELETE SET NULL,
    rule_name           TEXT NOT NULL DEFAULT '',
    related_rule_id     BIGINT REFERENCES firewall_rules (id) ON DELETE SET NULL,
    related_rule_name   TEXT NOT NULL DEFAULT '',
    category            TEXT NOT NULL,
    severity            TEXT NOT NULL
        CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    title               TEXT NOT NULL,
    detail              TEXT NOT NULL,
    recommendation      TEXT NOT NULL,
    risk_score          INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100)
);

CREATE INDEX IF NOT EXISTS idx_findings_run_risk
    ON findings (run_id, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_findings_category
    ON findings (category);

CREATE TABLE IF NOT EXISTS change_requests (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    title           TEXT NOT NULL,
    change_type     TEXT NOT NULL CHECK (change_type IN ('remove', 'modify', 'add')),
    description     TEXT NOT NULL DEFAULT '',
    target_rule_id  BIGINT REFERENCES firewall_rules (id) ON DELETE SET NULL,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    proposed_by     TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'proposed'
        CHECK (status IN ('proposed', 'approved', 'rejected', 'applied')),
    decided_by      TEXT NOT NULL DEFAULT '',
    decision_reason TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at      TIMESTAMPTZ,
    CHECK (decided_by = '' OR lower(decided_by) <> lower(proposed_by))
);

CREATE TABLE IF NOT EXISTS imports (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_format   TEXT NOT NULL CHECK (source_format IN ('csv', 'json')),
    imported        INTEGER NOT NULL,
    quarantined     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    import_id   BIGINT REFERENCES imports (id) ON DELETE CASCADE,
    row_number  INTEGER NOT NULL,
    reason      TEXT NOT NULL,
    raw         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT ''
);
