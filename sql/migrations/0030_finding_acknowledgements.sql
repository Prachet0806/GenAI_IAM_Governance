-- Findings are computed on read; only a person's acknowledgement is stored (docs/unified-governance.md, 10).
CREATE TABLE governance_finding_acknowledgements (
    acknowledgement_id TEXT PRIMARY KEY,
    finding_key TEXT NOT NULL,
    -- Applies only while the finding still has this evidence.
    evidence_sha256 TEXT NOT NULL,
    account_id TEXT NOT NULL,
    actor_sub TEXT NOT NULL,
    note TEXT NOT NULL,
    acknowledged_at TEXT NOT NULL
);
CREATE INDEX idx_finding_acknowledgements_key ON governance_finding_acknowledgements(finding_key, evidence_sha256);
