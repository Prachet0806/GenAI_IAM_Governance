-- Certification of agent ownership and delegations (docs/unified-governance.md, 12). access_reviews is unchanged.
CREATE TABLE agent_certification_items (
    item_id TEXT PRIMARY KEY,
    item_type TEXT NOT NULL CHECK (item_type IN ('AGENT_OWNERSHIP','AGENT_DELEGATION')),
    batch_id TEXT NOT NULL,
    batch_name TEXT NOT NULL,
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    delegation_id TEXT REFERENCES agent_delegations(delegation_id),
    -- The access path as it was when the item was created.
    path_sha256 TEXT NOT NULL,
    path_kind TEXT NOT NULL,
    due_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK ((item_type = 'AGENT_DELEGATION') = (delegation_id IS NOT NULL)),
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
CREATE INDEX idx_certification_items_account ON agent_certification_items(account_id, created_at);

-- Assignments and the decision share one order, so a reassignment and a decision cannot both win.
CREATE TABLE agent_certification_events (
    item_id TEXT NOT NULL REFERENCES agent_certification_items(item_id),
    seq INTEGER NOT NULL CHECK (seq > 0),
    event TEXT NOT NULL CHECK (event IN ('ASSIGNED','APPROVED','REJECTED')),
    actor_sub TEXT NOT NULL,
    reviewer_sub TEXT NOT NULL,
    reason TEXT NOT NULL,
    -- What the reviewer saw; when it differs from the item's, they acknowledged the change.
    path_sha256 TEXT,
    declared_identity_acknowledged INTEGER NOT NULL DEFAULT 0 CHECK (declared_identity_acknowledged IN (0,1)),
    outcome TEXT,
    sod_bypassed INTEGER NOT NULL DEFAULT 0 CHECK (sod_bypassed IN (0,1)),
    created_at TEXT NOT NULL,
    PRIMARY KEY (item_id, seq),
    CHECK (seq > 1 OR event = 'ASSIGNED'),
    CHECK ((event = 'ASSIGNED') = (outcome IS NULL)),
    CHECK ((event = 'ASSIGNED') = (path_sha256 IS NULL))
);
CREATE UNIQUE INDEX one_agent_certification_decision
    ON agent_certification_events(item_id) WHERE event <> 'ASSIGNED';
