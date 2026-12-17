-- Agent principals: one identity per inventory agent, accepted by an authenticated owner.
-- A principal carries no permissions; access comes only from delegation and a Blueprint.
CREATE TABLE agent_principals (
    principal_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    agent_asset_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING','ACTIVE','SUSPENDED','DECOMMISSIONED')),
    owner_sub TEXT,
    pending_owner_sub TEXT,
    registered_by TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    CHECK (status IN ('PENDING','DECOMMISSIONED') OR owner_sub IS NOT NULL),
    UNIQUE (principal_id, account_id)
);
-- Decommissioned principals are never reused; a re-registered agent gets a new principal.
CREATE UNIQUE INDEX one_live_agent_principal
    ON agent_principals(account_id, agent_asset_id) WHERE status <> 'DECOMMISSIONED';

CREATE TABLE agent_principal_events (
    event_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    -- Per-principal order; a concurrent writer collides on the unique key and rolls back.
    seq INTEGER NOT NULL CHECK (seq >= 1),
    event TEXT NOT NULL CHECK (event IN (
        'REGISTERED','OWNER_PROPOSED','OWNER_ACCEPTED','SUSPENDED','REACTIVATED','DECOMMISSIONED'
    )),
    actor_sub TEXT NOT NULL,
    owner_sub TEXT,
    reason TEXT,
    recorded_at TEXT NOT NULL,
    UNIQUE (principal_id, seq),
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
