-- Delegation: an agent's owner lets its principal use some tools of one published
-- Blueprint version until an expiry. Credentials are short-lived tokens bound to one
-- delegation; only their ids are stored, so they can be revoked.
CREATE TABLE agent_delegations (
    delegation_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    blueprint_id TEXT NOT NULL,
    blueprint_version INTEGER NOT NULL,
    blueprint_sha256 TEXT NOT NULL,
    tools TEXT NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','REVOKED')),
    revoked_by TEXT,
    revoked_at TEXT,
    revoke_reason TEXT,
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id),
    FOREIGN KEY (blueprint_id, blueprint_version) REFERENCES blueprint_versions(blueprint_id, version)
);
CREATE INDEX idx_agent_delegations_principal ON agent_delegations(account_id, principal_id);

CREATE TABLE agent_credentials (
    jti TEXT PRIMARY KEY,
    delegation_id TEXT NOT NULL REFERENCES agent_delegations(delegation_id),
    principal_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX idx_agent_credentials_delegation ON agent_credentials(delegation_id);

CREATE TABLE agent_delegation_events (
    event_id TEXT PRIMARY KEY,
    delegation_id TEXT NOT NULL REFERENCES agent_delegations(delegation_id),
    account_id TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 1),
    event TEXT NOT NULL CHECK (event IN ('GRANTED','REVOKED','CREDENTIAL_ISSUED','CREDENTIAL_REVOKED')),
    actor_sub TEXT NOT NULL,
    jti TEXT,
    reason TEXT,
    recorded_at TEXT NOT NULL,
    UNIQUE (delegation_id, seq)
);
