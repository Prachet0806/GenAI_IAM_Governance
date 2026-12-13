-- Runtime authorization. Every gateway request gets exactly one immutable decision keyed by
-- its request id (a replayed id is refused); a decision that cannot be stored authorizes nothing.
CREATE TABLE agent_executions (
    execution_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    owner_sub TEXT NOT NULL,
    -- Named by the agent at initialize and not verified: another agent could claim any execution.
    claimed_parent_execution_id TEXT REFERENCES agent_executions(execution_id),
    started_at TEXT NOT NULL,
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
CREATE INDEX idx_agent_executions_principal ON agent_executions(account_id, principal_id, started_at);

-- A human approval binds one exact action (principal, server, tool, arguments) and is used once.
CREATE TABLE agent_action_approvals (
    approval_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    action_sha256 TEXT NOT NULL,
    server_asset_id TEXT NOT NULL,
    tool_asset_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    arguments TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','DENIED','USED')),
    requested_by_request TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    decided_by TEXT,
    decided_at TEXT,
    decision_reason TEXT,
    used_by_request TEXT,
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
CREATE UNIQUE INDEX one_open_agent_action_approval
    ON agent_action_approvals(principal_id, action_sha256) WHERE status IN ('PENDING','APPROVED');

CREATE TABLE agent_policy_decisions (
    request_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    owner_sub TEXT,
    delegation_id TEXT NOT NULL,
    credential_jti TEXT NOT NULL,
    execution_id TEXT REFERENCES agent_executions(execution_id),
    blueprint_id TEXT,
    blueprint_version INTEGER,
    server_asset_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_asset_id TEXT,
    tool_sha256 TEXT,
    arguments_sha256 TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRE_APPROVAL')),
    reasons TEXT NOT NULL,
    approval_id TEXT REFERENCES agent_action_approvals(approval_id),
    decided_at TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    FOREIGN KEY (principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
CREATE INDEX idx_agent_policy_decisions_principal ON agent_policy_decisions(account_id, principal_id, decided_at);
CREATE INDEX idx_agent_policy_decisions_execution ON agent_policy_decisions(execution_id);
