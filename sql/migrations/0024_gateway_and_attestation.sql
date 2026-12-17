-- Existing executions lack a credential binding and must initialize again.
ALTER TABLE agent_executions ADD COLUMN delegation_id TEXT REFERENCES agent_delegations(delegation_id);
ALTER TABLE agent_executions ADD COLUMN credential_jti TEXT REFERENCES agent_credentials(jti);
ALTER TABLE agent_policy_decisions ADD COLUMN server_sha256 TEXT;
ALTER TABLE agent_policy_decisions ADD COLUMN evidence_version INTEGER NOT NULL DEFAULT 1 CHECK (evidence_version IN (1,2));
-- Legacy confirmations can be derived. Legacy overrides require review and a reason.
ALTER TABLE ai_tool_attestations ADD COLUMN disposition TEXT CHECK (disposition IN ('CONFIRMED','OVERRIDDEN','DISPUTED'));
ALTER TABLE ai_tool_attestations ADD COLUMN override_reason TEXT;

ALTER TABLE agent_executions ADD COLUMN verified_parent_execution_id TEXT REFERENCES agent_executions(execution_id);
CREATE TABLE agent_execution_handoffs (
    token_sha256 TEXT PRIMARY KEY,
    parent_execution_id TEXT NOT NULL REFERENCES agent_executions(execution_id),
    account_id TEXT NOT NULL,
    child_principal_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    FOREIGN KEY (child_principal_id, account_id) REFERENCES agent_principals(principal_id, account_id)
);
CREATE INDEX idx_agent_execution_handoff_expiry ON agent_execution_handoffs(expires_at);
