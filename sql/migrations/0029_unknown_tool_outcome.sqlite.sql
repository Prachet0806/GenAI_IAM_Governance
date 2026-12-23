-- SQLite cannot change a CHECK in place, so the table is rebuilt with every row and both triggers.
CREATE TABLE agent_tool_invocations_next (
    request_id TEXT PRIMARY KEY REFERENCES agent_policy_decisions(request_id),
    execution_id TEXT REFERENCES agent_executions(execution_id),
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCEEDED','TOOL_ERROR','UPSTREAM_UNAVAILABLE','UNKNOWN')),
    response_sha256 TEXT,
    error_code TEXT,
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    completed_at TEXT NOT NULL
);
INSERT INTO agent_tool_invocations_next
    SELECT request_id,execution_id,outcome,response_sha256,error_code,latency_ms,completed_at FROM agent_tool_invocations;
DROP TABLE agent_tool_invocations;
ALTER TABLE agent_tool_invocations_next RENAME TO agent_tool_invocations;
CREATE TRIGGER immutable_agent_tool_invocation_update
    BEFORE UPDATE ON agent_tool_invocations BEGIN
    SELECT RAISE(ABORT, 'agent tool invocations are immutable');
END;
CREATE TRIGGER immutable_agent_tool_invocation_delete
    BEFORE DELETE ON agent_tool_invocations BEGIN
    SELECT RAISE(ABORT, 'agent tool invocations are immutable');
END;
