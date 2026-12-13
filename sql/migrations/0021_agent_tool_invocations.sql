-- Outcome of every call the gateway forwarded, one per allowed decision (M7 telemetry).
CREATE TABLE agent_tool_invocations (
    request_id TEXT PRIMARY KEY REFERENCES agent_policy_decisions(request_id),
    execution_id TEXT REFERENCES agent_executions(execution_id),
    outcome TEXT NOT NULL CHECK (outcome IN ('SUCCEEDED','TOOL_ERROR','UPSTREAM_UNAVAILABLE')),
    response_sha256 TEXT,
    error_code TEXT,
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    completed_at TEXT NOT NULL
);
