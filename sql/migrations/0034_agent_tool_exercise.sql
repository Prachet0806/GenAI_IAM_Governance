-- Successful calls per delegation, server and tool, so that reading an access path does not add up an agent's
-- whole call history. Only the triggers write it, in the transaction that records the call.
CREATE TABLE agent_tool_exercise (
    account_id TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    delegation_id TEXT NOT NULL,
    server_asset_id TEXT NOT NULL,
    tool_asset_id TEXT NOT NULL,
    successful_calls INTEGER NOT NULL CHECK (successful_calls > 0),
    last_success_at TEXT NOT NULL,
    PRIMARY KEY (account_id, principal_id, delegation_id, server_asset_id, tool_asset_id)
);
