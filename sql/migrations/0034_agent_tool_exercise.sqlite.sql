CREATE TRIGGER count_agent_tool_exercise AFTER INSERT ON agent_tool_invocations WHEN NEW.outcome='SUCCEEDED' BEGIN
    INSERT INTO agent_tool_exercise
        SELECT d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id,1,NEW.completed_at
        FROM agent_policy_decisions d WHERE d.request_id=NEW.request_id AND d.tool_asset_id IS NOT NULL
    ON CONFLICT (account_id,principal_id,delegation_id,server_asset_id,tool_asset_id) DO UPDATE SET
        successful_calls=successful_calls+1,last_success_at=MAX(last_success_at,excluded.last_success_at);
END;
INSERT INTO agent_tool_exercise
    SELECT d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id,COUNT(*),MAX(i.completed_at)
    FROM agent_policy_decisions d JOIN agent_tool_invocations i ON i.request_id=d.request_id
    WHERE i.outcome='SUCCEEDED' AND d.tool_asset_id IS NOT NULL
    GROUP BY d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id;
