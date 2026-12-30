CREATE FUNCTION count_agent_tool_exercise() RETURNS trigger AS $$
BEGIN
    INSERT INTO agent_tool_exercise
        SELECT d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id,1,NEW.completed_at
        FROM agent_policy_decisions d WHERE d.request_id=NEW.request_id AND d.tool_asset_id IS NOT NULL
    ON CONFLICT (account_id,principal_id,delegation_id,server_asset_id,tool_asset_id) DO UPDATE SET
        successful_calls=agent_tool_exercise.successful_calls+1,
        last_success_at=GREATEST(agent_tool_exercise.last_success_at,excluded.last_success_at);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;
-- Creating the trigger keeps new calls out until this commits, so the counts below miss none and repeat none.
CREATE TRIGGER count_agent_tool_exercise AFTER INSERT ON agent_tool_invocations
    FOR EACH ROW WHEN (NEW.outcome='SUCCEEDED') EXECUTE FUNCTION count_agent_tool_exercise();
INSERT INTO agent_tool_exercise
    SELECT d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id,COUNT(*),MAX(i.completed_at)
    FROM agent_policy_decisions d JOIN agent_tool_invocations i ON i.request_id=d.request_id
    WHERE i.outcome='SUCCEEDED' AND d.tool_asset_id IS NOT NULL
    GROUP BY d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id;
