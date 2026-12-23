ALTER TABLE agent_tool_invocations DROP CONSTRAINT agent_tool_invocations_outcome_check;
ALTER TABLE agent_tool_invocations ADD CONSTRAINT agent_tool_invocations_outcome_check
    CHECK (outcome IN ('SUCCEEDED','TOOL_ERROR','UPSTREAM_UNAVAILABLE','UNKNOWN'));
