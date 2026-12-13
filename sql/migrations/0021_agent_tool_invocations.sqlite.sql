CREATE TRIGGER immutable_agent_tool_invocation_update
    BEFORE UPDATE ON agent_tool_invocations BEGIN
    SELECT RAISE(ABORT, 'agent tool invocations are immutable');
END;
CREATE TRIGGER immutable_agent_tool_invocation_delete
    BEFORE DELETE ON agent_tool_invocations BEGIN
    SELECT RAISE(ABORT, 'agent tool invocations are immutable');
END;
