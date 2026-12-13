CREATE TRIGGER immutable_agent_tool_invocations
    BEFORE UPDATE OR DELETE ON agent_tool_invocations
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
