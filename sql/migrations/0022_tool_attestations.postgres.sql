CREATE TRIGGER immutable_ai_tool_attestations
    BEFORE UPDATE OR DELETE ON ai_tool_attestations
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
