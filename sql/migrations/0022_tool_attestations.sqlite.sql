CREATE TRIGGER immutable_ai_tool_attestation_update
    BEFORE UPDATE ON ai_tool_attestations BEGIN
    SELECT RAISE(ABORT, 'tool attestations are immutable');
END;
CREATE TRIGGER immutable_ai_tool_attestation_delete
    BEFORE DELETE ON ai_tool_attestations BEGIN
    SELECT RAISE(ABORT, 'tool attestations are immutable');
END;
