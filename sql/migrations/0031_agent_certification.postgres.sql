CREATE TRIGGER immutable_agent_certification_item
    BEFORE UPDATE OR DELETE ON agent_certification_items
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_agent_certification_event
    BEFORE UPDATE OR DELETE ON agent_certification_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
