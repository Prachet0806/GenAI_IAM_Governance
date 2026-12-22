CREATE TRIGGER immutable_gateway_upstream_config_event
    BEFORE UPDATE OR DELETE ON gateway_upstream_config_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
