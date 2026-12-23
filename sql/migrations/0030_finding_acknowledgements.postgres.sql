CREATE TRIGGER immutable_finding_acknowledgement
    BEFORE UPDATE OR DELETE ON governance_finding_acknowledgements
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
