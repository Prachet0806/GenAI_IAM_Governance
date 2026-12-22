CREATE TRIGGER immutable_directory_user
    BEFORE UPDATE OR DELETE ON identity_center_directory_users
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_directory_membership
    BEFORE UPDATE OR DELETE ON identity_center_directory_memberships
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_identity_link
    BEFORE UPDATE OR DELETE ON governance_identity_links
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_identity_link_event
    BEFORE UPDATE OR DELETE ON governance_identity_link_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
