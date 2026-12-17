CREATE TRIGGER immutable_ai_asset_observations
    BEFORE UPDATE OR DELETE ON ai_asset_observations
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_ai_assets
    BEFORE UPDATE OR DELETE ON ai_assets
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_ai_asset_relationships
    BEFORE UPDATE OR DELETE ON ai_asset_relationships
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_ai_asset_owners
    BEFORE UPDATE OR DELETE ON ai_asset_owners
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
