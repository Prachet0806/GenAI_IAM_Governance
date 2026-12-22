CREATE TRIGGER immutable_runtime_identity_claim_update
    BEFORE UPDATE ON governance_runtime_identity_claims
    WHEN OLD.superseded_at IS NOT NULL OR NEW.superseded_at IS NULL
        OR (NEW.claim_id,NEW.relationship_key,NEW.account_id,NEW.server_asset_id,NEW.edge_type,NEW.target_type,
            NEW.target_ref,NEW.pinned_principal_id,NEW.pinned_server_url,NEW.declared_by,NEW.reason,NEW.declared_at)
        IS NOT (OLD.claim_id,OLD.relationship_key,OLD.account_id,OLD.server_asset_id,OLD.edge_type,OLD.target_type,
            OLD.target_ref,OLD.pinned_principal_id,OLD.pinned_server_url,OLD.declared_by,OLD.reason,OLD.declared_at)
    BEGIN SELECT RAISE(ABORT, 'runtime identity claims are immutable');
END;
CREATE TRIGGER immutable_runtime_identity_claim_delete
    BEFORE DELETE ON governance_runtime_identity_claims BEGIN
    SELECT RAISE(ABORT, 'runtime identity claims are immutable');
END;
