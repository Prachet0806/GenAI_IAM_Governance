CREATE FUNCTION protect_runtime_identity_claim() RETURNS trigger AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.superseded_at IS NULL AND NEW.superseded_at IS NOT NULL
        AND to_jsonb(NEW) - 'superseded_at' = to_jsonb(OLD) - 'superseded_at' THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'runtime identity claims are immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER immutable_runtime_identity_claim
    BEFORE UPDATE OR DELETE ON governance_runtime_identity_claims
    FOR EACH ROW EXECUTE FUNCTION protect_runtime_identity_claim();
