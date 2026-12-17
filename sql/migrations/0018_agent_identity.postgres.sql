CREATE FUNCTION guard_agent_principal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'agent principals are retained';
    END IF;
    IF OLD.status = 'DECOMMISSIONED' THEN
        RAISE EXCEPTION 'decommissioned agent principals are final';
    END IF;
    IF NEW.principal_id IS DISTINCT FROM OLD.principal_id
            OR NEW.account_id IS DISTINCT FROM OLD.account_id
            OR NEW.agent_asset_id IS DISTINCT FROM OLD.agent_asset_id
            OR NEW.registered_by IS DISTINCT FROM OLD.registered_by
            OR NEW.registered_at IS DISTINCT FROM OLD.registered_at THEN
        RAISE EXCEPTION 'agent principal identity is immutable';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_agent_principals
    BEFORE UPDATE OR DELETE ON agent_principals
    FOR EACH ROW EXECUTE FUNCTION guard_agent_principal();
CREATE TRIGGER immutable_agent_principal_events
    BEFORE UPDATE OR DELETE ON agent_principal_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
