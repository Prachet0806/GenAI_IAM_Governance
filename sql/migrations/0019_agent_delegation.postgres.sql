CREATE FUNCTION guard_agent_delegation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'agent delegations are retained';
    END IF;
    IF OLD.status = 'REVOKED' THEN
        RAISE EXCEPTION 'revoked agent delegations are final';
    END IF;
    IF (NEW.delegation_id, NEW.account_id, NEW.principal_id, NEW.blueprint_id, NEW.blueprint_version,
        NEW.blueprint_sha256, NEW.tools, NEW.granted_by, NEW.granted_at, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.delegation_id, OLD.account_id, OLD.principal_id, OLD.blueprint_id, OLD.blueprint_version,
        OLD.blueprint_sha256, OLD.tools, OLD.granted_by, OLD.granted_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'agent delegation terms are immutable';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_agent_delegations
    BEFORE UPDATE OR DELETE ON agent_delegations
    FOR EACH ROW EXECUTE FUNCTION guard_agent_delegation();

CREATE FUNCTION guard_agent_credential() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'agent credentials are retained';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR (NEW.jti, NEW.delegation_id, NEW.principal_id, NEW.account_id,
            NEW.issued_by, NEW.issued_at, NEW.expires_at)
       IS DISTINCT FROM (OLD.jti, OLD.delegation_id, OLD.principal_id, OLD.account_id,
            OLD.issued_by, OLD.issued_at, OLD.expires_at) THEN
        RAISE EXCEPTION 'agent credentials can only be revoked once';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_agent_credentials
    BEFORE UPDATE OR DELETE ON agent_credentials
    FOR EACH ROW EXECUTE FUNCTION guard_agent_credential();
CREATE TRIGGER immutable_agent_delegation_events
    BEFORE UPDATE OR DELETE ON agent_delegation_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
