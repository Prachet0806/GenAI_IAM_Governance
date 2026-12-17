CREATE TRIGGER final_agent_delegation
    BEFORE UPDATE ON agent_delegations
    WHEN OLD.status = 'REVOKED' BEGIN
    SELECT RAISE(ABORT, 'revoked agent delegations are final');
END;
CREATE TRIGGER immutable_agent_delegation_terms
    BEFORE UPDATE OF delegation_id, account_id, principal_id, blueprint_id, blueprint_version,
        blueprint_sha256, tools, granted_by, granted_at, expires_at ON agent_delegations BEGIN
    SELECT RAISE(ABORT, 'agent delegation terms are immutable');
END;
CREATE TRIGGER retained_agent_delegations
    BEFORE DELETE ON agent_delegations BEGIN
    SELECT RAISE(ABORT, 'agent delegations are retained');
END;
CREATE TRIGGER final_agent_credential
    BEFORE UPDATE ON agent_credentials
    WHEN OLD.revoked_at IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'agent credentials can only be revoked once');
END;
CREATE TRIGGER immutable_agent_credential_terms
    BEFORE UPDATE OF jti, delegation_id, principal_id, account_id, issued_by, issued_at, expires_at
    ON agent_credentials BEGIN
    SELECT RAISE(ABORT, 'agent credential terms are immutable');
END;
CREATE TRIGGER retained_agent_credentials
    BEFORE DELETE ON agent_credentials BEGIN
    SELECT RAISE(ABORT, 'agent credentials are retained');
END;
CREATE TRIGGER immutable_agent_delegation_event_update
    BEFORE UPDATE ON agent_delegation_events BEGIN
    SELECT RAISE(ABORT, 'agent delegation events are immutable');
END;
CREATE TRIGGER immutable_agent_delegation_event_delete
    BEFORE DELETE ON agent_delegation_events BEGIN
    SELECT RAISE(ABORT, 'agent delegation events are immutable');
END;
