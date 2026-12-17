CREATE TRIGGER final_agent_principal
    BEFORE UPDATE ON agent_principals
    WHEN OLD.status = 'DECOMMISSIONED' BEGIN
    SELECT RAISE(ABORT, 'decommissioned agent principals are final');
END;
CREATE TRIGGER immutable_agent_principal_identity
    BEFORE UPDATE OF principal_id, account_id, agent_asset_id, registered_by, registered_at
    ON agent_principals BEGIN
    SELECT RAISE(ABORT, 'agent principal identity is immutable');
END;
CREATE TRIGGER retained_agent_principals
    BEFORE DELETE ON agent_principals BEGIN
    SELECT RAISE(ABORT, 'agent principals are retained');
END;
CREATE TRIGGER immutable_agent_principal_event_update
    BEFORE UPDATE ON agent_principal_events BEGIN
    SELECT RAISE(ABORT, 'agent principal events are immutable');
END;
CREATE TRIGGER immutable_agent_principal_event_delete
    BEFORE DELETE ON agent_principal_events BEGIN
    SELECT RAISE(ABORT, 'agent principal events are immutable');
END;
