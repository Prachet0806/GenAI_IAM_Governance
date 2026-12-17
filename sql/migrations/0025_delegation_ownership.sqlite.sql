CREATE TRIGGER immutable_agent_delegation_ownership
    BEFORE UPDATE OF owner_event_seq ON agent_delegations BEGIN
    SELECT RAISE(ABORT, 'agent delegation ownership binding is immutable');
END;
