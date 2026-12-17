CREATE FUNCTION protect_agent_delegation_ownership() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'agent delegation ownership binding is immutable';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER immutable_agent_delegation_ownership
    BEFORE UPDATE OF owner_event_seq ON agent_delegations
    FOR EACH ROW EXECUTE FUNCTION protect_agent_delegation_ownership();
