-- New delegations bind the event that established their granting owner.
ALTER TABLE agent_delegations ADD COLUMN owner_event_seq INTEGER;
