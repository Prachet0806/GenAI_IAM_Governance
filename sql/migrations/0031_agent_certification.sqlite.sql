CREATE TRIGGER immutable_agent_certification_item_update
    BEFORE UPDATE ON agent_certification_items BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_agent_certification_item_delete
    BEFORE DELETE ON agent_certification_items BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_agent_certification_event_update
    BEFORE UPDATE ON agent_certification_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_agent_certification_event_delete
    BEFORE DELETE ON agent_certification_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
