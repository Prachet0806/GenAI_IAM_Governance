CREATE TRIGGER immutable_gateway_upstream_config_event_update
    BEFORE UPDATE ON gateway_upstream_config_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_gateway_upstream_config_event_delete
    BEFORE DELETE ON gateway_upstream_config_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
