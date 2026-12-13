CREATE TRIGGER frozen_blueprint_content
    BEFORE UPDATE OF content, content_sha256, author_sub ON blueprint_versions
    WHEN OLD.status <> 'DRAFT' BEGIN
    SELECT RAISE(ABORT, 'blueprint content is frozen after submission');
END;
CREATE TRIGGER final_blueprint_status
    BEFORE UPDATE ON blueprint_versions
    WHEN OLD.status IN ('REJECTED','REVOKED') BEGIN
    SELECT RAISE(ABORT, 'rejected and revoked blueprint versions are final');
END;
CREATE TRIGGER retained_blueprint_versions
    BEFORE DELETE ON blueprint_versions BEGIN
    SELECT RAISE(ABORT, 'blueprint versions are retained');
END;
CREATE TRIGGER immutable_blueprint_event_update
    BEFORE UPDATE ON blueprint_events BEGIN
    SELECT RAISE(ABORT, 'blueprint events are immutable');
END;
CREATE TRIGGER immutable_blueprint_event_delete
    BEFORE DELETE ON blueprint_events BEGIN
    SELECT RAISE(ABORT, 'blueprint events are immutable');
END;
