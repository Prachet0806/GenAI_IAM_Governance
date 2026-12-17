CREATE FUNCTION guard_blueprint_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'blueprint versions are retained';
    END IF;
    IF OLD.status <> 'DRAFT' AND (NEW.content IS DISTINCT FROM OLD.content
            OR NEW.content_sha256 IS DISTINCT FROM OLD.content_sha256
            OR NEW.author_sub IS DISTINCT FROM OLD.author_sub) THEN
        RAISE EXCEPTION 'blueprint content is frozen after submission';
    END IF;
    IF OLD.status IN ('REJECTED','REVOKED') THEN
        RAISE EXCEPTION 'rejected and revoked blueprint versions are final';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_blueprint_versions
    BEFORE UPDATE OR DELETE ON blueprint_versions
    FOR EACH ROW EXECUTE FUNCTION guard_blueprint_version();
CREATE TRIGGER immutable_blueprint_events
    BEFORE UPDATE OR DELETE ON blueprint_events
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
