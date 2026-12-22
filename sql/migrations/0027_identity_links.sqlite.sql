CREATE TRIGGER immutable_directory_user_update
    BEFORE UPDATE ON identity_center_directory_users BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_directory_user_delete
    BEFORE DELETE ON identity_center_directory_users BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_directory_membership_update
    BEFORE UPDATE ON identity_center_directory_memberships BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_directory_membership_delete
    BEFORE DELETE ON identity_center_directory_memberships BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_identity_link_update
    BEFORE UPDATE ON governance_identity_links BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_identity_link_delete
    BEFORE DELETE ON governance_identity_links BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_identity_link_event_update
    BEFORE UPDATE ON governance_identity_link_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_identity_link_event_delete
    BEFORE DELETE ON governance_identity_link_events BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
