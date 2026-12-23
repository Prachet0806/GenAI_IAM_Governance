CREATE TRIGGER immutable_finding_acknowledgement_update
    BEFORE UPDATE ON governance_finding_acknowledgements BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
CREATE TRIGGER immutable_finding_acknowledgement_delete
    BEFORE DELETE ON governance_finding_acknowledgements BEGIN
    SELECT RAISE(ABORT, 'published evidence is immutable');
END;
