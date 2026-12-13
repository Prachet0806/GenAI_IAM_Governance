CREATE TRIGGER immutable_ai_asset_observations_update
    BEFORE UPDATE ON ai_asset_observations BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_asset_observations_delete
    BEFORE DELETE ON ai_asset_observations BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_assets_update
    BEFORE UPDATE ON ai_assets BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_assets_delete
    BEFORE DELETE ON ai_assets BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_asset_relationships_update
    BEFORE UPDATE ON ai_asset_relationships BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_asset_relationships_delete
    BEFORE DELETE ON ai_asset_relationships BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_asset_owners_update
    BEFORE UPDATE ON ai_asset_owners BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
CREATE TRIGGER immutable_ai_asset_owners_delete
    BEFORE DELETE ON ai_asset_owners BEGIN
    SELECT RAISE(ABORT, 'AI asset observations are immutable');
END;
