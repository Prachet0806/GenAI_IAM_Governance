-- AI asset inventory. A source reports a complete asset set per observation;
-- observations and their rows are immutable history, never rewritten.
CREATE TABLE ai_asset_sources (
    source_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    source_type TEXT NOT NULL CHECK (source_type IN ('MANUAL','MCP','CONFIG')),
    name TEXT NOT NULL,
    registered_by TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    -- Advanced in the observation's transaction; orders and serializes observations.
    last_observed_at TEXT,
    UNIQUE (account_id, source_type, name),
    UNIQUE (source_id, account_id)
);

CREATE TABLE ai_asset_observations (
    observation_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    asset_count INTEGER NOT NULL CHECK (asset_count >= 0),
    relationship_count INTEGER NOT NULL CHECK (relationship_count >= 0),
    observation_sha256 TEXT NOT NULL,
    UNIQUE (source_id, observed_at),
    FOREIGN KEY (source_id, account_id) REFERENCES ai_asset_sources(source_id, account_id)
);
CREATE INDEX idx_ai_asset_observations_source
    ON ai_asset_observations(account_id, source_id, observed_at);

CREATE TABLE ai_assets (
    observation_id TEXT NOT NULL REFERENCES ai_asset_observations(observation_id),
    asset_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('AGENT','MODEL','MCP_SERVER','TOOL','RESOURCE')),
    external_id TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    attributes TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    PRIMARY KEY (observation_id, asset_id)
);
CREATE INDEX idx_ai_assets_asset ON ai_assets(asset_id);

CREATE TABLE ai_asset_relationships (
    observation_id TEXT NOT NULL,
    from_asset_id TEXT NOT NULL,
    relation TEXT NOT NULL CHECK (
        relation IN ('USES_MODEL','USES_TOOL','CONNECTS_TO','PROVIDES_TOOL','ACCESSES')
    ),
    to_asset_id TEXT NOT NULL,
    PRIMARY KEY (observation_id, from_asset_id, relation, to_asset_id),
    FOREIGN KEY (observation_id, from_asset_id) REFERENCES ai_assets(observation_id, asset_id),
    FOREIGN KEY (observation_id, to_asset_id) REFERENCES ai_assets(observation_id, asset_id)
);

CREATE TABLE ai_asset_owners (
    observation_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    owner_type TEXT NOT NULL CHECK (owner_type IN ('USER','TEAM')),
    owner_ref TEXT NOT NULL,
    PRIMARY KEY (observation_id, asset_id, owner_type, owner_ref),
    FOREIGN KEY (observation_id, asset_id) REFERENCES ai_assets(observation_id, asset_id)
);
