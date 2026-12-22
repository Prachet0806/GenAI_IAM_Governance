-- Which credential and declared identity each gateway deployment uses per upstream (docs/unified-governance.md, 7.4).
CREATE TABLE gateway_upstream_config_events (
    deployment_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    upstream_url TEXT NOT NULL,
    seq INTEGER NOT NULL CHECK (seq > 0),
    event TEXT NOT NULL CHECK (event IN ('CONFIGURED','REMOVED')),
    -- Keyed hash of the token, never the token; comparable only within one key ID.
    credential_ref TEXT,
    credential_ref_key_id TEXT,
    declared_identity TEXT,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (deployment_id, account_id, upstream_url, seq),
    CHECK ((credential_ref IS NULL) = (credential_ref_key_id IS NULL)),
    CHECK (event = 'CONFIGURED' OR (seq > 1 AND credential_ref IS NULL AND declared_identity IS NULL))
);
