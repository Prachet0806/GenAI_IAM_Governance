-- AI Blueprints: approved agent configurations pinned to exact inventory hashes.
CREATE TABLE blueprints (
    blueprint_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    owner_sub TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (account_id, name),
    UNIQUE (blueprint_id, account_id)
);

-- Content is editable only while DRAFT; status changes are recorded in blueprint_events.
CREATE TABLE blueprint_versions (
    blueprint_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    account_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN ('DRAFT','SUBMITTED','REJECTED','PUBLISHED','DEPRECATED','REVOKED')
    ),
    content TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    author_sub TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (blueprint_id, version),
    FOREIGN KEY (blueprint_id, account_id) REFERENCES blueprints(blueprint_id, account_id)
);
CREATE UNIQUE INDEX one_published_blueprint_version
    ON blueprint_versions(blueprint_id) WHERE status = 'PUBLISHED';
CREATE UNIQUE INDEX one_open_blueprint_version
    ON blueprint_versions(blueprint_id) WHERE status IN ('DRAFT','SUBMITTED');

CREATE TABLE blueprint_events (
    event_id TEXT PRIMARY KEY,
    blueprint_id TEXT NOT NULL,
    -- Per-blueprint order; a concurrent writer collides on the unique key and rolls back.
    seq INTEGER NOT NULL CHECK (seq >= 1),
    version INTEGER NOT NULL,
    account_id TEXT NOT NULL,
    event TEXT NOT NULL CHECK (event IN (
        'CREATED','UPDATED','SUBMITTED','REJECTED','PUBLISHED','SUPERSEDED','DEPRECATED','REVOKED'
    )),
    actor_sub TEXT NOT NULL,
    reason TEXT,
    content_sha256 TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    UNIQUE (blueprint_id, seq),
    FOREIGN KEY (blueprint_id, version) REFERENCES blueprint_versions(blueprint_id, version)
);
