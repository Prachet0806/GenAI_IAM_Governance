-- Identity Center directory rows of one published snapshot (docs/unified-governance.md, 6.2).
CREATE TABLE identity_center_directory_users (
    snapshot_id TEXT NOT NULL REFERENCES published_snapshots(snapshot_id),
    principal_id TEXT NOT NULL,
    identity_store_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    user_name TEXT NOT NULL,
    -- Null when the source did not report a status; never read as enabled.
    user_status TEXT CHECK (user_status IN ('ENABLED','DISABLED')),
    external_ids TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, principal_id)
);
CREATE TABLE identity_center_directory_memberships (
    snapshot_id TEXT NOT NULL,
    user_principal_id TEXT NOT NULL,
    group_principal_id TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, user_principal_id, group_principal_id),
    FOREIGN KEY (snapshot_id, user_principal_id)
        REFERENCES identity_center_directory_users(snapshot_id, principal_id)
);

-- Declared "this account belongs to this person" (6.4). Terms never change; state comes from the events.
CREATE TABLE governance_identity_links (
    link_id TEXT PRIMARY KEY,
    human_issuer TEXT NOT NULL,
    human_sub TEXT NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('IAM_USER','IDC_USER')),
    target_ref TEXT NOT NULL,
    target_label TEXT NOT NULL,
    -- Account and snapshot in which the target was found when the link was proposed.
    account_id TEXT NOT NULL,
    snapshot_id TEXT NOT NULL REFERENCES published_snapshots(snapshot_id)
);
CREATE INDEX idx_identity_links_human ON governance_identity_links(human_issuer, human_sub);
CREATE INDEX idx_identity_links_target ON governance_identity_links(target_type, target_ref);
CREATE TABLE governance_identity_link_events (
    link_id TEXT NOT NULL REFERENCES governance_identity_links(link_id),
    seq INTEGER NOT NULL CHECK (seq > 0),
    event TEXT NOT NULL CHECK (event IN ('PROPOSED','CONFIRMED','DISPUTED','RESOLVED','REVOKED')),
    actor_sub TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (link_id, seq),
    CHECK ((seq = 1) = (event = 'PROPOSED'))
);
