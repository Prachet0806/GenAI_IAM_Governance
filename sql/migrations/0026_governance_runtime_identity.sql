-- Declared upstream identity of an MCP server (docs/unified-governance.md, 7.3).
-- Kept out of the asset inventory: a second sighting with extra attributes would change the
-- server's content hash and make every Blueprint that pins it ineffective.
CREATE TABLE governance_runtime_identity_claims (
    claim_id TEXT PRIMARY KEY,
    relationship_key TEXT NOT NULL,
    account_id TEXT NOT NULL,
    server_asset_id TEXT NOT NULL,
    edge_type TEXT NOT NULL CHECK (edge_type IN ('CONFIGURED_TO_AUTHENTICATE_AS','CONFIGURED_HOSTED_AS')),
    target_type TEXT NOT NULL CHECK (target_type IN ('IAM_ROLE','IAM_USER','NON_AWS')),
    target_ref TEXT NOT NULL,
    -- Unique ID the ARN resolved to when declared; null when it did not resolve.
    pinned_principal_id TEXT,
    pinned_server_url TEXT NOT NULL,
    declared_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    declared_at TEXT NOT NULL,
    superseded_at TEXT,
    CHECK (target_type <> 'NON_AWS' OR pinned_principal_id IS NULL)
);
CREATE UNIQUE INDEX one_active_runtime_identity_claim
    ON governance_runtime_identity_claims(relationship_key) WHERE superseded_at IS NULL;

-- Resolves a declared ARN inside one published snapshot.
CREATE INDEX idx_grant_observations_principal_arn
    ON grant_observations(snapshot_id, principal_arn);
