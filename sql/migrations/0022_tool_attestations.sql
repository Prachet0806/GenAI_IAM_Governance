-- A person's statement of what a tool really does, bound to its exact contract hash.
-- Name-based classification is only a suggestion; ALLOW needs one of these (READ or WRITE).
CREATE TABLE ai_tool_attestations (
    attestation_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    tool_asset_id TEXT NOT NULL,
    tool_content_sha256 TEXT NOT NULL,
    capability TEXT NOT NULL CHECK (capability IN ('READ','WRITE')),
    suggested_capability TEXT,
    classification_version TEXT,
    evidence TEXT NOT NULL,
    attested_by TEXT NOT NULL,
    attested_at TEXT NOT NULL
);
CREATE INDEX idx_ai_tool_attestations_tool ON ai_tool_attestations(account_id, tool_asset_id, tool_content_sha256);
