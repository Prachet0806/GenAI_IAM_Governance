-- What the reviewer saw, kept with the decision: the whole access path, and one key per thing it reaches,
-- so that later access can be compared with what was approved. NULL on decisions made before this.
ALTER TABLE agent_certification_events ADD COLUMN path_evidence TEXT;
ALTER TABLE agent_certification_events ADD COLUMN access_keys TEXT;
ALTER TABLE agent_certification_events ADD COLUMN evidence_gaps_acknowledged INTEGER NOT NULL DEFAULT 0
    CHECK (evidence_gaps_acknowledged IN (0,1));
