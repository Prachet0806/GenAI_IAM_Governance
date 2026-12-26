-- SQLite cannot change a CHECK in place, so both tables are rebuilt with every row, index and trigger.
-- Reviews go first: dropping them removes the triggers that name campaigns.
CREATE TABLE access_reviews_next (
    review_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role_id TEXT NOT NULL,
    status TEXT CHECK (status IN ('PENDING','APPROVED','REVOKED','CANCELLED')) DEFAULT 'PENDING',
    reviewer_comment TEXT,
    reviewer_sub TEXT,
    ai_risk_summary TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    reviewed_at TIMESTAMP,
    remediated_at TIMESTAMP,
    snapshot_id TEXT REFERENCES published_snapshots(snapshot_id),
    grant_id TEXT REFERENCES grant_paths(grant_id),
    observation_id TEXT REFERENCES grant_observations(observation_id),
    risk_assessment_id TEXT REFERENCES grant_risk_assessments(assessment_id),
    assigned_reviewer_sub TEXT,
    due_at TIMESTAMP,
    exception_state TEXT NOT NULL DEFAULT 'NONE'
        CHECK (exception_state IN ('NONE','OPEN','RESOLVED')),
    CHECK (
        status != 'REVOKED' OR (
            reviewer_comment IS NOT NULL AND reviewer_comment != ''
        )
    ),
    FOREIGN KEY(campaign_id) REFERENCES campaigns(campaign_id),
    FOREIGN KEY(user_id) REFERENCES users(user_id),
    FOREIGN KEY(role_id) REFERENCES roles(role_id)
);
INSERT INTO access_reviews_next SELECT
    review_id,campaign_id,user_id,role_id,status,reviewer_comment,reviewer_sub,
    ai_risk_summary,created_at,reviewed_at,remediated_at,
    snapshot_id,grant_id,observation_id,risk_assessment_id,
    assigned_reviewer_sub,due_at,exception_state
    FROM access_reviews;
DROP TABLE access_reviews;
ALTER TABLE access_reviews_next RENAME TO access_reviews;

CREATE TABLE campaigns_next (
    campaign_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    snapshot_id TEXT REFERENCES published_snapshots(snapshot_id),
    account_id TEXT,
    source_scope TEXT,
    owner_sub TEXT,
    due_at TIMESTAMP,
    state TEXT NOT NULL DEFAULT 'OPEN'
        CHECK (state IN ('OPEN','PAUSED','CLOSED','CANCELLED')),
    closed_at TIMESTAMP
);
INSERT INTO campaigns_next SELECT
    campaign_id,name,created_at,snapshot_id,account_id,source_scope,owner_sub,due_at,state,closed_at
    FROM campaigns;
DROP TABLE campaigns;
ALTER TABLE campaigns_next RENAME TO campaigns;

CREATE INDEX idx_reviews_status ON access_reviews(status);
CREATE UNIQUE INDEX uq_reviews_legacy_campaign
    ON access_reviews(user_id, role_id, campaign_id) WHERE grant_id IS NULL;
CREATE UNIQUE INDEX uq_reviews_legacy_pending
    ON access_reviews(user_id, role_id) WHERE status='PENDING' AND grant_id IS NULL;
CREATE UNIQUE INDEX uq_reviews_grant_campaign
    ON access_reviews(campaign_id, grant_id) WHERE grant_id IS NOT NULL;
CREATE UNIQUE INDEX uq_reviews_grant_pending
    ON access_reviews(grant_id) WHERE status='PENDING' AND grant_id IS NOT NULL;
CREATE INDEX idx_reviews_assignee_queue
    ON access_reviews(assigned_reviewer_sub, status, due_at);
CREATE TRIGGER pinned_review_binding_insert
    BEFORE INSERT ON access_reviews
    WHEN (NEW.snapshot_id IS NULL OR NEW.grant_id IS NULL
          OR NEW.observation_id IS NULL OR NEW.risk_assessment_id IS NULL)
      AND (NEW.snapshot_id IS NOT NULL OR NEW.grant_id IS NOT NULL
           OR NEW.observation_id IS NOT NULL OR NEW.risk_assessment_id IS NOT NULL)
    BEGIN SELECT RAISE(ABORT, 'review evidence binding must be complete'); END;
CREATE TRIGGER pinned_review_binding_update
    BEFORE UPDATE OF snapshot_id,grant_id,observation_id,risk_assessment_id
    ON access_reviews BEGIN
    SELECT RAISE(ABORT, 'review evidence binding is immutable');
END;
CREATE TRIGGER pinned_review_binding_matches
    BEFORE INSERT ON access_reviews
    WHEN NEW.snapshot_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM grant_observations go
        JOIN grant_risk_assessments gra
          ON gra.observation_id=go.observation_id
             AND gra.assessment_id=NEW.risk_assessment_id
        JOIN grant_paths gp ON gp.grant_id=go.grant_id
        JOIN published_snapshots ps ON ps.snapshot_id=go.snapshot_id
             AND ps.account_id=gp.account_id
        JOIN policy_risk_assessments pra ON pra.assessment_id=gra.policy_assessment_id
             AND pra.snapshot_id=go.snapshot_id
             AND pra.policy_id=gp.policy_id
             AND pra.policy_sha256=go.policy_sha256
        JOIN campaigns c ON c.campaign_id=NEW.campaign_id
        WHERE go.observation_id=NEW.observation_id
          AND go.snapshot_id=NEW.snapshot_id
          AND go.grant_id=NEW.grant_id
          AND c.snapshot_id=NEW.snapshot_id
          AND gp.principal_id=NEW.user_id
          AND gp.policy_id=NEW.role_id
    )
    BEGIN SELECT RAISE(ABORT, 'review evidence binding does not match'); END;
CREATE TRIGGER pinned_review_identity_update
    BEFORE UPDATE OF user_id,role_id ON access_reviews
    WHEN OLD.snapshot_id IS NOT NULL AND
         (NEW.user_id IS NOT OLD.user_id OR NEW.role_id IS NOT OLD.role_id)
    BEGIN SELECT RAISE(ABORT, 'review identity binding is immutable'); END;
