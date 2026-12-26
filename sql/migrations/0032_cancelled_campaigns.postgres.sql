ALTER TABLE campaigns DROP CONSTRAINT campaigns_state_check;
ALTER TABLE campaigns ADD CONSTRAINT campaigns_state_check
    CHECK (state IN ('OPEN','PAUSED','CLOSED','CANCELLED'));
ALTER TABLE access_reviews DROP CONSTRAINT access_reviews_status_check;
ALTER TABLE access_reviews ADD CONSTRAINT access_reviews_status_check
    CHECK (status IN ('PENDING','APPROVED','REVOKED','CANCELLED'));
