-- An approval request lives a limited time. Expired ones are kept, closed, and no longer block
-- a new request for the same action.
ALTER TABLE agent_action_approvals ADD COLUMN expired_at TEXT;
DROP INDEX one_open_agent_action_approval;
CREATE UNIQUE INDEX one_open_agent_action_approval
    ON agent_action_approvals(principal_id, action_sha256)
    WHERE status IN ('PENDING','APPROVED') AND expired_at IS NULL;
