CREATE TRIGGER expired_agent_action_approval_is_final
    BEFORE UPDATE ON agent_action_approvals
    WHEN OLD.expired_at IS NOT NULL BEGIN
    SELECT RAISE(ABORT, 'expired agent action approvals are final');
END;
