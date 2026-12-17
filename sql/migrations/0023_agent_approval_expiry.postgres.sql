CREATE FUNCTION reject_expired_agent_action_approval() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'expired agent action approvals are final';
END
$$;
CREATE TRIGGER expired_agent_action_approval_is_final
    BEFORE UPDATE ON agent_action_approvals
    FOR EACH ROW WHEN (OLD.expired_at IS NOT NULL) EXECUTE FUNCTION reject_expired_agent_action_approval();
