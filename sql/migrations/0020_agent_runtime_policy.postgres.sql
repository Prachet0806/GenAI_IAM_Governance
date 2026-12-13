CREATE TRIGGER immutable_agent_executions
    BEFORE UPDATE OR DELETE ON agent_executions
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();
CREATE TRIGGER immutable_agent_policy_decisions
    BEFORE UPDATE OR DELETE ON agent_policy_decisions
    FOR EACH ROW EXECUTE FUNCTION reject_evidence_change();

CREATE FUNCTION guard_agent_action_approval() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'agent action approvals are retained';
    END IF;
    IF OLD.status IN ('DENIED','USED') THEN
        RAISE EXCEPTION 'denied and used agent action approvals are final';
    END IF;
    IF (NEW.approval_id, NEW.account_id, NEW.principal_id, NEW.action_sha256, NEW.server_asset_id,
        NEW.tool_asset_id, NEW.tool_name, NEW.arguments, NEW.requested_by_request, NEW.requested_at)
       IS DISTINCT FROM
       (OLD.approval_id, OLD.account_id, OLD.principal_id, OLD.action_sha256, OLD.server_asset_id,
        OLD.tool_asset_id, OLD.tool_name, OLD.arguments, OLD.requested_by_request, OLD.requested_at) THEN
        RAISE EXCEPTION 'the approved action is immutable';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER guard_agent_action_approvals
    BEFORE UPDATE OR DELETE ON agent_action_approvals
    FOR EACH ROW EXECUTE FUNCTION guard_agent_action_approval();
