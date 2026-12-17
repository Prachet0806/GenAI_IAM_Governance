CREATE TRIGGER immutable_agent_execution_update
    BEFORE UPDATE ON agent_executions BEGIN
    SELECT RAISE(ABORT, 'agent executions are immutable');
END;
CREATE TRIGGER immutable_agent_execution_delete
    BEFORE DELETE ON agent_executions BEGIN
    SELECT RAISE(ABORT, 'agent executions are immutable');
END;
CREATE TRIGGER immutable_agent_policy_decision_update
    BEFORE UPDATE ON agent_policy_decisions BEGIN
    SELECT RAISE(ABORT, 'agent policy decisions are immutable');
END;
CREATE TRIGGER immutable_agent_policy_decision_delete
    BEFORE DELETE ON agent_policy_decisions BEGIN
    SELECT RAISE(ABORT, 'agent policy decisions are immutable');
END;
CREATE TRIGGER final_agent_action_approval
    BEFORE UPDATE ON agent_action_approvals
    WHEN OLD.status IN ('DENIED','USED') BEGIN
    SELECT RAISE(ABORT, 'denied and used agent action approvals are final');
END;
CREATE TRIGGER immutable_agent_action
    BEFORE UPDATE OF approval_id, account_id, principal_id, action_sha256, server_asset_id,
        tool_asset_id, tool_name, arguments, requested_by_request, requested_at ON agent_action_approvals BEGIN
    SELECT RAISE(ABORT, 'the approved action is immutable');
END;
CREATE TRIGGER retained_agent_action_approvals
    BEFORE DELETE ON agent_action_approvals BEGIN
    SELECT RAISE(ABORT, 'agent action approvals are retained');
END;
