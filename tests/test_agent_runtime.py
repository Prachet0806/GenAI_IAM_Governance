"""M5-M7: delegation, credentials, runtime policy decisions, MCP gateway and telemetry."""

from datetime import datetime, timedelta, timezone

import pytest

from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.agent_runtime import gateway, policy
from common.blueprints import registry as bp
from common.db import db
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_blueprints import _content, _pins, _record_mcp, _seed
from tests.test_migrations import postgres_schema  # noqa: F401

KEY = "k" * 40
TOOLS = (("files-mcp/read_file", "ALLOW"), ("files-mcp/delete_record", "REQUIRE_APPROVAL"))


def _soon(days=1):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _publish(conn, p, tools=TOOLS):
    content = _content(p, tools=tools)
    for tool in content["tools"]:
        if tool["asset_id"] == p["files-mcp/read_file"]["asset_id"]:
            tool["parameters"] = {"path": {"pattern": r"/srv/share/[a-z0-9_/-]+"}}
    blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", content)
    bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
    bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
    return blueprint


def _world(conn):
    """Published Blueprint for ops-agent and its ACTIVE principal owned by alice."""
    _seed(conn)
    p = _pins(conn)
    blueprint = _publish(conn, p)
    principal = agents.register(conn, ACCOUNT, p["ops-agent"]["asset_id"], "alice", "adam")
    agents.accept_ownership(conn, ACCOUNT, principal, "alice")
    return p, blueprint, principal


def _tool_ids(p):
    return [p["files-mcp/read_file"]["asset_id"], p["files-mcp/delete_record"]["asset_id"]]


def _call(token, session, rpc_id, tool, arguments, server="files-mcp"):
    body = {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    return gateway.handle(token, server, body, session, None)[0]


@pytest.fixture
def upstream(monkeypatch):
    """Fake upstream: records forwarded calls and the bearer the gateway used."""
    calls = []

    def http_rpc(url, bearer_token=None):
        def rpc(method, params=None, notify=False):
            if method == "tools/call":
                calls.append({"url": url, "bearer": bearer_token, **params})
                if params["arguments"].get("path") == "/srv/share/broken":
                    raise gateway.mcp.McpError("boom")
                return {"content": [{"type": "text", "text": "ok"}], "isError": False}
            return {} if not notify else None
        return rpc

    monkeypatch.setattr(gateway.mcp, "http_rpc", http_rpc)
    monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", KEY)
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", '{"files-mcp": "upstream-secret"}')
    return calls


def test_only_the_owner_delegates_blueprint_tools_and_credentials_revoke(database, monkeypatch):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        read_tool, delete_tool = _tool_ids(p)
        with pytest.raises(ValueError, match="current owner"):
            delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool], _soon(), "adam")
        with pytest.raises(ValueError, match="only tools the Blueprint approves"):
            delegations.grant(conn, ACCOUNT, principal, blueprint, [p["gpt"]["asset_id"]], _soon(), "alice")
        with pytest.raises(ValueError, match="within 30 days"):
            delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool], _soon(31), "alice")
        with pytest.raises(ValueError, match="within 30 days"):
            delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool], _soon(-1), "alice")
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool, delete_tool], _soon(), "alice")

        monkeypatch.delenv("AGENT_CREDENTIAL_SIGNING_KEY", raising=False)
        with pytest.raises(delegations.SigningKeyMissing):
            delegations.issue_credential(conn, ACCOUNT, grant, "alice")
        monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", KEY)
        with pytest.raises(ValueError, match="current owner"):
            delegations.issue_credential(conn, ACCOUNT, grant, "adam")
        with pytest.raises(ValueError, match="60 to 3600"):
            delegations.issue_credential(conn, ACCOUNT, grant, "alice", ttl_seconds=86400)
        issued = delegations.issue_credential(conn, ACCOUNT, grant, "alice", ttl_seconds=600)
        ident = delegations.verify_credential(conn, issued["token"])
        assert ident == {"jti": issued["jti"], "delegation_id": grant, "principal_id": principal, "account_id": ACCOUNT}

        monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", "x" * 40)  # another key's signature fails
        with pytest.raises(delegations.CredentialRejected):
            delegations.verify_credential(conn, issued["token"])
        monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", KEY)
        with pytest.raises(delegations.CredentialRejected):
            delegations.verify_credential(conn, issued["token"] + "x")

        delegations.revoke_credential(conn, ACCOUNT, issued["jti"], "alice")
        with pytest.raises(delegations.CredentialRejected):
            delegations.verify_credential(conn, issued["token"])
        with pytest.raises(ValueError, match="Credential not found"):
            delegations.revoke_credential(conn, ACCOUNT, issued["jti"], "mallory")
        with pytest.raises(ValueError, match="already revoked"):
            delegations.revoke_credential(conn, ACCOUNT, issued["jti"], "alice")

        delegations.revoke(conn, ACCOUNT, grant, "adam", "Admin cleanup", is_admin=True)
        with pytest.raises(ValueError, match="revoked or expired"):
            delegations.issue_credential(conn, ACCOUNT, grant, "alice")
        assert [e["event"] for e in delegations.history(conn, ACCOUNT, grant)] == [
            "GRANTED", "CREDENTIAL_ISSUED", "CREDENTIAL_REVOKED", "REVOKED"]
        assert delegations.list_delegations(conn, ACCOUNT, principal)[0]["state"] == "REVOKED"


def test_gateway_decides_stores_and_forwards_only_allowed_calls(database, upstream):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        read_tool, delete_tool = _tool_ids(p)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool, delete_tool], _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]

    with pytest.raises(gateway.GatewayError) as missing:
        gateway.handle(None, "files-mcp", {"method": "initialize", "id": 1}, None, None)
    assert missing.value.status == 401
    reply, headers = gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    session = headers["Mcp-Session-Id"]
    assert reply["result"]["capabilities"] == {"tools": {}}
    with pytest.raises(gateway.GatewayError) as unknown:
        _call(token, "not-a-session", 2, "read_file", {"path": "/srv/share/a"})
    assert unknown.value.status == 404
    listed = gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session, None)[0]
    assert [t["name"] for t in listed["result"]["tools"]] == ["delete_record", "read_file"]

    allowed = _call(token, session, 3, "read_file", {"path": "/srv/share/reports"})
    assert allowed["result"]["content"][0]["text"] == "ok"
    assert upstream[-1] == {"url": "https://files", "bearer": "upstream-secret", "name": "read_file",
                            "arguments": {"path": "/srv/share/reports"}}  # the agent's token never goes upstream
    assert _call(token, session, 3, "read_file", {"path": "/srv/share/reports"})["error"]["message"] == \
        "This request id was already decided"
    denied = _call(token, session, 4, "read_file", {"path": "/etc/passwd"})
    assert denied["error"]["data"]["decision"] == "DENY"
    assert denied["error"]["data"]["reasons"] == ["path does not match the allowed pattern"]
    assert _call(token, session, 5, "write_file", {})["error"]["data"]["reasons"] == ["Tool is not in the Blueprint"]
    assert _call(token, session, 6, "read_file", {"path": "/srv/share/a"}, server="other-mcp")["error"]["data"][
        "decision"] == "DENY"
    failed = _call(token, session, 7, "read_file", {"path": "/srv/share/broken"})
    assert failed["error"]["code"] == gateway.UPSTREAM_FAILED
    assert len(upstream) == 2

    pending = _call(token, session, 8, "delete_record", {"id": 7})["error"]["data"]
    assert pending["decision"] == "REQUIRE_APPROVAL"
    assert _call(token, session, 9, "delete_record", {"id": 7})["error"]["data"]["approval_id"] == pending["approval_id"]
    with db.get_connection() as conn:
        with pytest.raises(PermissionError):
            policy.decide_approval(conn, ACCOUNT, principal, pending["approval_id"], "adam", True, None)
        policy.decide_approval(conn, ACCOUNT, principal, pending["approval_id"], "alice", True, "Ticket 12")
        with pytest.raises(ValueError, match="not pending"):
            policy.decide_approval(conn, ACCOUNT, principal, pending["approval_id"], "alice", True, None)
    assert _call(token, session, 10, "delete_record", {"id": 8})["error"]["data"]["decision"] == "REQUIRE_APPROVAL"
    assert _call(token, session, 11, "delete_record", {"id": 7})["result"]["isError"] is False
    assert upstream[-1]["arguments"] == {"id": 7}
    assert _call(token, session, 12, "delete_record", {"id": 7})["error"]["data"]["decision"] == "REQUIRE_APPROVAL"

    with db.get_connection() as conn:
        rows = policy.activity(conn, ACCOUNT, principal)
        assert [(r["tool_name"], r["decision"], r["outcome"]) for r in reversed(rows)] == [
            ("read_file", "ALLOW", "SUCCEEDED"), ("read_file", "DENY", None), ("write_file", "DENY", None),
            ("read_file", "DENY", None), ("read_file", "ALLOW", "UPSTREAM_UNAVAILABLE"),
            ("delete_record", "REQUIRE_APPROVAL", None), ("delete_record", "REQUIRE_APPROVAL", None),
            ("delete_record", "REQUIRE_APPROVAL", None), ("delete_record", "ALLOW", "SUCCEEDED"),
            ("delete_record", "REQUIRE_APPROVAL", None)]
        assert all(r["evidence_verified"] and r["execution_id"] == session for r in rows)
        assert {r["owner_sub"] for r in rows} == {"alice"}
        assert [a["status"] for a in policy.list_approvals(conn, ACCOUNT, principal)].count("USED") == 1

        agents.suspend(conn, ACCOUNT, principal, "adam", "Incident")
    assert _call(token, session, 13, "read_file", {"path": "/srv/share/a"})["error"]["data"]["reasons"] == [
        "Agent principal is SUSPENDED"]
    with pytest.raises(gateway.GatewayError) as stopped:
        gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    assert stopped.value.status == 403


def test_changes_after_delegation_deny_without_any_write(database, upstream):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        read_tool, _ = _tool_ids(p)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool], _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    assert "result" in _call(token, session, 1, "read_file", {"path": "/srv/share/a"})
    assert _call(token, session, 2, "delete_record", {})["error"]["data"]["reasons"] == [
        "Tool is not delegated to this agent"]

    with db.get_connection() as conn:  # the tool's schema changes upstream
        _record_mcp(conn, "2026-12-05T00:00:00Z", read_schema={"type": "object", "properties": {
            "path": {"type": "string"}, "follow_links": {"type": "boolean"}}})
    reasons = _call(token, session, 3, "read_file", {"path": "/srv/share/a"})["error"]["data"]["reasons"]
    assert any("changed since it was pinned" in r for r in reasons)

    with db.get_connection() as conn:  # a re-pinned version is published: the old delegation stops
        _record_mcp(conn, "2026-12-06T00:00:00Z")
        bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(_pins(conn), tools=TOOLS[:1]))
        bp.submit(conn, ACCOUNT, blueprint, 2, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 2, "dana")
    assert _call(token, session, 4, "read_file", {"path": "/srv/share/a"})["error"]["data"]["reasons"] == [
        "Delegated Blueprint version is no longer the published version"]

    with db.get_connection() as conn:  # ownership moves: delegations from the old owner stop
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, [read_tool], _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
        manual = conn.cursor()
        db.execute(manual, "SELECT source_id FROM ai_asset_sources WHERE name='platform'")
        from common.ai_assets import registry as inventory
        inventory.record_observation(conn, ACCOUNT, manual.fetchone()[0], "2026-12-07T00:00:00Z", [
            {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops",
             "owners": [{"type": "USER", "ref": "alice"}, {"type": "USER", "ref": "frank"}]},
            {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"},
            {"kind": "RESOURCE", "external_id": "share", "name": "File share"}], [])
        agents.propose_owner(conn, ACCOUNT, principal, "frank", "adam", "Team move")
        agents.accept_ownership(conn, ACCOUNT, principal, "frank")
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    # (The agent's pin also changes, since its inventory owners are part of its hash.)
    assert "Delegation was granted by a previous owner" in _call(
        token, session, 1, "read_file", {"path": "/srv/share/a"})["error"]["data"]["reasons"]


def test_runtime_records_are_immutable_and_isolated(database, upstream):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p)[:1], _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    _call(token, session, 1, "read_file", {"path": "/srv/share/a"})
    for statement in ("UPDATE agent_policy_decisions SET decision='ALLOW'",
                      "DELETE FROM agent_policy_decisions",
                      "UPDATE agent_tool_invocations SET outcome='SUCCEEDED'",
                      "UPDATE agent_executions SET owner_sub='x'",
                      "UPDATE agent_delegations SET tools='[]'",
                      "UPDATE agent_delegations SET expires_at='2099-01-01T00:00:00+00:00'",
                      "DELETE FROM agent_delegations",
                      "UPDATE agent_credentials SET expires_at='2099-01-01T00:00:00+00:00'",
                      "UPDATE agent_delegation_events SET actor_sub='x'"):
        with pytest.raises(Exception):
            with db.get_connection() as conn:
                db.execute(conn.cursor(), statement)
    with db.get_connection() as conn:
        assert policy.activity(conn, OTHER, principal) == []
        assert delegations.load(conn, OTHER, grant) is None
        with pytest.raises(ValueError, match="Delegation not found"):
            delegations.revoke(conn, OTHER, grant, "alice", "x")


def test_racing_calls_use_an_approval_once(database, upstream):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p), _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    approval = _call(token, session, 1, "delete_record", {"id": 1})["error"]["data"]["approval_id"]
    with db.get_connection() as conn:
        policy.decide_approval(conn, ACCOUNT, principal, approval, "alice", True, None)
    barrier = Barrier(2)

    def call(rpc_id):
        barrier.wait()
        try:
            reply = _call(token, session, rpc_id, "delete_record", {"id": 1})
            return "forwarded" if "result" in reply else reply["error"]["data"]["decision"]
        except Exception as exc:  # the loser may fail on a row lock or busy database
            return type(exc).__name__

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(call, [2, 3]))
    assert outcomes.count("forwarded") == 1, outcomes
    assert len([c for c in upstream if c["name"] == "delete_record"]) == 1


def test_api_delegation_gateway_and_activity(database, upstream, monkeypatch):
    from fastapi.testclient import TestClient

    from api import review_service
    from common import auth

    monkeypatch.setenv("AGENT_ADMIN_GROUP", "agent-admins")
    monkeypatch.setenv("AUDITOR_GROUP", "auditors")
    monkeypatch.setenv("OIDC_ACCOUNT_SCOPE_CLAIM", "accounts")
    monkeypatch.setattr(auth, "verify_access_token", lambda token: dict(zip(
        ("sub", "groups", "accounts"),
        (lambda sub, groups, account: (sub, groups.split(","), [account]))(*token.split("|")))))
    client = TestClient(review_service.app)

    def call(method, path, who, body=None, headers=None):
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {who}", **(headers or {})})

    owner, admin, auditor = f"alice|staff|{ACCOUNT}", f"adam|agent-admins|{ACCOUNT}", f"ann|auditors|{ACCOUNT}"
    stranger = f"zed|staff|{ACCOUNT}"
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
    body = {"blueprint_id": blueprint, "tools": _tool_ids(p), "expires_at": _soon()}
    offered = call("GET", f"/agents/{principal}/delegable", owner).json()["blueprints"]
    assert [(b["blueprint_id"], sorted(t["name"] for t in b["tools"])) for b in offered] == [
        (blueprint, ["files-mcp/delete_record", "files-mcp/read_file"])]
    assert call("POST", f"/agents/{principal}/delegations", stranger, body).status_code == 403
    assert call("POST", f"/agents/{principal}/delegations", admin, body).status_code == 409
    created = call("POST", f"/agents/{principal}/delegations", owner, body)
    assert created.status_code == 201
    grant = created.json()["delegation_id"]
    assert call("POST", f"/agents/{principal}/delegations/{grant}/credentials", admin, {}).status_code == 409
    issued = call("POST", f"/agents/{principal}/delegations/{grant}/credentials", owner, {"ttl_seconds": 300})
    assert issued.status_code == 201 and issued.headers["cache-control"] == "no-store"
    token = issued.json()["token"]
    listed = call("GET", f"/agents/{principal}/delegations", auditor).json()["delegations"]
    assert "token" not in str(listed) and listed[0]["credentials"][0]["jti"] == issued.json()["jti"]

    gw = "/agent-gateway/mcp/files-mcp"
    assert client.post(gw, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401
    assert call("POST", gw, owner, {"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401
    init = call("POST", gw, token, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    session = {"Mcp-Session-Id": init.headers["mcp-session-id"]}
    assert call("POST", gw, token, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session).status_code == 202
    ok = call("POST", gw, token, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                  "params": {"name": "read_file", "arguments": {"path": "/srv/share/x"}}}, session)
    assert ok.json()["result"]["isError"] is False
    need = call("POST", gw, token, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                    "params": {"name": "delete_record", "arguments": {"id": 1}}}, session).json()
    approval = need["error"]["data"]["approval_id"]
    assert call("GET", f"/agents/{principal}/approvals", auditor).json()["approvals"][0]["arguments"] == {"id": 1}
    assert call("POST", f"/agents/{principal}/approvals/{approval}/approve", admin, {}).status_code == 403
    assert call("POST", f"/agents/{principal}/approvals/{approval}/deny", owner, {"reason": ""}).status_code == 409
    assert call("POST", f"/agents/{principal}/approvals/{approval}/deny", owner, {"reason": "No"}).json()[
        "status"] == "DENIED"
    activity = call("GET", f"/agents/{principal}/activity", auditor).json()["activity"]
    assert [a["decision"] for a in activity] == ["REQUIRE_APPROVAL", "ALLOW"]
    assert call("GET", f"/agents/{principal}/activity", stranger).status_code == 403

    assert call("POST", f"/agents/{principal}/delegations/{grant}/revoke", stranger, {"reason": "x"}).status_code == 403
    assert call("POST", f"/agents/{principal}/delegations/{grant}/revoke", admin, {"reason": "Rotate"}).json()[
        "status"] == "REVOKED"
    denied = call("POST", gw, token, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                                      "params": {"name": "read_file", "arguments": {"path": "/srv/share/x"}}}, session)
    assert denied.json()["error"]["data"]["reasons"] == ["Delegation is revoked"]
    assert call("POST", f"/agents/{principal}/credentials/{issued.json()['jti']}/revoke", owner).json()["revoked"]
    big = client.post(gw, content=b"{" + b" " * (2 * 1024 * 1024) + b"}",
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    assert big.status_code == 413
    assert call("POST", gw, token, {"jsonrpc": "2.0", "id": 5, "method": "tools/list"}, session).status_code == 401


def test_expired_delegation_and_credential_stop_working(database, upstream, monkeypatch):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p)[:1], _soon(), "alice")
        issued = delegations.issue_credential(conn, ACCOUNT, grant, "alice", ttl_seconds=3600)
        ident = delegations.verify_credential(conn, issued["token"])
        session = policy.start_execution(conn, ident)
    later = datetime.now(timezone.utc) + timedelta(days=2)
    monkeypatch.setattr(delegations, "_now", lambda: later)
    with db.get_connection() as conn:
        with pytest.raises(delegations.CredentialRejected):
            delegations.verify_credential(conn, issued["token"])
        decision = policy.decide(conn, ident, session, 1, "files-mcp", "read_file", {"path": "/srv/share/a"})
    assert (decision["decision"], decision["reasons"]) == ("DENY", ["Delegation has expired"])


def test_gateway_limits_approvals_load_and_failures(database, upstream, monkeypatch):
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p), _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
    first = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    with pytest.raises(gateway.GatewayError):
        gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, "no-such-execution")
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, first)[1]["Mcp-Session-Id"]

    monkeypatch.setattr(policy, "MAX_PENDING_APPROVALS", 2)
    assert _call(token, session, 1, "delete_record", {"id": 1})["error"]["data"]["decision"] == "REQUIRE_APPROVAL"
    assert _call(token, session, 2, "delete_record", {"id": 2})["error"]["data"]["decision"] == "REQUIRE_APPROVAL"
    capped = _call(token, session, 3, "delete_record", {"id": 3})["error"]["data"]
    assert (capped["decision"], capped["reasons"]) == ("DENY", ["Agent already has 2 calls waiting for approval"])
    assert _call(token, session, 4, "delete_record", {"id": 1})["error"]["data"]["decision"] == "REQUIRE_APPROVAL"

    real_decide = policy.decide

    def write_then_replay(conn, *args):  # a replay found after writes must leave nothing behind
        real_decide(conn, *args)
        raise policy.ReplayedRequest("This request id was already decided")

    monkeypatch.setattr(policy, "decide", write_then_replay)
    assert _call(token, session, 5, "delete_record", {"id": 9})["error"]["message"] == "This request id was already decided"
    monkeypatch.setattr(policy, "decide", real_decide)

    slots = gateway._slots
    monkeypatch.setattr(gateway, "_slots", __import__("threading").BoundedSemaphore(1))
    gateway._slots.acquire()
    assert _call(token, session, 6, "read_file", {"path": "/srv/share/a"})["error"]["code"] == gateway.UPSTREAM_FAILED
    monkeypatch.setattr(gateway, "_slots", slots)
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", '["not-an-object"]')
    assert _call(token, session, 7, "read_file", {"path": "/srv/share/a"})["error"]["code"] == gateway.UPSTREAM_FAILED
    assert not upstream

    with db.get_connection() as conn:
        rows = {r["request_id"].split(":")[1]: r for r in policy.activity(conn, ACCOUNT, principal)}
        approvals = policy.list_approvals(conn, ACCOUNT, principal)
    assert "5" not in rows and len(approvals) == 2
    assert {a["tool_name"] for a in approvals} == {"files-mcp/delete_record"}
    assert (rows["6"]["outcome"], rows["6"]["error_code"]) == ("UPSTREAM_UNAVAILABLE", "McpError")
    assert (rows["7"]["outcome"], rows["7"]["error_code"]) == ("UPSTREAM_UNAVAILABLE", "AttributeError")
    assert rows["1"]["claimed_parent_execution_id"] == first
