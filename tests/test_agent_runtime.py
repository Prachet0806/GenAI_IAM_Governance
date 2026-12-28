"""M5-M7: delegation, credentials, runtime policy decisions, MCP gateway and telemetry."""

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
    blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", _content(p, tools=tools))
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

    def http_rpc(url, bearer_token=None, extra_headers=None):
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
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", '{"111111111111": {"https://files": "upstream-secret"}}')
    return calls


def test_signing_key_rotation(database, monkeypatch):
    def keys(signing, secondary=""):
        monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", signing)
        monkeypatch.setenv("AGENT_CREDENTIAL_SECONDARY_KEY", secondary)

    def accepted(issued):
        try:
            return delegations.verify_credential(conn, issued["token"])["jti"] == issued["jti"]
        except delegations.CredentialRejected:
            return False

    new = "n" * 40
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p), _soon(), "alice")
        keys(KEY)
        before = delegations.issue_credential(conn, ACCOUNT, grant, "alice")
        keys(KEY, new)  # every instance accepts the new key before any signs with it
        assert accepted(delegations.issue_credential(conn, ACCOUNT, grant, "alice"))
        keys(new, KEY)
        after = delegations.issue_credential(conn, ACCOUNT, grant, "alice")
        assert accepted(before) and accepted(after)
        keys(new)
        assert accepted(after) and not accepted(before)
        keys(new, "short")
        with pytest.raises(delegations.SigningKeyMissing):
            delegations.verify_credential(conn, after["token"])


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
    assert denied["error"]["data"]["reasons"] == ["path is outside the tool's approved resources"]
    assert _call(token, session, "4b", "read_file", {"path": "/srv/share/../../etc/passwd"})["error"]["data"][
        "reasons"] == ["path is outside the tool's approved resources"]
    assert _call(token, session, "4c", "read_file", {"path": 7})["error"]["data"]["reasons"] == [
        "path breaks the tool's input schema (type)", "path is outside the tool's approved resources"]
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
            ("read_file", "ALLOW", "SUCCEEDED"), ("read_file", "DENY", None), ("read_file", "DENY", None),
            ("read_file", "DENY", None), ("write_file", "DENY", None),
            ("read_file", "DENY", None), ("read_file", "ALLOW", "UNKNOWN"),
            ("delete_record", "REQUIRE_APPROVAL", None), ("delete_record", "REQUIRE_APPROVAL", None),
            ("delete_record", "REQUIRE_APPROVAL", None), ("delete_record", "ALLOW", "SUCCEEDED"),
            ("delete_record", "REQUIRE_APPROVAL", None)]
        assert all(r["evidence_verified"] and r["execution_id"] == session for r in rows)
        assert {r["owner_sub"] for r in rows} == {"alice"}
        assert [a["status"] for a in policy.list_approvals(conn, ACCOUNT, principal)].count("USED") == 1

        agents.suspend(conn, ACCOUNT, principal, "adam", "Incident")
    with pytest.raises(gateway.GatewayError) as refused:
        _call(token, session, 13, "read_file", {"path": "/srv/share/a"})
    assert refused.value.status == 401
    with pytest.raises(gateway.GatewayError) as stopped:
        gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    assert stopped.value.status == 401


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
    session = gateway.handle(token, "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    with db.get_connection() as conn:
        manual = conn.cursor()
        db.execute(manual, "SELECT source_id FROM ai_asset_sources WHERE name='platform'")
        from common.ai_assets import registry as inventory
        inventory.record_observation(conn, ACCOUNT, manual.fetchone()[0], "2026-12-07T00:00:00Z", [
            {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops",
             "owners": [{"type": "USER", "ref": "alice"}, {"type": "USER", "ref": "frank"}]},
            {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"},
            {"kind": "RESOURCE", "external_id": "share", "name": "File share",
             "attributes": {"locator": "/srv/share/"}}], [])
        agents.propose_owner(conn, ACCOUNT, principal, "frank", "adam", "Team move")
        agents.accept_ownership(conn, ACCOUNT, principal, "frank")
    # (The agent's pin also changes, since its inventory owners are part of its hash.)
    with pytest.raises(gateway.GatewayError) as refused:
        _call(token, session, 1, "read_file", {"path": "/srv/share/a"})
    assert refused.value.status == 401


class _Tool(BaseHTTPRequestHandler):
    """Real MCP server whose tools/call runs, then answers as `mode` says."""
    mode, ran = "", []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        reply, status = b'{"jsonrpc":"2.0","id":%d,"result":{}}' % body.get("id", 0), 200
        if body["method"] == "tools/call":
            _Tool.ran.append(body["params"]["arguments"])
            reply, status = {
                "surrogate": (b'{"id":2,"result":{"content":[{"type":"text","text":"\\ud800"}]}}', 200),
                "nan": (b'{"id":2,"result":{"value":NaN}}', 200),
                "not json": (b"<html>", 200),
                "rpc error": (b'{"id":2,"error":{"code":-32603,"message":"crashed"}}', 200),
                "http 500": (b"", 500),
                "timeout": (None, 200),
                "dropped": (None, 200),
                "tool error": (b'{"id":2,"result":{"isError":true}}', 200),
            }[self.mode]
            if self.mode == "timeout":
                time.sleep(1)
            if reply is None:
                return
        elif self.mode == "initialize fails":
            status = 503
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


@pytest.mark.parametrize("mode,outcome,error_code,ran", [
    ("surrogate", "UNKNOWN", "UnicodeEncodeError", 1),
    ("nan", "UNKNOWN", "ValueError", 1),
    ("not json", "UNKNOWN", "JSONDecodeError", 1),
    ("rpc error", "UNKNOWN", "McpError", 1),
    ("http 500", "UNKNOWN", "McpError", 1),
    ("timeout", "UNKNOWN", "TimeoutError", 1),
    ("dropped", "UNKNOWN", "RemoteDisconnected", 1),
    ("tool error", "TOOL_ERROR", None, 1),
    ("initialize fails", "UPSTREAM_UNAVAILABLE", "McpError", 0),
    ("refused", "UPSTREAM_UNAVAILABLE", "ConnectionRefusedError", 0),
    ("refused at the call", "UPSTREAM_UNAVAILABLE", "ConnectionRefusedError", 0),
])
def test_outcome_says_whether_the_tool_may_have_run(database, monkeypatch, mode, outcome, error_code, ran):
    from fastapi.testclient import TestClient

    from api import review_service

    for name, value in (("AGENT_CREDENTIAL_SIGNING_KEY", KEY), ("APP_ENV", "development"),
                        ("MCP_ALLOW_PRIVATE_NETWORK", "true"), ("MCP_ALLOWED_HOSTS", "127.0.0.1")):
        monkeypatch.setenv(name, value)
    with db.get_connection() as conn:
        world = _delegated(conn)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Tool)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    if mode == "refused":
        server.shutdown()
        server.server_close()
    forward, http_rpc = gateway.forward, gateway.mcp.http_rpc
    monkeypatch.setattr(gateway, "forward", lambda _, *args: forward(url, *args))
    monkeypatch.setattr(gateway.mcp, "TIMEOUT_SECONDS", 0.5 if mode == "timeout" else 5)
    if mode == "refused at the call":  # the server goes away between initialize and the call
        def closing(*args, **kwargs):
            rpc = http_rpc(*args, **kwargs)

            def call(method, *rest, **more):
                if method == "tools/call":
                    server.shutdown()
                    server.server_close()
                return rpc(method, *rest, **more)
            return call
        monkeypatch.setattr(gateway.mcp, "http_rpc", closing)
    monkeypatch.setattr(_Tool, "mode", mode)
    monkeypatch.setattr(_Tool, "ran", [])
    client, headers = TestClient(review_service.app), {"Authorization": f"Bearer {world['token']}"}
    post = lambda body, **extra: client.post(  # noqa: E731
        "/agent-gateway/mcp/files-mcp", json=body, headers={**headers, **extra})
    session = post({"id": 0, "method": "initialize"}).headers["Mcp-Session-Id"]
    response = post({"id": 1, "method": "tools/call", "params": {
        "name": "read_file", "arguments": {"path": "/srv/share/a"}}}, **{"Mcp-Session-Id": session})
    if mode not in ("refused", "refused at the call"):
        server.shutdown()
        server.server_close()
    assert response.status_code == 200 and len(_Tool.ran) == ran
    with db.get_connection() as conn:
        [row] = policy.activity(conn, ACCOUNT, world["principal"])
    assert (row["outcome"], row["error_code"]) == (outcome, error_code)
    if outcome != "TOOL_ERROR":
        error = response.json()["error"]
        assert (error["code"], error["data"]["outcome"]) == (gateway.UPSTREAM_FAILED, outcome)
        assert ("may have run" in error["message"]) == (outcome == "UNKNOWN")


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
    assert denied.status_code == 401
    assert call("POST", f"/agents/{principal}/credentials/{issued.json()['jti']}/revoke", owner).json()["revoked"]
    big = client.post(gw, content=b"{" + b" " * (2 * 1024 * 1024) + b"}",
                      headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    assert big.status_code == 413
    with db.get_connection() as conn:
        assert policy.activity(conn, ACCOUNT, principal)[0]["decision"] == "REQUIRE_APPROVAL"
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

    # A busy gateway must not use up the approval for this exact call.
    with db.get_connection() as conn:
        waiting = next(a for a in policy.list_approvals(conn, ACCOUNT, principal) if a["arguments"] == {"id": 1})
        policy.decide_approval(conn, ACCOUNT, principal, waiting["approval_id"], "alice", True, None)
    slots = gateway._slots
    monkeypatch.setattr(gateway, "_slots", __import__("threading").BoundedSemaphore(1))
    gateway._slots.acquire()
    assert "busy" in _call(token, session, 6, "delete_record", {"id": 1})["error"]["message"]
    gateway._slots.release()
    assert "result" in _call(token, session, 8, "delete_record", {"id": 1})
    assert gateway._slots.acquire(blocking=False)  # the call gave its slot back
    monkeypatch.setattr(gateway, "_slots", slots)
    assert len(upstream) == 1
    upstream.clear()
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", '["not-an-object"]')
    assert _call(token, session, 7, "read_file", {"path": "/srv/share/a"})["error"]["code"] == gateway.UPSTREAM_FAILED
    assert not upstream

    with db.get_connection() as conn:
        rows = {r["request_id"].split(":")[1]: r for r in policy.activity(conn, ACCOUNT, principal)}
        approvals = policy.list_approvals(conn, ACCOUNT, principal)
    assert "5" not in rows and "6" not in rows and len(approvals) == 2
    assert {a["tool_name"] for a in approvals} == {"files-mcp/delete_record"}
    assert (rows["7"]["outcome"], rows["7"]["error_code"]) == ("UPSTREAM_UNAVAILABLE", "ValueError")
    assert rows["1"]["claimed_parent_execution_id"] == first


def _revoke_delegation(conn, w):
    delegations.revoke(conn, ACCOUNT, w["grant"], "alice", "Incident")


def _revoke_credential(conn, w):
    delegations.revoke_credential(conn, ACCOUNT, w["jti"], "alice")


def _suspend(conn, w):
    agents.suspend(conn, ACCOUNT, w["principal"], "adam", "Incident")


def _revoke_blueprint(conn, w):
    bp.revoke(conn, ACCOUNT, w["blueprint"], 1, "security", "Incident")


def _supersede_blueprint(conn, w):
    bp.approve(conn, ACCOUNT, w["blueprint"], 2, "dana")


WITHDRAWALS = [
    (_revoke_delegation, "Delegation is revoked"), (_revoke_credential, "Agent credential is revoked"),
    (_suspend, "Agent principal is SUSPENDED"), (_revoke_blueprint, "No published version"),
    (_supersede_blueprint, "Delegated Blueprint version is no longer the published version"),
]


def _delegated(conn):
    p, blueprint, principal = _world(conn)
    bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(p, tools=TOOLS[:1]))
    bp.submit(conn, ACCOUNT, blueprint, 2, "bob")
    grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p), _soon(3), "alice")
    issued = delegations.issue_credential(conn, ACCOUNT, grant, "alice")
    return {"blueprint": blueprint, "principal": principal, "grant": grant, "jti": issued["jti"], "token": issued["token"]}


@pytest.mark.parametrize("withdraw,reason", WITHDRAWALS)
def test_withdrawn_authority_stops_discovery_and_new_sessions(database, upstream, withdraw, reason):
    with db.get_connection() as conn:
        w = _delegated(conn)
    start = {"method": "initialize", "id": 0}
    listing = {"method": "tools/list", "id": 1}
    session = gateway.handle(w["token"], "files-mcp", start, None, None)[1]["Mcp-Session-Id"]
    assert gateway.handle(w["token"], "files-mcp", listing, session, None)[0]["result"]["tools"]
    with db.get_connection() as conn:
        withdraw(conn, w)
    for body, sid in ((start, None), (listing, session)):
        with pytest.raises(gateway.GatewayError) as refused:
            gateway.handle(w["token"], "files-mcp", body, sid, None)
        if withdraw in {_revoke_credential, _revoke_delegation, _suspend}:
            assert refused.value.status == 401
        else:
            assert refused.value.status == 403 and reason in str(refused.value)


@pytest.mark.parametrize("withdraw,reason", WITHDRAWALS)
def test_withdrawal_racing_a_call_is_ordered(database, upstream, withdraw, reason):
    """Either the decision commits first, or the withdrawal does and the decision sees it."""
    from concurrent.futures import ThreadPoolExecutor, TimeoutError

    with db.get_connection() as conn:
        w = _delegated(conn)
        ident = delegations.verify_credential(conn, w["token"])
        session = policy.start_execution(conn, ident)

    def decide(conn, rpc_id):
        return policy.decide(conn, ident, session, rpc_id, "files-mcp", "read_file", {"path": "/srv/share/a"})

    def in_own_transaction(work, *args):
        with db.get_connection() as conn:
            return work(conn, *args)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with db.get_connection() as conn:  # the decision is first: the withdrawal waits for its commit
            assert decide(conn, 1)["decision"] == "ALLOW"
            waiting = pool.submit(in_own_transaction, withdraw, w)
            with pytest.raises(TimeoutError):
                waiting.result(timeout=0.5)
        waiting.result(timeout=20)
    with db.get_connection() as conn:
        assert reason in decide(conn, 2)["reasons"]


@pytest.mark.parametrize("withdraw,reason", WITHDRAWALS)
def test_call_racing_an_uncommitted_withdrawal_waits_and_is_denied(database, upstream, withdraw, reason):
    from concurrent.futures import ThreadPoolExecutor, TimeoutError

    with db.get_connection() as conn:
        w = _delegated(conn)
    session = gateway.handle(w["token"], "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    with ThreadPoolExecutor(max_workers=1) as pool:
        with db.get_connection() as conn:
            withdraw(conn, w)
            call = pool.submit(_call, w["token"], session, 1, "read_file", {"path": "/srv/share/a"})
            with pytest.raises(TimeoutError):
                call.result(timeout=0.5)
        data = call.result(timeout=20)["error"]["data"]
    assert data["decision"] == "DENY" and reason in data["reasons"]
    assert not upstream


def test_approvals_expire_before_and_after_the_owner_answers(database, upstream, monkeypatch):
    # Exercise approval expiration independently of the shorter-lived credential.
    monkeypatch.setattr(policy, "APPROVAL_LIFETIME", timedelta(seconds=30))
    with db.get_connection() as conn:
        w = _delegated(conn)
        ident = delegations.verify_credential(conn, w["token"])
        session = policy.start_execution(conn, ident)

    def decide(rpc_id, record):
        with db.get_connection() as conn:
            return policy.decide(conn, ident, session, rpc_id, "files-mcp", "delete_record", {"id": record})

    approved, unanswered = decide(1, 1)["approval_id"], decide(2, 2)["approval_id"]
    with db.get_connection() as conn:
        policy.decide_approval(conn, ACCOUNT, w["principal"], approved, "alice", True, None)
    later = datetime.now(timezone.utc) + policy.APPROVAL_LIFETIME + timedelta(minutes=1)
    monkeypatch.setattr(delegations, "_now", lambda: later)
    with db.get_connection() as conn:
        assert {a["status"] for a in policy.list_approvals(conn, ACCOUNT, w["principal"])} == {"EXPIRED"}
        with pytest.raises(ValueError, match="has expired"):
            policy.decide_approval(conn, ACCOUNT, w["principal"], unanswered, "alice", True, None)
    monkeypatch.setattr(policy, "MAX_PENDING_APPROVALS", 1)  # expired requests free their place
    again = decide(3, 1)
    assert again["decision"] == "REQUIRE_APPROVAL" and again["approval_id"] != approved
    with db.get_connection() as conn:
        policy.decide_approval(conn, ACCOUNT, w["principal"], again["approval_id"], "alice", True, None)
    assert decide(4, 1)["decision"] == "ALLOW"
    with pytest.raises(Exception, match="final"):
        with db.get_connection() as conn:
            db.execute(conn.cursor(), "UPDATE agent_action_approvals SET expired_at=NULL WHERE approval_id=?", (approved,))


def test_execution_is_credential_bound_and_handoff_is_single_use(database, upstream):
    with db.get_connection() as conn:
        world = _delegated(conn)
        rotated = delegations.issue_credential(conn, ACCOUNT, world["grant"], "alice")["token"]
    token = world["token"]
    init = {"method": "initialize", "id": 0}
    parent = gateway.handle(token, "files-mcp", init, None, None)[1]["Mcp-Session-Id"]
    with pytest.raises(gateway.GatewayError) as error:
        gateway.handle(rotated, "files-mcp", {"method": "tools/list", "id": 1}, parent, None)
    assert error.value.status == 404
    issue = {"id": 1, "method": "execution/createHandoff",
             "params": {"childPrincipalId": world["principal"]}}
    handoff = gateway.handle(token, "files-mcp", issue, parent, None)[0]["result"]["parentHandoff"]
    child_init = {**init, "params": {"parentHandoff": handoff}}
    child = gateway.handle(rotated, "files-mcp", child_init, None, None)[1]["Mcp-Session-Id"]
    with pytest.raises(gateway.GatewayError, match="handoff"):
        gateway.handle(rotated, "files-mcp", child_init, None, None)
    claimed = gateway.handle(rotated, "files-mcp", init, None, parent)[1]["Mcp-Session-Id"]
    for sid in (child, claimed):
        assert "result" in _call(rotated, sid, 1, "read_file", {"path": "/srv/share/a"})
    with db.get_connection() as conn:
        rows = {row["execution_id"]: row for row in policy.activity(conn, ACCOUNT, world["principal"])}
        assert rows[child]["verified_parent_execution_id"] == parent
        assert rows[child]["claimed_parent_execution_id"] is None
        assert rows[claimed]["claimed_parent_execution_id"] == parent
        assert rows[claimed]["verified_parent_execution_id"] is None


def test_gateway_forwards_only_the_observation_used_by_policy(database, upstream, monkeypatch):
    seen = []
    monkeypatch.setattr(gateway, "forward", lambda url, *_: seen.append(url) or {})
    with db.get_connection() as conn:
        world = _delegated(conn)
    session = gateway.handle(world["token"], "files-mcp", {"method": "initialize", "id": 0}, None, None)[1]["Mcp-Session-Id"]
    decide = policy.decide
    # Make a new URL current immediately after the authorization reads. On PostgreSQL
    # it commits on another connection, so a READ COMMITTED lookup would see it.
    def decide_then_publish(conn, *args):
        result = decide(conn, *args)
        if db._is_sqlite_now():
            _record_mcp(conn, "2026-12-10T00:00:00Z", url="https://replacement")
        else:
            with db.get_connection() as writer:
                _record_mcp(writer, "2026-12-10T00:00:00Z", url="https://replacement")
        return result

    monkeypatch.setattr(policy, "decide", decide_then_publish)
    assert "result" in _call(world["token"], session, 1, "read_file", {"path": "/srv/share/a"})
    assert seen == ["https://files"]
    monkeypatch.setattr(policy, "decide", decide)
    assert _call(world["token"], session, 2, "read_file", {"path": "/srv/share/a"})["error"]["data"]["decision"] == "DENY"
    assert seen == ["https://files"]


def test_upstream_credentials_match_both_account_and_exact_endpoint(upstream, monkeypatch):
    gateway.forward("https://files", ACCOUNT, "read_file", {})
    gateway.forward("https://files", OTHER, "read_file", {})
    gateway.forward("https://files/replacement", ACCOUNT, "read_file", {})
    assert [call["bearer"] for call in upstream] == ["upstream-secret", None, None]
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", '{"files-mcp": "legacy"}')
    with pytest.raises(ValueError, match="map account IDs"):
        gateway.upstream_tokens()


def test_owner_return_does_not_restore_a_previous_delegation(database, upstream):
    from common.ai_assets import registry as inventory

    with db.get_connection() as conn:
        world = _delegated(conn)
        source = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
        inventory.record_observation(conn, ACCOUNT, source, "2026-12-10T00:00:00Z", [
            {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops",
             "owners": [{"type": "USER", "ref": "alice"}, {"type": "USER", "ref": "frank"}]},
        ], [])
        for owner in ("frank", "alice"):
            agents.propose_owner(conn, ACCOUNT, world["principal"], owner, "admin", "Team transfer")
            agents.accept_ownership(conn, ACCOUNT, world["principal"], owner)
        with pytest.raises(delegations.CredentialRejected):
            delegations.verify_credential(conn, world["token"])
        with pytest.raises(ValueError, match="previous ownership"):
            delegations.issue_credential(conn, ACCOUNT, world["grant"], "alice")
        assert delegations.list_delegations(conn, ACCOUNT, world["principal"])[0]["state"] == "OWNER_CHANGED"


def test_call_rechecks_credential_expiry_at_decision(database, upstream, monkeypatch):
    with db.get_connection() as conn:
        world = _delegated(conn)
        identity = delegations.verify_credential(conn, world["token"])
        session = policy.start_execution(conn, identity)
        cursor = conn.cursor()
        db.execute(cursor, "SELECT expires_at FROM agent_credentials WHERE jti=?", (identity["jti"],))
        expiry = delegations.parse_time(cursor.fetchone()[0])
    monkeypatch.setattr(delegations, "_now", lambda: expiry + timedelta(seconds=1))
    with db.get_connection() as conn:
        outcome = policy.decide(conn, identity, session, 1, "files-mcp", "read_file", {"path": "/srv/share/a"})
    assert outcome["decision"] == "DENY"
    assert outcome["reasons"] == ["Agent credential has expired"]
