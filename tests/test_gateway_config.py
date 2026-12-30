"""UG3: recorded gateway configuration and correlation headers."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from api import review_service
from common.agent_identity import delegation as delegations
from common.agent_runtime import gateway, policy
from common.db import db
from common.governance import adapters, gateway_config
from tests.test_agent_runtime import _call, _delegated, upstream  # noqa: F401
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_migrations import postgres_schema  # noqa: F401

FILES, MAIL = "https://files", "https://mail"
KEY = "r" * 40


@pytest.fixture(autouse=True)
def configured(monkeypatch):
    for name in ("MCP_GATEWAY_UPSTREAM_TOKENS", "MCP_GATEWAY_UPSTREAM_IDENTITIES", "APP_ENV"):
        monkeypatch.delenv(name, raising=False)
    for name, value in (("GOVERNANCE_DEPLOYMENT_ID", "blue"), ("GOVERNANCE_CREDENTIAL_REF_KEY", KEY),
                        ("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "k1")):
        monkeypatch.setenv(name, value)

    def configure(tokens, identities=None):
        monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", json.dumps(tokens))
        monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_IDENTITIES", json.dumps(identities or {}))
    return configure


def _start():
    return gateway_config.record(*gateway_config.settings())


def _events():
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("""SELECT seq,event,credential_ref,credential_ref_key_id,declared_identity
            FROM gateway_upstream_config_events ORDER BY account_id,upstream_url,seq""")
        return cur.fetchall()


def _read(function, *scopes):
    with adapters.read_snapshot() as reader:
        return function(reader, list(scopes))


def _shared(*scopes):
    return [[(row["account_id"], row["upstream_url"]) for row in group]
            for group in _read(adapters.shared_credentials, *scopes)]


# --- recorder (7.4) ---

def test_only_changes_are_recorded(database, configured):  # noqa: F811
    configured({ACCOUNT: {FILES: "token-a"}}, {ACCOUNT: {FILES: "svc-files"}})
    assert [_start(), _start()] == [1, 0]
    configured({ACCOUNT: {FILES: "token-b"}}, {ACCOUNT: {FILES: "svc-files"}})
    assert _start() == 1
    configured({ACCOUNT: {FILES: "token-a"}}, {ACCOUNT: {FILES: "svc-files"}})
    assert _start() == 1
    refs = [row[2] for row in _events()]
    assert len(refs) == 3 and refs[0] == refs[2] != refs[1]
    configured({ACCOUNT: {FILES: "token-a"}}, {ACCOUNT: {FILES: "svc-other"}})
    assert _start() == 1
    configured({})
    assert [_start(), _start()] == [1, 0]
    assert _events()[-1] == (5, "REMOVED", None, None, None)
    assert _read(adapters.upstream_identities, "*") == []
    configured({ACCOUNT: {FILES: "token-a"}})
    assert _start() == 1 and _events()[-1][:2] == (6, "CONFIGURED")
    assert "token-" not in str(_events())
    for statement in ("UPDATE gateway_upstream_config_events SET seq=9", "DELETE FROM gateway_upstream_config_events"):
        with pytest.raises(Exception, match="immutable"):
            with db.get_connection() as conn:
                conn.cursor().execute(statement)


def test_deployments_do_not_overwrite_each_other(database, configured, monkeypatch):  # noqa: F811
    configured({ACCOUNT: {FILES: "token-a"}})
    _start()
    monkeypatch.setenv("GOVERNANCE_DEPLOYMENT_ID", "green")
    configured({ACCOUNT: {MAIL: "token-a"}})
    gateway_config.start_recorder().join(15)  # the path API startup takes
    assert [row[1] for row in _events()] == ["CONFIGURED", "CONFIGURED"]


def test_workers_starting_together_write_one_event(database, configured):  # noqa: F811
    if db._is_sqlite_now():
        pytest.skip("Postgres concurrency")
    configured({ACCOUNT: {FILES: "token-a"}})
    barrier = threading.Barrier(4)

    def worker(_):
        barrier.wait()
        return _start()
    with ThreadPoolExecutor(4) as pool:
        assert sorted(pool.map(worker, range(4))) == [0, 0, 0, 1]
    assert len(_events()) == 1


@pytest.mark.parametrize("tokens,identities,env,message", [
    ({ACCOUNT: {FILES: "t"}}, {ACCOUNT: {MAIL: "svc"}}, {}, "UPSTREAM_IDENTITIES"),
    ({ACCOUNT: {FILES: "t"}}, {OTHER: {FILES: "svc"}}, {}, "UPSTREAM_IDENTITIES"),
    ({ACCOUNT: {FILES: "t"}}, {ACCOUNT: "svc"}, {}, "UPSTREAM_IDENTITIES"),
    ({ACCOUNT: {FILES: "t"}}, {ACCOUNT: {FILES: " "}}, {}, "UPSTREAM_IDENTITIES"),
    ({ACCOUNT: {FILES: "s3cret"}}, {ACCOUNT: {FILES: "s3cret"}}, {}, "not tokens"),
    ({ACCOUNT: {"https://u:pw@files": "t"}}, {}, {}, "must not contain credentials"),
    ({ACCOUNT: {"https://files?api_key=x": "t"}}, {}, {}, "must not carry credentials"),
    ({ACCOUNT: {FILES: "t"}}, {}, {"GOVERNANCE_CREDENTIAL_REF_KEY_ID": ""}, "CREDENTIAL_REF_KEY"),
    ({ACCOUNT: {FILES: "t"}}, {}, {"GOVERNANCE_CREDENTIAL_REF_KEY": "short"}, "CREDENTIAL_REF_KEY"),
    ({ACCOUNT: {FILES: "t"}}, {}, {"GOVERNANCE_DEPLOYMENT_ID": "", "APP_ENV": "staging"}, "DEPLOYMENT_ID"),
    ({ACCOUNT: {FILES: "t"}}, {}, {"GOVERNANCE_DEPLOYMENT_ID": "", "APP_ENV": "production"}, "DEPLOYMENT_ID"),
])
def test_misconfiguration_stops_startup(configured, monkeypatch, tokens, identities, env, message):
    configured(tokens, identities)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=message) as error:
        gateway_config.start_recorder()
    assert "s3cret" not in str(error.value) and "pw" not in str(error.value)


def test_deployment_id_is_optional_without_tokens_or_in_development(configured, monkeypatch):
    monkeypatch.setenv("GOVERNANCE_DEPLOYMENT_ID", "")
    monkeypatch.setenv("APP_ENV", "production")
    assert gateway_config.settings() == ("local", {})
    monkeypatch.setenv("APP_ENV", "development")
    configured({ACCOUNT: {FILES: "t"}})
    assert gateway_config.settings()[0] == "local"


def test_startup_survives_a_recorder_that_fails_or_hangs(configured, monkeypatch, capsys):
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "true")
    monkeypatch.setenv("OIDC_ACCOUNT_SCOPE_CLAIM", "accounts")
    configured({ACCOUNT: {FILES: "t"}})

    def fails(*_):
        raise RuntimeError("could not connect to db.internal")
    monkeypatch.setattr(gateway_config, "record", fails)
    gateway_config.start_recorder().join(5)
    logged = capsys.readouterr()
    assert "Gateway configuration was not recorded" in logged.out + logged.err
    assert "db.internal" not in logged.out + logged.err

    release, started = threading.Event(), threading.Event()
    monkeypatch.setattr(gateway_config, "record", lambda *_: started.set() or release.wait(30))
    with TestClient(review_service.app) as client:
        assert started.wait(5) and client.get("/openapi.json").status_code == 200
    release.set()


def test_flag_off_records_and_validates_nothing(configured, monkeypatch):
    configured({ACCOUNT: {FILES: "t"}}, {ACCOUNT: {MAIL: "not-an-upstream"}})
    monkeypatch.setattr(gateway_config, "record", lambda *_: pytest.fail("recorded with the flag off"))
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    with TestClient(review_service.app):
        pass
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "true")
    with pytest.raises(ValueError, match="UPSTREAM_IDENTITIES"):
        with TestClient(review_service.app):
            pass


# --- UPSTREAM_IDENTITY and shared credentials ---

def test_upstream_identity_needs_a_declaration_and_a_reference(database, configured, monkeypatch):  # noqa: F811
    configured({ACCOUNT: {FILES: "a", MAIL: "b"}, OTHER: {FILES: "c"}}, {ACCOUNT: {FILES: "svc-files"}})
    _start()
    files, mail = _read(adapters.upstream_identities, ACCOUNT)
    assert (files["claim_status"], files["provenance"], files["to"]["ref"]) == ("CURRENT", "DECLARED", "svc-files")
    assert files["source"]["confirmation"] == "CONFIGURATION"
    assert (mail["claim_status"], mail["status_reason"], mail["to"]) == ("UNKNOWN", "identity_not_declared", None)
    assert len(_read(adapters.upstream_identities, "*")) == 3
    monkeypatch.delenv("GOVERNANCE_CREDENTIAL_REF_KEY")
    _start()
    files = _read(adapters.upstream_identities, ACCOUNT)[0]
    assert (files["claim_status"], files["status_reason"]) == ("UNKNOWN", "credential_ref_not_recorded")
    assert _events()[1][2:4] == (None, None)
    assert _shared("*") == []


def test_shared_credentials_compare_within_one_key_and_full_scope(database, configured, monkeypatch):  # noqa: F811
    configured({ACCOUNT: {FILES: "same", MAIL: "same"}, OTHER: {FILES: "cross", MAIL: "own"}})
    _start()
    assert _shared(ACCOUNT) == [[(ACCOUNT, FILES), (ACCOUNT, MAIL)]]
    configured({ACCOUNT: {FILES: "cross"}, OTHER: {FILES: "cross"}})
    _start()
    assert _shared(ACCOUNT) == _shared(OTHER) == []
    assert _shared(ACCOUNT, OTHER) == [[(ACCOUNT, FILES), (OTHER, FILES)]]
    # Another deployment already uses a new key: the same token cannot be compared across key IDs.
    configured({ACCOUNT: {FILES: "cross"}})
    _start()
    monkeypatch.setenv("GOVERNANCE_DEPLOYMENT_ID", "green")
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY", "n" * 40)
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "k2")
    configured({OTHER: {FILES: "cross"}})
    _start()
    assert _shared("*") == []


# --- correlation headers (7.5) ---

@pytest.fixture
def sent(upstream, monkeypatch):  # noqa: F811
    """Headers the gateway passes for each forwarded call."""
    headers, http_rpc = [], gateway.mcp.http_rpc

    def capture(url, bearer_token=None, extra_headers=None):
        headers.append(extra_headers)
        return http_rpc(url, bearer_token, extra_headers)
    monkeypatch.setattr(gateway.mcp, "http_rpc", capture)
    return headers


def test_headers_identify_exactly_one_stored_decision(database, sent):  # noqa: F811
    with db.get_connection() as conn:
        world = _delegated(conn)
        rotated = delegations.issue_credential(conn, ACCOUNT, world["grant"], "alice")["token"]
    token, read = world["token"], ("read_file", {"path": "/srv/share/a"})
    init = {"method": "initialize", "id": 0}
    parent = gateway.handle(token, "files-mcp", init, None, None)[1]["Mcp-Session-Id"]
    for rpc_id in (1, 2):  # identical calls
        assert "result" in _call(token, parent, rpc_id, *read)
    assert "already decided" in _call(token, parent, 2, *read)["error"]["message"]
    assert len(sent) == 2  # the replay forwarded nothing

    issue = {"id": 3, "method": "execution/createHandoff", "params": {"childPrincipalId": world["principal"]}}
    handoff = gateway.handle(token, "files-mcp", issue, parent, None)[0]["result"]["parentHandoff"]
    child = gateway.handle(rotated, "files-mcp", {**init, "params": {"parentHandoff": handoff}}, None, None)[1][
        "Mcp-Session-Id"]
    assert "result" in _call(rotated, child, 1, *read)
    assert [set(headers) for headers in sent] == [{"X-Governance-Execution", "X-Governance-Decision"}] * 3
    with db.get_connection() as conn:
        rows = {row["evidence_sha256"]: row for row in policy.activity(conn, ACCOUNT, world["principal"])}
        cur = conn.cursor()
        cur.execute("SELECT request_id FROM agent_tool_invocations")
        assert sorted(row[0] for row in cur.fetchall()) == sorted([f"{parent}:1", f"{parent}:2", f"{child}:1"])
    matched = [rows[headers["X-Governance-Decision"]] for headers in sent]
    assert len(rows) == 3 and all(row["evidence_verified"] for row in matched)  # verify_decision
    assert [row["execution_id"] for row in matched] == [parent, parent, child]
    assert [headers["X-Governance-Execution"] for headers in sent] == [parent, parent, child]
    assert matched[2]["verified_parent_execution_id"] == parent


def test_agent_supplied_governance_headers_are_ignored(database, sent):  # noqa: F811
    with db.get_connection() as conn:
        token = _delegated(conn)["token"]
    client = TestClient(review_service.app)
    headers = {"Authorization": f"Bearer {token}", "X-Governance-Execution": "forged",
               "X-Governance-Decision": "forged"}

    def post(body, **extra):
        return client.post("/agent-gateway/mcp/files-mcp", json={"jsonrpc": "2.0", **body}, headers={**headers, **extra})
    session = post({"id": 0, "method": "initialize"}).headers["Mcp-Session-Id"]
    reply = post({"id": 1, "method": "tools/call", "params": {
        "name": "read_file", "arguments": {"path": "/srv/share/a"}}}, **{"Mcp-Session-Id": session})
    assert "result" in reply.json()
    assert sent[0]["X-Governance-Execution"] == session and "forged" not in str(sent)
