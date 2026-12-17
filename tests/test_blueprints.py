"""M3 AI Blueprints: lifecycle, inventory pinning, separation of duties, immutability."""

import pytest

from common.ai_assets import mcp
from common.ai_assets import registry as inventory
from common.blueprints import models
from common.blueprints import registry as bp
from common.db import db
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_migrations import postgres_schema  # noqa: F401

READ_SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}}


def _record_mcp(conn, when, read_schema=READ_SCHEMA, *, url="https://files"):
    source = inventory.register_source(conn, ACCOUNT, "MCP", "files-mcp", "admin")
    discovered = {"protocol_version": "v", "server_info": {"version": "1"}, "tools": [
        {"name": "read_file", "inputSchema": read_schema},
        {"name": "delete_record", "inputSchema": {"type": "object"}},
    ]}
    return inventory.record_observation(conn, ACCOUNT, source, when,
                                        *mcp.observation_assets("files-mcp", url, discovered))


def _seed(conn):
    manual = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
    inventory.record_observation(conn, ACCOUNT, manual, "2026-12-01T00:00:00Z", [
        {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops", "owners": [{"type": "USER", "ref": "alice"}]},
        {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"},
        {"kind": "RESOURCE", "external_id": "share", "name": "File share", "attributes": {"locator": "/srv/share/"}},
    ], [])
    _record_mcp(conn, "2026-12-01T00:00:00Z")
    read_file = next(a for a in inventory.current_assets(conn, ACCOUNT) if a["external_id"] == "files-mcp/read_file")
    bp.attest_tool(conn, ACCOUNT, read_file["asset_id"], "READ", "Read the server source: read-only", "dana")


def _pins(conn):
    """Current content_sha256 for every asset, keyed by external id."""
    return {a["external_id"]: {"asset_id": a["asset_id"], "content_sha256": a["content_sha256"]}
            for a in inventory.current_assets(conn, ACCOUNT)}


def _content(p, tools=(("files-mcp/read_file", "ALLOW"),)):
    return {
        "agent": p["ops-agent"], "models": [p["gpt"]], "mcp_servers": [p["files-mcp"]],
        "resources": [p["share"]],
        "tools": [{**p[ext], "mode": mode, **({"resources": [p["share"]["asset_id"]], "parameters": {
            "path": {"resource": True}}} if ext == "files-mcp/read_file" else {})} for ext, mode in tools],
    }


def test_lifecycle_publish_supersede_compare_revoke(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", _content(p, tools=()))
        bp.update_draft(conn, ACCOUNT, blueprint, 1, "carol", _content(p))
        bp.submit(conn, ACCOUNT, blueprint, 1, "carol")
        for writer in ("bob", "carol"):
            with pytest.raises(ValueError, match="cannot approve"):
                bp.approve(conn, ACCOUNT, blueprint, 1, writer)
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana", "Reviewed")
        assert bp.check_effective(conn, ACCOUNT, blueprint)["effective"] is True

        two = bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(
            p, tools=(("files-mcp/read_file", "ALLOW"), ("files-mcp/delete_record", "REQUIRE_APPROVAL"))))
    with pytest.raises(Exception):  # only one open version at a time
        with db.get_connection() as conn:
            bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(p))
    with db.get_connection() as conn:
        bp.submit(conn, ACCOUNT, blueprint, two, "bob")
        bp.approve(conn, ACCOUNT, blueprint, two, "dana")
        assert bp.load_version(conn, ACCOUNT, blueprint, 1)["status"] == "DEPRECATED"
        assert bp.published_version(conn, ACCOUNT, blueprint) == 2
        diff = bp.compare_versions(conn, ACCOUNT, blueprint, 1, 2)
        assert [t["asset_id"] for t in diff["tools"]["added"]] == [p["files-mcp/delete_record"]["asset_id"]]
        assert diff["models"] == {"added": [], "removed": [], "changed": []}

        bp.revoke(conn, ACCOUNT, blueprint, 2, "security", "Incident 42")
        assert bp.check_effective(conn, ACCOUNT, blueprint) == {
            "version": None, "effective": False, "problems": ["No published version"]}
        events = [(e["version"], e["event"]) for e in bp.history(conn, ACCOUNT, blueprint)]
        assert events == [(1, "CREATED"), (1, "UPDATED"), (1, "SUBMITTED"), (1, "PUBLISHED"),
                          (2, "CREATED"), (2, "SUBMITTED"), (1, "SUPERSEDED"), (2, "PUBLISHED"),
                          (2, "REVOKED")]


def test_tool_change_stops_published_blueprint_matching(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", _content(p))
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        _record_mcp(conn, "2026-12-02T00:00:00Z", read_schema={**READ_SCHEMA, "required": ["path"]})
        result = bp.check_effective(conn, ACCOUNT, blueprint)
        assert result["effective"] is False
        assert result["problems"] == [f"{p['files-mcp/read_file']['asset_id']} changed since it was pinned"]
        # Re-pinning the new schema needs a new attestation and a new reviewed version.
        bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(_pins(conn)))
        with pytest.raises(ValueError, match="no human attestation"):
            bp.submit(conn, ACCOUNT, blueprint, 2, "bob")
        bp.attest_tool(conn, ACCOUNT, p["files-mcp/read_file"]["asset_id"], "READ", "Re-checked", "dana")
        bp.submit(conn, ACCOUNT, blueprint, 2, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 2, "dana")
        assert bp.check_effective(conn, ACCOUNT, blueprint)["effective"] is True


def test_submit_rejects_unsafe_or_mismatched_content(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        cases = {
            "must REQUIRE_APPROVAL": _content(p, tools=(("files-mcp/delete_record", "ALLOW"),)),
            "not provided by an approved MCP server": {**_content(p), "mcp_servers": []},
            "is not a MODEL": {**_content(p), "models": [p["share"]]},
            "not in the current inventory": {**_content(p), "agent": {**p["ops-agent"], "asset_id": "0" * 64}},
            "changed since it was pinned": {**_content(p), "agent": {**p["ops-agent"], "content_sha256": "0" * 64}},
        }
        for index, (message, content) in enumerate(cases.items()):
            blueprint = bp.create_blueprint(conn, ACCOUNT, f"bad-{index}", "alice", "bob", content)
            with pytest.raises(ValueError, match=message):
                bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        blueprint = bp.create_blueprint(conn, ACCOUNT, "rejected", "alice", "bob", _content(p))
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.reject(conn, ACCOUNT, blueprint, 1, "dana", "Too broad")
        with pytest.raises(ValueError, match="not SUBMITTED"):
            bp.approve(conn, ACCOUNT, blueprint, 1, "erin")


def test_content_frozen_versions_retained_and_accounts_isolated(database):
    with db.get_connection() as conn:
        _seed(conn)
        blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", _content(_pins(conn)))
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        bp.revoke(conn, ACCOUNT, blueprint, 1, "security", "Retired")
    for statement in ("UPDATE blueprint_versions SET content='{}'",
                      "UPDATE blueprint_versions SET status='PUBLISHED'",
                      "DELETE FROM blueprint_versions", "DELETE FROM blueprint_events"):
        with pytest.raises(Exception):
            with db.get_connection() as conn:
                db.execute(conn.cursor(), statement)
    with db.get_connection() as conn:
        assert bp.load_version(conn, ACCOUNT, blueprint, 1)["status"] == "REVOKED"
        assert bp.load_version(conn, OTHER, blueprint, 1) is None
        assert bp.history(conn, OTHER, blueprint) == []
        with pytest.raises(ValueError):
            bp.create_version(conn, OTHER, blueprint, "mallory", _content(_pins(conn)))


def test_normalize_content_rejects_bad_structure():
    pin = {"asset_id": "a" * 64, "content_sha256": "b" * 64}
    good = {"agent": pin, "tools": [{**pin, "mode": "ALLOW"}]}
    assert models.normalize_content(good)["content"]["tools"][0]["resources"] == []
    for bad, message in (
        ({**good, "extra": []}, "Unknown"),
        ({"agent": {"asset_id": "x"}}, "must pin"),
        ({**good, "tools": [{**pin, "mode": "ALWAYS"}]}, "mode"),
        ({**good, "tools": [{**pin, "mode": "ALLOW"}] * 2}, "Duplicate"),
        ({**good, "tools": [{**pin, "mode": "ALLOW", "resources": ["c" * 64]}]}, "outside"),
    ):
        with pytest.raises(ValueError, match=message):
            models.normalize_content(bad)
    reordered = {"agent": pin, "models": [{"asset_id": "d" * 64, "content_sha256": "e" * 64}, pin]}
    swapped = {"agent": pin, "models": reordered["models"][::-1]}
    assert models.normalize_content(reordered)["content_sha256"] == models.normalize_content(swapped)["content_sha256"]


def test_parameter_rules_are_checked_against_schema_and_arguments(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        content = _content(p)
        content["tools"][0]["resources"] = []
        content["tools"][0]["parameters"] = {"path": {"pattern": r"/srv/share/[a-z0-9_/-]+"}}
        blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", content)
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        tool = bp.load_version(conn, ACCOUNT, blueprint, 1)["content"]["tools"][0]
        unknown = _content(p)
        unknown["tools"][0]["parameters"] = {"mode": {"enum": ["r"]}}
        other = bp.create_blueprint(conn, ACCOUNT, "unknown-param", "alice", "bob", unknown)
        with pytest.raises(ValueError, match="no input parameter 'mode'"):
            bp.submit(conn, ACCOUNT, other, 1, "bob")
    assert models.parameter_violations(tool, {"path": "/srv/share/reports/q4"}) == []
    assert models.parameter_violations(tool, {"path": "/etc/passwd"}) == ["path does not match the allowed pattern"]
    assert models.parameter_violations(tool, {"path": "/srv/share/a/../../etc"}) == [
        "path does not match the allowed pattern"]
    assert models.parameter_violations(tool, {}) == ["path is required by the Blueprint"]
    assert models.parameter_violations(tool, {"path": 7}) == ["path does not match the allowed pattern"]
    enum_tool = {"parameters": {"limit": {"enum": [10, 50]}, "dry_run": {"enum": [True]}}}
    assert models.parameter_violations(enum_tool, {"limit": 10, "dry_run": True}) == []
    # 1 == True in Python; types must match exactly.
    assert models.parameter_violations(enum_tool, {"limit": 10, "dry_run": 1}) == ["dry_run is not an allowed value"]
    assert models.parameter_violations(enum_tool, "x") == ["Arguments must be an object"]
    for bad, message in (
        ({"path": {"enum": []}}, "non-empty"),
        ({"path": {"enum": ["a"], "pattern": "a"}}, "exactly one"),
        ({"path": {"pattern": "("}}, "invalid"),
        ({"path": {"resource": False}}, "must be true"),
        ({"path": {"pattern": "a" * 201}}, "1-200"),
    ):
        content = _content({k: {"asset_id": "a" * 64, "content_sha256": "b" * 64} for k in
                            ("ops-agent", "gpt", "files-mcp", "share", "files-mcp/read_file")})
        content["tools"][0]["parameters"] = bad
        with pytest.raises(ValueError, match=message):
            models.normalize_content(content)


def test_racing_approvals_publish_exactly_once(database):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        blueprint = bp.create_blueprint(conn, ACCOUNT, "ops", "alice", "bob", _content(p))
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        bp.create_version(conn, ACCOUNT, blueprint, "bob", _content(p, tools=()))
        bp.submit(conn, ACCOUNT, blueprint, 2, "bob")

    barrier = Barrier(2)

    def approve(approver):
        barrier.wait()
        try:
            with db.get_connection() as conn:
                bp.approve(conn, ACCOUNT, blueprint, 2, approver)
            return "ok"
        except Exception as exc:  # the loser fails on a status guard, row lock or busy database
            return type(exc).__name__

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(approve, ["dana", "erin"]))
    assert outcomes.count("ok") == 1, outcomes
    with db.get_connection() as conn:
        assert [v["status"] for v in bp.list_versions(conn, ACCOUNT, blueprint)] == ["DEPRECATED", "PUBLISHED"]
        events = [(e["version"], e["event"]) for e in bp.history(conn, ACCOUNT, blueprint)]
        assert events.count((2, "PUBLISHED")) == 1 and events.count((1, "SUPERSEDED")) == 1


def test_api_enforces_roles_scope_and_lifecycle(database, monkeypatch):
    from fastapi.testclient import TestClient

    from api import review_service
    from common import auth

    monkeypatch.setenv("BLUEPRINT_AUTHOR_GROUP", "bp-authors")
    monkeypatch.setenv("BLUEPRINT_APPROVER_GROUP", "bp-approvers")
    monkeypatch.setenv("AUDITOR_GROUP", "auditors")
    monkeypatch.setenv("OIDC_ACCOUNT_SCOPE_CLAIM", "accounts")
    # Token "sub|group,group|account" keeps each caller's identity explicit.
    monkeypatch.setattr(auth, "verify_access_token", lambda token: dict(zip(
        ("sub", "groups", "accounts"),
        (lambda sub, groups, account: (sub, groups.split(","), [account]))(*token.split("|")))))
    client = TestClient(review_service.app)

    def call(method, path, who, body=None):
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {who}"})

    author, approver = f"bob|bp-authors|{ACCOUNT}", f"dana|bp-approvers|{ACCOUNT}"
    both = f"carol|bp-authors,bp-approvers|{ACCOUNT}"
    auditor, outsider = f"ann|auditors|{ACCOUNT}", f"eve|bp-authors,bp-approvers|{OTHER}"
    nobody = f"zed|reviewers|{ACCOUNT}"
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)

    assert call("GET", f"/ai-assets?account_id={ACCOUNT}", nobody).status_code == 403
    assets = call("GET", f"/ai-assets?account_id={ACCOUNT}", auditor).json()["assets"]
    assert {a["kind"] for a in assets} == {"AGENT", "MODEL", "MCP_SERVER", "TOOL", "RESOURCE"}
    assert call("GET", f"/ai-assets?account_id={ACCOUNT}", outsider).status_code == 403

    body = {"account_id": ACCOUNT, "name": "ops", "owner_sub": "alice", "content": _content(p)}
    assert call("POST", "/blueprints", approver, body).status_code == 403
    assert call("POST", "/blueprints", outsider, body).status_code == 403
    assert call("POST", "/blueprints", author, {**body, "content": {"agent": {}}}).status_code == 422
    created = call("POST", "/blueprints", author, body)
    assert created.status_code == 201
    bid = created.json()["blueprint_id"]
    assert call("POST", "/blueprints", author, body).status_code == 422  # duplicate name

    base = f"/blueprints/{bid}/versions/1"
    assert call("POST", f"{base}/submit", approver).status_code == 403
    assert call("POST", f"{base}/submit", author).json()["status"] == "SUBMITTED"
    assert call("POST", f"{base}/approve", author).status_code == 403
    assert call("POST", f"{base}/approve", outsider).status_code == 403
    assert call("POST", f"{base}/reject", approver, {"reason": " "}).status_code == 422
    assert call("POST", f"{base}/approve", approver).json()["status"] == "PUBLISHED"

    second = call("POST", f"/blueprints/{bid}/versions", both, {"content": _content(p, tools=())})
    assert second.json()["version"] == 2
    assert call("POST", f"/blueprints/{bid}/versions/2/submit", both).status_code == 200
    self_approval = call("POST", f"/blueprints/{bid}/versions/2/approve", both)
    assert self_approval.status_code == 409 and "cannot approve" in self_approval.text
    assert call("POST", f"/blueprints/{bid}/versions/2/reject", approver, {"reason": "Keep tools"}).status_code == 200

    detail = call("GET", f"/blueprints/{bid}", auditor).json()
    assert detail["published_version"] == 1 and detail["effective"]["effective"] is True
    assert [v["status"] for v in detail["versions"]] == ["PUBLISHED", "REJECTED"]
    tool = next(a for a in call("GET", f"/ai-assets?account_id={ACCOUNT}", auditor).json()["assets"]
                if a["external_id"] == "files-mcp/delete_record")
    assert tool["attestation"] is None
    attest = {"account_id": ACCOUNT, "capability": "WRITE", "evidence": "Checked", "override_reason": "Observed a write"}
    assert call("POST", f"/ai-assets/{tool['asset_id']}/attestations", author, attest).status_code == 403
    assert call("POST", f"/ai-assets/{tool['asset_id']}/attestations", approver,
                {**attest, "capability": "DESTRUCTIVE"}).status_code == 422
    assert call("POST", f"/ai-assets/{tool['asset_id']}/attestations", approver, attest).status_code == 201
    version = call("GET", f"/blueprints/{bid}/versions/1", auditor).json()
    assert version["problems"] == [] and version["content"]["tools"][0]["mode"] == "ALLOW"
    diff = call("GET", f"/blueprints/{bid}/compare/1/2", auditor).json()
    assert len(diff["tools"]["removed"]) == 1
    assert call("GET", f"/blueprints/{bid}", outsider).status_code == 403
    assert call("GET", "/blueprints", outsider).json()["blueprints"] == []
    assert [b["name"] for b in call("GET", "/blueprints", auditor).json()["blueprints"]] == ["ops"]
    assert call("POST", f"{base}/revoke", approver, {"reason": "Retired"}).json()["status"] == "REVOKED"
    assert call("GET", "/me", approver).json()["permissions"] == [
        "ai_assets:read", "blueprints:approve", "blueprints:read"]


def test_allow_needs_a_human_attestation_of_the_current_contract(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        create = p["files-mcp/delete_record"]["asset_id"]
        with pytest.raises(ValueError, match="READ or WRITE"):
            bp.attest_tool(conn, ACCOUNT, create, "DESTRUCTIVE", "x", "dana")
        with pytest.raises(ValueError, match="evidence"):
            bp.attest_tool(conn, ACCOUNT, create, "WRITE", " ", "dana")
        with pytest.raises(ValueError, match="not in the current inventory"):
            bp.attest_tool(conn, ACCOUNT, p["gpt"]["asset_id"], "READ", "x", "dana")
        # A harmless-looking name is not enough: un-attested contract stays REQUIRE_APPROVAL.
        _record_mcp(conn, "2026-12-02T00:00:00Z", read_schema={"type": "object", "properties": {
            "path": {"type": "string"}, "recursive": {"type": "boolean"}}})
        p = _pins(conn)
        assert bp.validate_against_inventory(conn, ACCOUNT, models.normalize_content(_content(p))["content"]) == [
            f"Tool {p['files-mcp/read_file']['asset_id']} has no human attestation of its current contract "
            "and classification policy and must REQUIRE_APPROVAL"]
        attested = bp.attest_tool(conn, ACCOUNT, p["files-mcp/read_file"]["asset_id"], "READ", "Re-checked", "dana")
        assert bp.validate_against_inventory(conn, ACCOUNT, models.normalize_content(_content(p))["content"]) == []
        record = bp.attestation(conn, ACCOUNT, p["files-mcp/read_file"]["asset_id"],
                                p["files-mcp/read_file"]["content_sha256"])
        assert (record["attestation_id"], record["suggested_capability"], record["attested_by"]) == (
            attested, "READ", "dana")
        with pytest.raises(Exception):
            db.execute(conn.cursor(), "UPDATE ai_tool_attestations SET capability='WRITE'")


def test_parameter_patterns_cannot_backtrack_on_hostile_arguments():
    import time

    for pattern in (r"(a+)+$", r"(a|aa)+", r"(.*a){12}", r"(\w+\s?)+$", r"(a|a?)+b"):
        tool = {"parameters": models._parameter_rules({"q": {"pattern": pattern}}, "t")}
        started = time.perf_counter()
        for hostile in ("a" * 4096, "a" * 4095 + "!", "ab " * 1365):
            models.parameter_violations(tool, {"q": hostile})
        assert time.perf_counter() - started < 0.5, pattern
    for unsupported in (r"(a)\1", r"(?=a)a", r"(?<!x)y"):
        with pytest.raises(ValueError, match="invalid for RE2"):
            models._parameter_rules({"q": {"pattern": unsupported}}, "t")
    tool = {"parameters": models._parameter_rules({"q": {"pattern": "a+"}}, "t")}
    assert models.parameter_violations(tool, {"q": "a" * 4096}) == []
    assert models.parameter_violations(tool, {"q": "a" * 4097}) == ["q does not match the allowed pattern"]


def test_resource_boundaries_must_be_bound_and_located(database):
    with db.get_connection() as conn:
        _seed(conn)
        p = _pins(conn)
        unbound = _content(p)
        unbound["tools"][0]["parameters"] = {"path": {"pattern": ".*"}}
        blueprint = bp.create_blueprint(conn, ACCOUNT, "unbound", "alice", "bob", unbound)
        with pytest.raises(ValueError, match="no parameter is bound"):
            bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        nothing_listed = _content(p)
        nothing_listed["tools"][0]["resources"] = []
        with pytest.raises(ValueError, match="lists no resources"):
            bp.create_blueprint(conn, ACCOUNT, "none", "alice", "bob", nothing_listed)
        source = inventory.register_source(conn, ACCOUNT, "CONFIG", "shares", "admin")
        inventory.record_observation(conn, ACCOUNT, source, "2026-12-01T00:00:00Z", [
            {"kind": "RESOURCE", "external_id": "vague", "name": "No locator"}], [])
        p = _pins(conn)
        vague = _content({**p, "share": p["vague"]})
        blueprint = bp.create_blueprint(conn, ACCOUNT, "vague", "alice", "bob", vague)
        with pytest.raises(ValueError, match="no locator"):
            bp.submit(conn, ACCOUNT, blueprint, 1, "bob")


def test_resource_arguments_stay_inside_the_locators():
    tool = {"parameters": {"path": {"resource": True}}}
    locators = ["/srv/share/", "arn:aws:s3:::reports"]
    for inside in ("/srv/share/a/b.txt", "/srv/share/", "/srv/share/..a", "arn:aws:s3:::reports"):
        assert models.parameter_violations(tool, {"path": inside}, locators) == [], inside
    for outside in ("/etc/passwd", "/srv/share", "/srv/share-2/a", "/srv/share/../x", "/srv/share/a/..", "/srv/share/./a",
                    "/srv/share/%2e%2e/x", "/srv/share/..\\x", "/srv/share/a\x00", "arn:aws:s3:::reports-2", "", 7, None,
                    ["/srv/share/a"]):
        assert models.parameter_violations(tool, {"path": outside}, locators), outside
    assert models.parameter_violations(tool, {}, locators) == ["path is required by the Blueprint"]
    assert models.parameter_violations(tool, {"path": "/srv/share/a"}) != []


def test_arguments_are_checked_against_the_whole_input_schema(monkeypatch):
    import time
    import urllib.request

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("schema fetched a remote $ref"))
    schema = {"type": "object", "required": ["path"], "additionalProperties": False, "properties": {
        "path": {"type": "string", "pattern": "^/"}, "options": {"$ref": "#/$defs/options"}},
        "$defs": {"options": {"type": "object", "properties": {"limit": {"type": "integer", "maximum": 10}}}}}
    assert models.schema_violations(schema, {"path": "/a", "options": {"limit": 3}}) == []
    for arguments, reason in [
        ({}, "arguments breaks the tool's input schema (required)"),
        ({"path": 5}, "path breaks the tool's input schema (type)"),
        ({"path": "secret-value"}, "path breaks the tool's input schema (pattern)"),  # the value is not repeated
        ({"path": "/a", "extra": 1}, "arguments breaks the tool's input schema (additionalProperties)"),
        ({"path": "/a", "options": {"limit": 99}}, "options.limit breaks the tool's input schema (maximum)"),
    ]:
        assert models.schema_violations(schema, arguments) == [reason]
    refused = ["Tool input schema is missing or not supported"]
    for bad in (None, {"type": "nonsense"}, {"$ref": "https://evil.example/s.json"}, {"$ref": "#"},
                {"patternProperties": {"(a+)+$": {}}}, {"properties": {"q": {"pattern": "(?=a)a"}}}):
        assert models.schema_violations(bad, {"q": "a"}) == refused, bad
    started = time.perf_counter()
    models.schema_violations({"properties": {"q": {"pattern": "(a+)+$"}}}, {"q": "a" * 60000 + "!"})
    assert time.perf_counter() - started < 1


def test_dispute_override_and_classifier_version_affect_allow(database, monkeypatch):
    monkeypatch.setattr(bp, "_now", lambda: "2026-12-16T09:00:00.000000+00:00")
    with db.get_connection() as conn:
        _seed(conn)
        pins = _pins(conn)
        pin = pins["files-mcp/read_file"]
        asset_id = pin["asset_id"]
        content = models.normalize_content(_content(pins))["content"]
        with pytest.raises(ValueError, match="requires a reason"):
            bp.attest_tool(conn, ACCOUNT, asset_id, "WRITE", "Reviewed", "dana")
        bp.attest_tool(conn, ACCOUNT, asset_id, "WRITE", "Reviewed", "dana", override_reason="Writes cache")
        record = bp.attestation(conn, ACCOUNT, asset_id, pin["content_sha256"])
        assert record["disposition"] == "OVERRIDDEN"
        assert record["override_reason"] == "Writes cache"
        assert "must pin" in bp.validate_against_inventory(conn, ACCOUNT, content)[0]
        pinned_content = {**content, "tools": [{**tool, "attestation_id": record["attestation_id"]}
                                             for tool in content["tools"]]}
        blueprint = bp.create_blueprint(conn, ACCOUNT, "override", "alice", "bob", pinned_content)
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        with pytest.raises(ValueError, match="different approver"):
            bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        bp.approve(conn, ACCOUNT, blueprint, 1, "eli")
        assert bp.check_effective(conn, ACCOUNT, blueprint)["effective"]
        bp.attest_tool(conn, ACCOUNT, asset_id, "WRITE", "Different sandbox results", "eli",
                       override_reason="Review the observed side effects", disputed=True)
        assert not bp.check_effective(conn, ACCOUNT, blueprint)["effective"]
        bp.attest_tool(conn, ACCOUNT, asset_id, "READ", "Confirmed in sandbox", "dana")
        assert not bp.validate_against_inventory(conn, ACCOUNT, content)
        monkeypatch.setattr(mcp, "CLASSIFICATION_VERSION", "next-policy")
        assert bp.validate_against_inventory(conn, ACCOUNT, content)


def test_schema_keyword_names_as_data_and_local_references():
    arguments = {"patternProperties": "allowed", "$schema": "literal"}
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "patternProperties": {"$ref": "#/$defs/text"},
            "$schema": {"const": "literal"},
        },
        "$defs": {"text": {"type": "string", "pattern": "^allowed$"}},
        "examples": [{"$ref": "descriptive string"}],
    }
    assert models.schema_violations(schema, arguments) == []
    assert models.schema_violations(schema, {**arguments, "patternProperties": "different"})
    assert models.schema_violations({**schema, "$ref": "#/examples/0"}, arguments)
