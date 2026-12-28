"""UG5: certification of agent ownership and delegations, the activity timeline and the export."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from common import config, evidence, repo
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.agent_runtime import gateway
from common.ai_assets import registry as inventory
from common.blueprints import registry as bp
from common.db import db
from common.governance import activity, adapters, certification, gateway_config
from tests.test_agent_runtime import _call, upstream  # noqa: F401
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_blueprints import _content, _pins
from tests.test_governance_paths import (  # noqa: F401
    ADMIN, READ, _arn, _declare, _document, _failed_scan, _owners, _role, _scan, call, world)
from tests.test_identity_links import _iam_user, _link
from tests.test_migrations import postgres_schema  # noqa: F401
from tests import helpers

URL = "/governance/certifications"
CARA, RITA = ("cara", "campaign-admins", ACCOUNT), ("rita", "agent-reviewers", ACCOUNT)
AUDITOR, EVE = ("aud", "auditors", ACCOUNT), ("eve", "campaign-admins,agent-reviewers,auditors", OTHER)
EVERY_GROUP = "agent-reviewers,agent-admins,campaign-admins,analysts,auditors,reviewers"


@pytest.fixture
def api(call, monkeypatch):  # noqa: F811
    from common import auth
    for name, value in (("CAMPAIGN_ADMIN_GROUP", "campaign-admins"), ("REVIEWER_GROUP", "reviewers"),
                        ("APP_ENV", "development"), ("OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS", "true")):
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(auth, "verify_access_token", lambda token: dict(zip(
        ("sub", "groups", "accounts"), (lambda s, g, a: (s, g.split(","), a.split(",")))(*token.split("|")))))
    return call


def _due(days=7):
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _batch(api, reviewer="rita", who=CARA, **changes):
    return api("POST", f"{URL}/batches", who, json={
        "account_id": ACCOUNT, "name": "Q4", "reviewer_sub": reviewer, "due_at": _due(), **changes})


def _created(api, kind="AGENT_DELEGATION", **kwargs):
    response = _batch(api, **kwargs)
    assert response.status_code == 201, response.text
    return next(row["item_id"] for row in api("GET", URL, CARA).json()["items"] if row["item_type"] == kind)


def _decide(api, item_id, decision="APPROVED", who=RITA, **changes):
    return api("POST", f"{URL}/{item_id}/decision", who, json={
        "decision": decision, "reason": "Reviewed", "acknowledge_declared_identity": True, **changes})


def _item(item_id):
    with db.get_connection() as conn:
        return certification.load(conn, item_id)


def _delegation(world):  # noqa: F811
    with db.get_connection() as conn:
        return delegations.load(conn, ACCOUNT, world["grant"])


def _principal(world):  # noqa: F811
    with db.get_connection() as conn:
        return agents.load(conn, ACCOUNT, world["principal"])


def _second_agent():
    """Another agent with its own owner, Blueprint and delegation."""
    with db.get_connection() as conn:
        source = inventory.register_source(conn, ACCOUNT, "MANUAL", "more", "admin")
        inventory.record_observation(conn, ACCOUNT, source, datetime.now(timezone.utc).isoformat(), [
            {"kind": "AGENT", "external_id": "second", "name": "S", "owners": [{"type": "USER", "ref": "zoe"}]}], [])
        p = _pins(conn)
        blueprint = bp.create_blueprint(conn, ACCOUNT, "second", "zoe", "bob", {**_content(p), "agent": p["second"]})
        bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
        bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
        principal = agents.register(conn, ACCOUNT, p["second"]["asset_id"], "zoe", "admin")
        agents.accept_ownership(conn, ACCOUNT, principal, "zoe")
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, [p["files-mcp/read_file"]["asset_id"]],
                                  _due(1), "zoe")
    return principal, grant


# --- batches, queue and decisions ---

def test_batch_covers_each_agent_and_delegation_once(world, api):  # noqa: F811
    created = _batch(api).json()
    assert (created["items"], created["more_to_certify"]) == (2, False)
    rows = api("GET", URL, RITA).json()["items"]
    assert {row["item_type"] for row in rows} == {"AGENT_OWNERSHIP", "AGENT_DELEGATION"}
    assert {(row["state"], row["assigned_reviewer_sub"], row["batch_id"]) for row in rows} == {
        ("PENDING", "rita", created["batch_id"])}
    assert _batch(api).status_code == 409  # both are still open
    for row in rows:
        assert _decide(api, row["item_id"]).status_code == 200
    assert _batch(api).json()["items"] == 2  # decided items can be certified again
    assert _batch(api, reviewer="cara").status_code == 409  # not to yourself
    assert _batch(api, due_at="2020-01-01T00:00:00Z").status_code == 422
    assert _batch(api, due_at="2099-01-01T00:00:00").status_code == 422


def test_a_batch_larger_than_the_cap_continues_with_the_next_one(world, api, monkeypatch):  # noqa: F811
    _second_agent()
    monkeypatch.setattr(certification, "MAX_BATCH", 1)
    seen, left = [], []
    for _ in range(5):  # four targets; each item is decided before the next batch
        batch = _batch(api).json()
        [item] = [row for row in api("GET", URL + "?state=PENDING", RITA).json()["items"]]
        assert _decide(api, item["item_id"]).status_code == 200
        seen.append((item["principal_id"], item["delegation_id"]))
        left.append(batch["next_last_certified_at"])
        assert (batch["items"], batch["more_to_certify"]) == (1, True)
    assert len(set(seen[:4])) == 4 and seen[4] == seen[0]  # all of them, then the one that waited longest
    assert left[:3] == [None] * 3 and all(left[3:])


def test_a_batch_reads_in_bulk_what_single_items_would(world, monkeypatch):  # noqa: F811
    execute, count = db.execute, []

    def plan(bulk=True):
        count.clear()
        with monkeypatch.context() as patch:
            for name in () if bulk else ("preload", "preload_blueprints", "preload_delegated"):
                patch.setattr(adapters, name, lambda *_: None)
            patch.setattr(db, "execute", lambda *args: count.append(1) or execute(*args))
            with adapters.read_snapshot() as reader:
                return certification.plan_batch(reader, ACCOUNT)

    assert plan() == plan(bulk=False)
    plan()
    before = len(count)
    _second_agent()
    assert len(plan()[0]) == 4 and len(count) == before  # more agents, the same number of queries
    unchanged = plan()
    assert unchanged == plan(bulk=False)
    with db.get_connection() as conn:  # a disputed tool, and a delegation of a version no longer published
        tool = _pins(conn)["files-mcp/read_file"]["asset_id"]
        bp.attest_tool(conn, ACCOUNT, tool, "READ", "Looked again", "dana", disputed=True, override_reason="It writes")
        bp.revoke(conn, ACCOUNT, world["blueprint"], 1, "sec", "Incident")
    changed = plan()
    assert changed == plan(bulk=False) and changed != unchanged


def test_approval_needs_the_declaration_acknowledged_and_changes_nothing(world, api):  # noqa: F811
    item_id = _created(api)
    shown = api("GET", f"{URL}/{item_id}", RITA).json()
    assert shown["path_changed"] is False and shown["you_are_excluded_as"] == []
    assert shown["current_path"]["path_kind"] == shown["path_kind"] == "DECLARED_EXPOSURE"
    refused = _decide(api, item_id, acknowledge_declared_identity=False)
    assert refused.status_code == 409 and "not verified" in refused.text
    assert _decide(api, item_id, "REJECTED", reason=" ").status_code == 409
    decided = _decide(api, item_id).json()
    assert (decided["state"], decided["events"][-1]["outcome"]) == ("APPROVED", "RECORDED")
    assert decided["events"][-1]["declared_identity_acknowledged"] is True
    assert decided["events"][-1]["sod_bypassed"] is False
    assert _delegation(world)["status"] == "ACTIVE" and _principal(world)["status"] == "ACTIVE"
    assert _decide(api, item_id, "REJECTED").status_code == 409  # decided once
    assert len(_item(item_id)["events"]) == 2


def test_a_changed_path_blocks_the_decision_until_acknowledged(world, api):  # noqa: F811
    item_id = _created(api)
    _scan(_role([_document(READ)]))
    assert api("GET", f"{URL}/{item_id}", RITA).json()["path_changed"] is False  # new scan, same content
    _scan(_role([_document(ADMIN)]))
    shown = api("GET", f"{URL}/{item_id}", RITA).json()
    assert shown["path_changed"] is True
    for wrong in (None, "0" * 64, shown["path_sha256"]):
        assert "changed" in _decide(api, item_id, acknowledged_path_sha256=wrong).text
    assert _item(item_id)["state"] == "PENDING"
    now = shown["current_path"]["path_sha256"]
    decided = _decide(api, item_id, acknowledged_path_sha256=now)
    assert decided.status_code == 200 and decided.json()["events"][-1]["path_sha256"] == now


def test_the_record_keeps_what_the_reviewer_saw(world, api):  # noqa: F811
    _declare(world["p"], _arn(account=OTHER))
    _scan(_role([_document(READ)], account=OTHER, unique_id="AROA2"), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))  # again, now that the ARN resolves
    wide, narrow = ("rita", "agent-reviewers", f"{ACCOUNT},{OTHER}"), AUDITOR
    item_id = _created(api)
    url = f"{URL}/{item_id}"
    shown = api("GET", url, wide).json()
    assert shown["decided_path"] is None and len(shown["current_path"]["paths"]) == 1
    assert _decide(api, item_id, who=wide, acknowledged_path_sha256=shown["current_path"]["path_sha256"]).status_code == 200
    _scan(_role([_document(ADMIN)], account=OTHER, unique_id="AROA2"), account=OTHER)
    later = api("GET", url, wide).json()
    assert later["decided_path"]["path_sha256"] == later["events"][-1]["path_sha256"] == shown["current_path"]["path_sha256"]
    statements = [[path["hops"][-1]["evidence"]["statement"] for path in found["paths"]] for found in (
        shown["current_path"], later["decided_path"], later["current_path"])]
    assert statements == [[READ], [READ], [ADMIN]]
    assert later["path_changed"] is True
    hidden = api("GET", url, narrow)  # the auditor has no scope on the other account
    assert hidden.json()["decided_path"]["paths"] == [] and OTHER not in hidden.text


def test_only_new_access_counts_as_a_change_after_a_decision(world, api):  # noqa: F811
    _scan(_role([_document(READ), _document(ADMIN)]))
    item_id = _created(api)
    _decide(api, item_id)

    def changed():
        return api("GET", f"{URL}/{item_id}", AUDITOR).json()["path_changed"]
    assert changed() is False
    _scan(_role([_document(READ)]))
    assert changed() is False  # less access
    _failed_scan()
    assert changed() is False  # older evidence
    _scan(_role([_document(READ), _document({**READ, "Resource": "*"})]))
    assert changed() is True


def test_missing_evidence_must_be_acknowledged_to_approve(world, api):  # noqa: F811
    _declare(world["p"], _arn("no-such-role"))
    item_id = _created(api)
    assert api("GET", f"{URL}/{item_id}", RITA).json()["evidence_gaps"] is True
    refused = _decide(api, item_id)
    assert refused.status_code == 409 and "missing" in refused.text
    decided = _decide(api, item_id, acknowledge_evidence_gaps=True).json()
    assert decided["state"] == "APPROVED" and decided["events"][-1]["evidence_gaps_acknowledged"] is True


def test_a_cross_account_path_is_shown_only_in_scope_and_never_hinted(world, api):  # noqa: F811
    _scan(_role([_document(ADMIN)], account=OTHER, unique_id="AROA7"), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))
    item_id = _created(api)
    shown = api("GET", f"{URL}/{item_id}", RITA)
    assert OTHER not in shown.text and shown.json()["path_changed"] is False
    with adapters.read_snapshot() as reader:
        wider = certification.access_path(reader, _item(item_id), [ACCOUNT, OTHER])
    assert wider["paths"] and wider["path_sha256"] != shown.json()["path_sha256"]  # so it must be acknowledged


# --- effects ---

def test_rejecting_a_delegation_stops_the_agents_next_call(world, api, upstream):  # noqa: F811
    token = world["token"]
    _, headers = gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    session = headers["Mcp-Session-Id"]
    assert "result" in _call(token, session, 2, "read_file", {"path": "/srv/share/a"})
    _, other_grant = _second_agent()
    _created(api)
    row = next(row for row in api("GET", URL, RITA).json()["items"] if row["delegation_id"] == world["grant"])
    decided = _decide(api, row["item_id"], "REJECTED", reason="Not needed").json()
    assert decided["events"][-1]["outcome"] == "DELEGATION_REVOKED"
    with pytest.raises(gateway.GatewayError) as refused:
        _call(token, session, 3, "read_file", {"path": "/srv/share/a"})
    assert refused.value.status == 401 and len(upstream) == 1
    with db.get_connection() as conn:
        event = delegations.history(conn, ACCOUNT, world["grant"])[-1]
        assert delegations.load(conn, ACCOUNT, other_grant)["status"] == "ACTIVE"
    assert (event["event"], event["actor_sub"]) == ("REVOKED", "rita")
    assert row["item_id"] in event["reason"] and "Not needed" in event["reason"]
    assert _principal(world)["status"] == "ACTIVE"


def test_rejecting_ownership_suspends_one_agent_and_reactivation_restores_it(world, api):  # noqa: F811
    other, other_grant = _second_agent()
    _created(api)
    item_id = next(row["item_id"] for row in api("GET", URL, RITA).json()["items"]
                   if row["principal_id"] == world["principal"] and row["item_type"] == "AGENT_OWNERSHIP")
    assert _decide(api, item_id, "REJECTED").json()["events"][-1]["outcome"] == "AGENT_SUSPENDED"

    def state(principal_id, grant_id):
        with adapters.read_snapshot() as reader:
            principal = agents.load(reader.conn, ACCOUNT, principal_id)
            grant = delegations.load(reader.conn, ACCOUNT, grant_id)
            return principal["status"], grant["status"], adapters.delegation_status(reader, principal, grant)[0]
    assert state(world["principal"], world["grant"]) == ("SUSPENDED", "ACTIVE", "INVALIDATED")
    assert state(other, other_grant) == ("ACTIVE", "ACTIVE", "CURRENT")
    with db.get_connection() as conn:
        agents.reactivate(conn, ACCOUNT, world["principal"], "adam", "Resolved")
    assert state(world["principal"], world["grant"]) == ("ACTIVE", "ACTIVE", "CURRENT")


def test_an_already_revoked_delegation_is_recorded_as_such(world, api):  # noqa: F811
    item_id = _created(api)
    with db.get_connection() as conn:
        delegations.revoke(conn, ACCOUNT, world["grant"], "alice", "Done")
    shown = api("GET", f"{URL}/{item_id}", RITA).json()
    decided = _decide(api, item_id, "REJECTED", acknowledged_path_sha256=shown["current_path"]["path_sha256"])
    assert decided.json()["events"][-1]["outcome"] == "DELEGATION_ALREADY_REVOKED"
    assert _delegation(world)["revoked_by"] == "alice"


@pytest.mark.parametrize("broken", [(delegations, "_event"), (certification, "_append")])
def test_a_decision_and_its_effect_happen_together_or_not_at_all(world, api, monkeypatch, broken):  # noqa: F811
    item_id = _created(api)

    def fail(*args, **kwargs):
        raise RuntimeError("secret detail")
    with monkeypatch.context() as patch:
        patch.setattr(*broken, fail)
        response = _decide(api, item_id, "REJECTED")
    assert response.status_code == 503 and "secret detail" not in response.text
    assert _item(item_id)["state"] == "PENDING" and _delegation(world)["status"] == "ACTIVE"


def test_only_one_of_two_racing_decisions_is_kept(world, api):  # noqa: F811
    item_id = _created(api)
    with ThreadPoolExecutor(2) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda d: _decide(api, item_id, d), ("APPROVED", "REJECTED")))
    assert codes == [200, 409]
    item = _item(item_id)
    assert len(item["events"]) == 2
    assert (item["state"] == "REJECTED") == (_delegation(world)["status"] == "REVOKED")


# --- separation of duties (12.3) ---

def _transfer_to_frank(conn, w):
    _owners(conn, "alice", "frank")
    agents.propose_owner(conn, ACCOUNT, w["principal"], "frank", "adam", "Move")
    agents.accept_ownership(conn, ACCOUNT, w["principal"], "frank")


def _propose_frank(conn, w):
    _owners(conn, "alice", "frank")
    agents.propose_owner(conn, ACCOUNT, w["principal"], "frank", "adam", "Move")


def _override(conn, w):
    bp.attest_tool(conn, ACCOUNT, w["p"]["files-mcp/read_file"]["asset_id"], "WRITE", "Read the source", "otto",
                   override_reason="It writes a log")


@pytest.mark.parametrize("person,role,change", [
    ("frank", "AGENT_OWNER", _transfer_to_frank), ("frank", "AGENT_OWNER", _propose_frank),
    ("alice", "DELEGATION_GRANTOR", _transfer_to_frank),
    ("bob", "BLUEPRINT_AUTHOR_OR_APPROVER", None), ("dana", "BLUEPRINT_AUTHOR_OR_APPROVER", None),
    ("otto", "OVERRIDE_ATTESTER", _override), ("adam", "IDENTITY_DECLARER", None),
])
def test_each_excluded_role_is_refused_whatever_else_it_holds(world, api, person, role, change):  # noqa: F811
    if change:
        with db.get_connection() as conn:
            change(conn, world)
    item_id, who = _created(api, reviewer=person), (person, EVERY_GROUP, ACCOUNT)
    shown = api("GET", f"{URL}/{item_id}", who).json()
    assert shown["you_are_excluded_as"] == [role]
    for decision in ("APPROVED", "REJECTED"):
        response = _decide(api, item_id, decision, who, acknowledged_path_sha256=shown["current_path"]["path_sha256"])
        assert response.status_code == 409 and role in response.text
    assert _item(item_id)["state"] == "PENDING" and _delegation(world)["status"] == "ACTIVE"
    problems = {row["item_id"]: row.get("problem") for row in api("GET", URL, CARA).json()["items"]}
    assert problems[item_id] == "NO_ELIGIBLE_REVIEWER"
    assert api("POST", f"{URL}/{item_id}/assign", CARA, json={"reviewer_sub": "rita"}).status_code == 200
    assert _decide(api, item_id, who=who).status_code == 404  # no longer theirs
    assert "problem" not in next(row for row in api("GET", URL, CARA).json()["items"] if row["item_id"] == item_id)


def test_creator_and_every_assigner_are_excluded(world, api):  # noqa: F811
    item_id, carl = _created(api), ("carl", "campaign-admins", ACCOUNT)
    assert api("POST", f"{URL}/{item_id}/assign", carl, json={"reviewer_sub": "rose"}).status_code == 200
    with adapters.read_snapshot() as reader:
        item = certification.load(reader.conn, item_id)
        assert [certification.exclusions(reader, item, sub) for sub in ("cara", "carl", "rose")] == [
            ["CERTIFICATION_ASSIGNER"], ["CERTIFICATION_ASSIGNER"], []]
    for who, reviewer in ((CARA, "carl"), (carl, "carl"), (carl, "cara"), (CARA, "bob")):
        assert api("POST", f"{URL}/{item_id}/assign", who, json={"reviewer_sub": reviewer}).status_code == 409


def test_bypass_works_only_in_development_and_is_always_shown(world, api, monkeypatch, tmp_path):  # noqa: F811
    from fastapi.testclient import TestClient

    from api import review_service
    item_id, ownership = _created(api, reviewer="bob"), _created_ownership(api)
    bob = ("bob", "agent-reviewers", ACCOUNT)
    monkeypatch.setenv("GOVERNANCE_SOD_BYPASS", "true")
    for environment in ("staging", "production", "", "Prod", None):
        with monkeypatch.context() as patch:
            patch.delenv("APP_ENV") if environment is None else patch.setenv("APP_ENV", environment)
            with pytest.raises(ValueError, match="GOVERNANCE_SOD_BYPASS"):
                config.separation_of_duties_bypassed()
            with pytest.raises(ValueError, match="GOVERNANCE_SOD_BYPASS"):
                with TestClient(review_service.app):
                    pass
            assert _decide(api, item_id, who=bob).status_code == 409
    assert _decide(api, item_id, who=bob).json()["events"][-1]["sod_bypassed"] is True
    assert api("POST", f"{URL}/{ownership}/assign", CARA, json={"reviewer_sub": "rita"}).status_code == 200
    assert _decide(api, ownership).json()["events"][-1]["sod_bypassed"] is False  # nothing to bypass
    bundle, manifest = _export(api, monkeypatch, tmp_path)
    assert {item["item_id"]: item["events"][-1]["sod_bypassed"] for item in bundle["agent_certifications"]} == {
        item_id: True, ownership: False}
    assert manifest["agent_certification_count"] == 2


def _created_ownership(api):
    return next(row["item_id"] for row in api("GET", URL, CARA).json()["items"] if row["item_type"] == "AGENT_OWNERSHIP")


def _export(api, monkeypatch, tmp_path, who=AUDITOR):
    monkeypatch.setenv("LOCAL_ONLY", "true")
    monkeypatch.chdir(tmp_path)
    response = api("POST", "/exports", who, json={"account_id": who[2]})
    assert response.status_code == 201, response.text
    files = {suffix: next(Path("reports").glob(f"*{response.json()['export_id']}.{suffix}.json"))
             for suffix in ("evidence", "manifest")}
    return tuple(json.loads(files[name].read_text(encoding="utf-8")) for name in ("evidence", "manifest"))


def test_export_covers_only_the_callers_accounts_and_never_a_path(world, api, monkeypatch, tmp_path):  # noqa: F811
    item_id = _created(api)
    bundle, _ = _export(api, monkeypatch, tmp_path)
    assert {item["account_id"] for item in bundle["agent_certifications"]} == {ACCOUNT}
    assert item_id in {item["item_id"] for item in bundle["agent_certifications"]}
    assert _arn() not in json.dumps(bundle)
    assert api("POST", "/exports", EVE, json={"account_id": OTHER}).status_code == 409  # nothing there to export
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    assert api("POST", "/exports", AUDITOR, json={"account_id": ACCOUNT}).status_code == 409


# --- who may see and do what ---

def test_roles_assignment_and_accounts(world, api):  # noqa: F811
    item_id = _created(api)
    detail = f"{URL}/{item_id}"
    assert api("GET", URL).status_code == 401
    # Each role on each endpoint: list, detail, batch, assign, decide, activity.
    expected = {
        CARA: (200, 200, 409, 200, 403, 403), AUDITOR: (200, 200, 403, 403, 403, 200),
        ("rob", "agent-reviewers", ACCOUNT): (200, 404, 403, 403, 404, 403),
        ("ira", "reviewers", ACCOUNT): (200, 404, 403, 403, 403, 403),
        ("ann", "analysts", ACCOUNT): (403,) * 6, ("adam", "agent-admins", ACCOUNT): (403,) * 6,
        EVE: (200, 404, 403, 404, 404, 403),
    }
    for who, codes in expected.items():
        assert (
            api("GET", URL, who).status_code, api("GET", detail, who).status_code, _batch(api, who=who).status_code,
            api("POST", detail + "/assign", who, json={"reviewer_sub": "rita"}).status_code,
            _decide(api, item_id, who=who).status_code,
            api("GET", f"/governance/activity?account_id={ACCOUNT}", who).status_code) == codes, who
    assert api("GET", URL, EVE).json()["items"] == api("GET", URL, ("rob", "agent-reviewers", ACCOUNT)).json()["items"] == []
    assert _arn() not in api("GET", detail, CARA).text and "current_path" not in api("GET", detail, CARA).json()
    assert _arn() in api("GET", detail, AUDITOR).text and _arn() in api("GET", detail, RITA).text
    # The reviewer's power exists only inside the decision endpoint.
    revoke = f"/agents/{world['principal']}/delegations/{world['grant']}/revoke"
    assert api("POST", revoke, RITA, json={"reason": "x"}).status_code in (403, 404, 409)
    assert _delegation(world)["status"] == "ACTIVE"


def test_reviewer_is_verified_against_the_agent_reviewer_group(world, api, monkeypatch):  # noqa: F811
    from common import auth
    asked = []

    def verify(subject, account_id, group):
        asked.append((subject, account_id, group))
        raise auth.AuthorizationError("Reviewer is not eligible for this account")
    monkeypatch.setattr(auth, "require_verified_reviewer_assignment", verify)
    assert _batch(api).status_code == 403
    assert asked == [("rita", ACCOUNT, "AGENT_REVIEWER_GROUP")]


def test_directory_lookup_uses_the_group_it_is_given(monkeypatch):
    from io import BytesIO

    import urllib3

    from common import auth
    for name, value in (("OIDC_REVIEWER_DIRECTORY_URL", "https://idp.example/lookup"), ("OIDC_ISSUER", "https://idp"),
                        ("OIDC_REVIEWER_DIRECTORY_TOKEN", "t"), ("OIDC_ACCOUNT_SCOPE_CLAIM", "accounts"),
                        ("REVIEWER_GROUP", "reviewers"), ("AGENT_REVIEWER_GROUP", "agent-reviewers")):
        monkeypatch.setenv(name, value)
    record = {"sub": "rita", "active": True, "iss": "https://idp", "accounts": [ACCOUNT], "groups": ["agent-reviewers"]}
    monkeypatch.setattr(auth._directory_http, "request", lambda *_, **__: urllib3.response.HTTPResponse(
        body=BytesIO(json.dumps(record).encode()), status=200, preload_content=False))
    auth.require_verified_reviewer_assignment("rita", ACCOUNT, "AGENT_REVIEWER_GROUP")
    with pytest.raises(auth.AuthorizationError):
        auth.require_verified_reviewer_assignment("rita", ACCOUNT)
    monkeypatch.delenv("AGENT_REVIEWER_GROUP")
    with pytest.raises(auth.ReviewerDirectoryUnavailable):
        auth.require_verified_reviewer_assignment("rita", ACCOUNT, "AGENT_REVIEWER_GROUP")


# --- activity (11), with an IAM review beside the agent items ---

def _iam_review(conn):
    """One legacy review with one event in every IAM workflow table."""
    now, cur = datetime.now(timezone.utc).isoformat(), conn.cursor()
    repo.insert_user(conn, "U1", "uma", _arn("uma", kind="user"), now)
    repo.insert_role(conn, "R1", "Reader")
    repo.create_campaign(conn, "C1", "IAM Q4", now)
    db.execute(cur, "UPDATE campaigns SET account_id=? WHERE campaign_id='C1'", (ACCOUNT,))
    helpers.create_review(conn, "REV1", "C1", "U1", "R1", now)
    db.execute(cur, "UPDATE access_reviews SET assigned_reviewer_sub='ira' WHERE review_id='REV1'")

    def insert(table, **row):
        db.execute(cur, f"INSERT INTO {table} ({','.join(row)}) VALUES ({','.join('?' * len(row))})", list(row.values()))
    binding = {"snapshot_id": "s", "grant_id": "g"}
    insert("review_decision_events", event_id="d1", review_id="REV1", decision="REVOKED", reviewer_sub="ira",
           reviewer_comment="Unused", decided_at=now, decision_origin="OIDC_API")
    insert("review_workflow_events", event_id="w1", campaign_id="C1", review_id="REV1", event_type="REVIEW_ASSIGNED",
           actor_sub="cara", new_value="ira", created_at=now)
    insert("campaign_reviewer_events", event_id="c1", campaign_id="C1", reviewer_sub="ira", event_type="ADDED",
           actor_sub="cara", created_at=now)
    insert("remediation_approval_events", event_id="a1", approval_id="ap1", review_id="REV1", decision_event_id="d1",
           event_type="APPROVED", approver_sub="ruth", approved_at=now, observation_id="o", risk_assessment_id="ra",
           grant_type="DIRECT_MANAGED", action_type="DETACH_USER_POLICY", **binding)
    insert("remediation_action_events", event_id="x1", attempt_id="t1", review_id="REV1", approval_event_id="a1",
           event_type="RECONCILIATION_REQUIRED", event_sequence=3, action_type="DETACH_USER_POLICY", actor_id="worker",
           fencing_token=1, evidence_json="{}", created_at=now, **binding)
    insert("remediation_reconciliation_events", event_id="r1", request_id="q1", review_id="REV1", hold_event_id="x1",
           event_type="REQUESTED", event_sequence=1, actor_id="opal", evidence_json="{}", created_at=now, **binding)
    insert("remediation_approval_declines", decline_id="n1", review_id="REV1", decision_event_id="d1",
           approver_sub="ruth", reason="Still used", declined_at=now, observation_id="o", risk_assessment_id="ra", **binding)
    for key, entity, ref in (("l1", "campaign", "C1"), ("l2", "access_review", "REV1"), ("l3", "audit_export", "C1")):
        repo.insert_audit_log(conn, key, datetime.now(timezone.utc), "INFO", "test", "success", "message text",
                              entity_type=entity, entity_id=ref, details={"note": "log detail"})


def test_iam_and_agent_items_share_one_queue(world, api):  # noqa: F811
    with db.get_connection() as conn:
        _iam_review(conn)
    _created(api)
    kinds = {who: {row["item_type"] for row in api("GET", URL, who).json()["items"]} for who in (
        CARA, AUDITOR, RITA, ("ira", "reviewers", ACCOUNT), ("ira", "agent-reviewers", ACCOUNT))}
    agent = {"AGENT_OWNERSHIP", "AGENT_DELEGATION"}
    assert list(kinds.values()) == [agent | {"IAM_GRANT"}, agent | {"IAM_GRANT"}, agent, {"IAM_GRANT"}, set()]
    everything, paged, offset = api("GET", URL, CARA).json()["items"], [], 0
    while offset is not None:
        page = api("GET", f"{URL}?limit=1&offset={offset}", CARA).json()
        paged, offset = paged + page["items"], page["next_offset"]
    assert paged == everything and len(paged) == 3


def test_every_activity_row_matches_its_source_row(world, api, upstream, monkeypatch):  # noqa: F811
    _, headers = gateway.handle(
        world["token"], "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    _call(world["token"], headers["Mcp-Session-Id"], 2, "read_file", {"path": "/srv/share/a"})
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY", "r" * 40)
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "k1")
    gateway_config.record(*gateway_config.settings())
    _iam_user()
    _link(_arn("carol", kind="user"), "IAM_USER", person="alice")
    _created(api)
    with db.get_connection() as conn:
        _iam_review(conn)
        snapshot = repo.published_snapshot(conn, ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE)[0]
        db.execute(conn.cursor(), "INSERT INTO evidence_invalidations VALUES (?,?,?,?,?,?,?)", (
            "i-1", snapshot, "0" * 64, "EVIDENCE_DEFECT", "Wrong account", "admin", "2026-12-23T00:00:00+00:00"))
        db.execute(conn.cursor(), "INSERT INTO governance_finding_acknowledgements VALUES (?,?,?,?,?,?,?)", (
            "ack", "key", "0" * 64, ACCOUNT, "ann", "Seen", "2026-12-23T00:00:00+00:00"))
    response = api("GET", f"/governance/activity?account_id={ACCOUNT}&limit=200", AUDITOR)
    assert response.status_code == 200, response.text
    assert not any(secret in response.text for secret in ("upstream-secret", world["token"], "log detail", "message text"))
    sources = {item["source"]: item for item in response.json()["sources"]}
    assert set(sources) == set(activity.SOURCES)
    with db.get_connection() as conn:
        cur = conn.cursor()
        for name, item in sources.items():
            assert item["events"], name
            assert item["integrity"] == ("LOG" if name == "audit_logs" else "APPEND_ONLY")
            db.execute(cur, f"SELECT * FROM {name}")
            columns = [column[0] for column in cur.description]
            rows = [dict(zip(columns, row)) for row in cur.fetchall()]
            if name == "audit_logs":
                assert {event["event_id"] for event in item["events"]} >= {"l1", "l2"}
                assert "l3" not in {event["event_id"] for event in item["events"]}  # belongs to no account
            else:
                assert len(item["events"]) == len(rows), name
            for event in item["events"]:
                [row] = [row for row in rows if set(event["event_id"].replace("|", ":").split(":")) <= {
                    part for value in row.values() for part in str(value).replace("|", ":").split(":")}
                    and str(event["occurred_at"]) in map(str, row.values())
                    and event["sequence"] in (None, row.get("seq", row.get("event_sequence")))]
                assert event["detail"] == {key: json.loads(row[key]) if key == "reasons" else row[key]
                                           for key in event["detail"]}, name
    decision = sources["agent_policy_decisions"]["events"][0]
    assert decision["self_hash_valid"] is True and decision["event"] == "ALLOW"
    one = api("GET", f"/governance/activity?account_id={ACCOUNT}&source=blueprint_events&limit=1&offset=1", AUDITOR).json()
    assert [item["events"] for item in one["sources"]] == [sources["blueprint_events"]["events"][1:2]]
    for bad in ("source=users", "offset=5"):
        assert api("GET", f"/governance/activity?account_id={ACCOUNT}&{bad}", AUDITOR).status_code == 422
    empty = api("GET", f"/governance/activity?account_id={OTHER}", EVE).json()["sources"]
    assert all(item["events"] == [] and item["next_offset"] is None for item in empty)


def test_append_only_sources_are_protected_by_the_database(database):  # noqa: F811
    with db.get_connection() as conn:
        cur = conn.cursor()
        if db._is_sqlite_now():
            cur.execute("SELECT tbl_name,sql FROM sqlite_master WHERE type='trigger'")
            found = {(table, action) for table, sql in cur.fetchall()
                     for action in ("UPDATE", "DELETE") if re.search(rf"BEFORE\s+{action}", sql)}
        else:
            cur.execute("""SELECT event_object_table,event_manipulation FROM information_schema.triggers
                WHERE trigger_schema=current_schema() AND action_timing='BEFORE'""")
            found = set(cur.fetchall())
    for name in (*activity.SOURCES, "agent_certification_items"):
        assert ({(name, "UPDATE"), (name, "DELETE")} <= found) == (name != "audit_logs"), name


def test_the_access_review_schema_is_untouched():
    for path in (Path(__file__).resolve().parents[1] / "sql" / "migrations").glob("0031_*.sql"):
        statements = re.sub(r"--.*", "", path.read_text(encoding="utf-8"))
        assert "access_reviews" not in statements
