"""UG1: claim contract, declared runtime identity and the E1 agent exposure path."""

import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from common import evidence, repo, source_scanner
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.agent_runtime import gateway
from common.agent_runtime import policy as pdp
from common.ai_assets import registry as inventory
from common.blueprints import registry as bp
from common.db import db
from common.governance import adapters, claims, paths, runtime_identity
from lambdas.risk_evaluation.handler import evaluate_risk
from tests.test_agent_runtime import KEY, _call, _soon, _tool_ids, _world, upstream  # noqa: F401
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_blueprints import READ_SCHEMA, _content, _pins, _record_mcp
from tests.test_migrations import postgres_schema  # noqa: F401

EDGE = "CONFIGURED_TO_AUTHENTICATE_AS"
E1 = ["ACCOUNTABLE_OWNER", "DELEGATED", "PROVIDES_TOOL", EDGE, "IAM_GRANT", "STATEMENT_MATCH"]
READ = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::reports/q1.csv"}
ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}
TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


def _arn(name="mcp-files", account=ACCOUNT, kind="role"):
    return f"arn:aws:iam::{account}:{kind}/{name}"


def _document(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _role(documents, *, name="mcp-files", unique_id="AROA1", account=ACCOUNT, trust=True):
    held = [{"GrantType": "ROLE_INLINE", "PolicyArn": f"inline-{i}", "AttachmentId": f"inline-{i}",
             "PolicyName": f"inline-{i}", "Document": document, **(
                 {"EvidenceStatus": "MISSING", "MissingReason": "denied"} if document is None else {})}
            for i, document in enumerate(documents)]
    if trust:
        held.append({"GrantType": "ROLE_TRUST", "PolicyArn": "trust", "AttachmentId": "trust",
                     "PolicyName": "trust", "Document": TRUST})
    return {"UserId": unique_id, "UserName": name, "Arn": _arn(name, account), "PrincipalKind": "IAM_ROLE",
            "CreateDate": datetime.now(timezone.utc), "Policies": held}


def _scan(*roles, account=ACCOUNT, assess=True):
    result = source_scanner.publish_source(
        account, evidence.IAM_ROLE_POLICY_SCOPE, iter(roles), covered=["role_policies"], unassessed=[])
    if assess and result["status"] == "COMPLETE":
        evaluate_risk(None, None)
    return result


def _failed_scan():
    def broken():
        raise RuntimeError("throttled")
        yield
    assert source_scanner.publish_source(
        ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE, broken(), covered=[], unassessed=[])["status"] == "FAILED"


def _refresh_inventory(conn, **mcp):
    now = datetime.now(timezone.utc).isoformat()
    manual = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
    inventory.record_observation(conn, ACCOUNT, manual, now, [
        {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops", "owners": [{"type": "USER", "ref": "alice"}]},
        {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"},
        {"kind": "RESOURCE", "external_id": "share", "name": "File share", "attributes": {"locator": "/srv/share/"}},
    ], [])
    _record_mcp(conn, now, **mcp)


@pytest.fixture
def world(database, monkeypatch):  # noqa: F811
    """One agent, a fresh inventory, a role with one read statement, and its declaration."""
    monkeypatch.setenv("AGENT_CREDENTIAL_SIGNING_KEY", KEY)
    with db.get_connection() as conn:
        p, blueprint, principal = _world(conn)
        _refresh_inventory(conn)
        grant = delegations.grant(conn, ACCOUNT, principal, blueprint, _tool_ids(p)[:1], _soon(), "alice")
        token = delegations.issue_credential(conn, ACCOUNT, grant, "alice")["token"]
        ident = delegations.verify_credential(conn, token)
    _scan(_role([_document(READ)]))
    _declare(p)
    return {"p": p, "blueprint": blueprint, "principal": principal, "grant": grant, "ident": ident, "token": token}


def _declare(p, target=None, target_type="IAM_ROLE", edge=EDGE):
    with db.get_connection() as conn:
        return runtime_identity.declare(conn, ACCOUNT, p["files-mcp"]["asset_id"], edge, target_type,
                                        target or _arn(), "adam", "Deployment manifest")


def _e1(world, *, scopes=(ACCOUNT,), later=timedelta()):
    with adapters.read_snapshot() as reader:
        reader.now += later
        return paths.agent_exposure(reader, ACCOUNT, world["principal"], list(scopes))


def _last(result):
    [path] = result["paths"]
    item = path["hops"][-1]
    return item["edge_type"], item["claim_status"], item["status_reason"]


# --- claim contract ---

def test_status_precedence_and_reasons():
    reasons = {"invalidated": "i", "disputed": "d", "historical": "h", "stale": "s"}
    for status in ("INVALIDATED", "DISPUTED", "HISTORICAL", "STALE"):
        assert claims.derive_status(**reasons) == (status, status[0].lower())
        del reasons[status.lower()]
    assert claims.derive_status() == ("CURRENT", None)
    for bad in (("STALE", None), ("CURRENT", "why")):
        with pytest.raises(ValueError, match="needs a reason"):
            claims.hop("IAM_GRANT", {}, {}, bad)


def test_every_source_says_how_it_is_known():
    now = datetime.now(timezone.utc)
    for provenance, basis in claims.BASIS.items():
        confirmation = "ONE_PERSON" if provenance == "DECLARED" else None
        row = claims.source("any_new_table", "k", now, provenance=provenance, confirmation=confirmation)
        assert row["evidence_basis"] == basis
        item = claims.hop("IAM_GRANT", {}, {}, ("CURRENT", None), source=row, interpretation="CONDITIONAL")
        assert (item["provenance"], item["evidence_basis"]) == (provenance, basis)
        for useless in ({"status": ("UNKNOWN", "why")}, {"interpretation": "UNANALYZABLE"}):
            assert claims.hop(**{"edge_type": "IAM_GRANT", "start": {}, "end": {}, "status": ("CURRENT", None),
                                 "source": row, **useless})["evidence_basis"] == "UNKNOWN"
    assert claims.missing("IAM_GRANT", {}, "why")["evidence_basis"] == "UNKNOWN"
    with pytest.raises(TypeError):
        claims.source("any_new_table", "k", now)  # a new table cannot arrive without saying
    for bad in ({"provenance": "GUESSED"}, {"provenance": "DECLARED"}, {"provenance": "DECLARED", "confirmation": "SOMEONE"},
                {"provenance": "COLLECTED", "confirmation": "ONE_PERSON"}):
        with pytest.raises((KeyError, ValueError)):
            claims.source("any_new_table", "k", now, **bad)
    mixed = [{"evidence_basis": name} for name in ("VERIFIED", "OBSERVED", "DECLARED", "OBSERVED")]
    assert claims.evidence_summary(mixed) == {"evidence_basis": "DECLARED", "evidence_summary": {
        "unknown": 0, "declared": 1, "observed": 2, "verified": 1}}
    assert claims.evidence_summary([])["evidence_basis"] == "UNKNOWN"


def test_the_screens_know_exactly_these_kinds_of_evidence():
    page = (Path(__file__).parent.parent / "frontend/src/components/governance-pages.tsx").read_text(encoding="utf-8")

    def keys(name):
        return set(re.findall(r"^  ([A-Z_]+):", page.split(f"const {name}: Record<string, string> = {{")[1].split("\n};")[0], re.M))
    assert keys("EVIDENCE") == {*claims.WEAKEST_FIRST, "EXERCISED"}  # a past call is shown beside a step, never as its basis
    assert keys("CONFIRMATION") == set(claims.CONFIRMATIONS)


# --- E1 result (9.2, 9.3) ---

def test_complete_path_is_declared_exposure_and_names_every_source_row(world):
    result = _e1(world)
    [path] = result["paths"]
    assert [item["edge_type"] for item in path["hops"]] == E1
    assert (path["status"], path["non_current_hops"], path["terminal"]) == ("CURRENT", [], None)
    assert result["standing_authority"] == {
        "status": "NOT_AVAILABLE", "reason": "NO_VERIFIED_RUNTIME_IDENTITY_SOURCE"}
    assert result["subject"]["label"] == "ops-agent"
    assert path["path_kind"] == result["path_kind"] == "DECLARED_EXPOSURE"
    assert "STANDING_AUTHORITY" not in json.dumps(result)
    assert (result["truncated"], result["complete"]) == (False, True)
    assert [item["provenance"] for item in path["hops"]] == [
        "RUNTIME", "RUNTIME", "COLLECTED", "DECLARED", "COLLECTED", "ASSESSED"]
    assert [item["evidence_basis"] for item in path["hops"]] == [
        "OBSERVED", "OBSERVED", "OBSERVED", "DECLARED", "OBSERVED", "OBSERVED"]
    assert (path["evidence_basis"], path["evidence_summary"]["observed"]) == ("DECLARED", 5)
    assert path["hops"][3]["source"]["confirmation"] == "ONE_PERSON"
    assert {"RUNTIME_IDENTITY_NOT_VERIFIED", "ROLE_TRUST_NOT_EVALUATED"} <= set(path["limitations"])
    assert path["hops"][-1]["evidence"]["statement"] == READ
    window = path["as_of_window"]
    assert window["oldest"] <= window["newest"] == result["evaluated_at"]
    keys = {"agent_principals": "principal_id", "agent_delegations": "delegation_id",
            "governance_runtime_identity_claims": "claim_id", "grant_observations": "observation_id",
            "grant_risk_assessments": "assessment_id"}
    with db.get_connection() as conn:
        cur = conn.cursor()
        for item in path["hops"]:
            table, key = item["source"]["table"], item["source"]["key"]
            if table == "ai_asset_relationships":
                db.execute(cur, "SELECT COUNT(*) FROM ai_asset_relationships WHERE observation_id=? AND "
                                "from_asset_id=? AND to_asset_id=?",
                           (item["source"]["observation_id"], item["from"]["ref"], item["to"]["ref"]))
            else:
                db.execute(cur, f"SELECT COUNT(*) FROM {table} WHERE {keys[table]}=?", (key,))
            assert cur.fetchone()[0] == 1, table


def test_a_path_says_whether_its_tool_was_really_called(world, upstream):  # noqa: F811
    def shown():
        with adapters.read_snapshot() as reader:
            return paths.with_exercise(reader, paths.agent_exposure(reader, ACCOUNT, world["principal"], [ACCOUNT]))["paths"][0]
    before = shown()
    assert before["exercised"] is None
    _, headers = gateway.handle(world["token"], "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
    for rpc_id, file in enumerate(("a", "b", "broken"), 2):
        _call(world["token"], headers["Mcp-Session-Id"], rpc_id, "read_file", {"path": f"/srv/share/{file}"})
    _call(world["token"], headers["Mcp-Session-Id"], 9, "read_file", {"path": "/etc/passwd"})  # denied
    after = shown()
    assert after["exercised"]["calls"] == 2 and after["exercised"]["last_at"]
    assert after["path_sha256"] == before["path_sha256"] and after["path_kind"] == "DECLARED_EXPOSURE"


def _summary_and_records():
    """The kept counts, and the same counts worked out again from every recorded call."""
    with db.get_connection() as conn:
        cur = conn.cursor()
        db.execute(cur, "SELECT * FROM agent_tool_exercise ORDER BY delegation_id,tool_asset_id")
        kept = [tuple(row) for row in cur.fetchall()]
        db.execute(cur, """SELECT d.account_id,d.principal_id,d.delegation_id,d.server_asset_id,d.tool_asset_id,COUNT(*),
            MAX(i.completed_at) FROM agent_policy_decisions d JOIN agent_tool_invocations i ON i.request_id=d.request_id
            WHERE i.outcome='SUCCEEDED' GROUP BY 1,2,3,4,5 ORDER BY 3,5""")
        return kept, [tuple(row) for row in cur.fetchall()]


def test_a_call_belongs_only_to_the_delegation_that_allowed_it(world, upstream):  # noqa: F811
    def grant():
        with db.get_connection() as conn:
            made = delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"], _tool_ids(world["p"])[:1],
                                     _soon(), "alice")
            return made, delegations.issue_credential(conn, ACCOUNT, made, "alice")["token"]

    def calls(token, *files):
        _, headers = gateway.handle(token, "files-mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, None, None)
        for rpc_id, file in enumerate(files, 2):
            _call(token, headers["Mcp-Session-Id"], rpc_id, "read_file", {"path": file})

    def shown():
        with adapters.read_snapshot() as reader:
            found = paths.with_exercise(reader, paths.agent_exposure(reader, ACCOUNT, world["principal"], [ACCOUNT]))
        return {path["hops"][1]["source"]["key"]: path["exercised"] and path["exercised"]["calls"]
                for path in found["paths"]}
    first, (second, second_token) = world["grant"], grant()
    calls(world["token"], "/srv/share/a", "/srv/share/b")
    assert shown() == {first: 2, second: None}
    calls(second_token, "/srv/share/broken", "/etc/passwd")  # one that failed and one that was denied
    assert shown() == {first: 2, second: None}
    with db.get_connection() as conn:
        delegations.revoke(conn, ACCOUNT, first, "alice", "Done")
    assert shown() == {second: None}
    third, _ = grant()  # the same tools again
    assert shown() == {second: None, third: None}
    calls(second_token, "/srv/share/c")
    assert shown() == {second: 1, third: None}
    kept, records = _summary_and_records()
    assert kept == records and len(kept) == 2


def test_only_recorded_successes_count_and_none_counts_twice(world):
    with db.get_connection() as conn:
        session = pdp.start_execution(conn, world["ident"], None)
        made = [pdp.decide(conn, world["ident"], session, n, "files-mcp", "read_file", {"path": "/srv/share/a"})["request_id"]
                for n in range(12)]

    def record(request_id, outcome="SUCCEEDED"):
        with db.get_connection() as conn:
            pdp.record_invocation(conn, request_id, session, outcome, None, None, 1)
    for request_id, outcome in zip(made, ("TOOL_ERROR", "UPSTREAM_UNAVAILABLE", "UNKNOWN")):
        record(request_id, outcome)
    assert _summary_and_records() == ([], [])
    with ThreadPoolExecutor(4) as pool:  # calls that end together
        list(pool.map(record, made[3:]))
    with pytest.raises(Exception, match="(?i)unique"):
        record(made[-1])  # the same call again
    with pytest.raises(RuntimeError):
        with db.get_connection() as conn:
            again = pdp.decide(conn, world["ident"], session, 99, "files-mcp", "read_file", {"path": "/srv/share/a"})
            pdp.record_invocation(conn, again["request_id"], session, "SUCCEEDED", None, None, 1)
            raise RuntimeError("the call's transaction fails")
    kept, records = _summary_and_records()
    assert kept == records and [row[5] for row in kept] == [9]


def test_approval_condition_and_unchanged_rescan_keeps_path_hash(world):
    before = _e1(world)["paths"][0]
    assert before["conditions"] == []
    _scan(_role([_document(READ)]))
    after = _e1(world)["paths"][0]
    assert after["path_sha256"] == before["path_sha256"]
    assert after["hops"][4]["source"]["snapshot_id"] != before["hops"][4]["source"]["snapshot_id"]
    _scan(_role([_document(ADMIN)]))
    assert _e1(world)["paths"][0]["path_sha256"] != before["path_sha256"]
    with db.get_connection() as conn:
        delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"],
                          _tool_ids(world["p"])[1:], _soon(), "alice")
    assert sorted(path["conditions"] for path in _e1(world)["paths"]) == [[], ["EXACT_CALL_APPROVAL"]]


def test_removed_grant_leaves_and_failed_scan_goes_stale(world):
    _scan(_role([_document(READ), _document(ADMIN)]))
    assert len(_e1(world)["paths"]) == 2
    _scan(_role([_document(READ)]))
    [before] = _e1(world)["paths"]
    _failed_scan()
    result = _e1(world)
    assert _last(result) == ("STATEMENT_MATCH", "STALE", "newer_attempt_unpublished")
    assert result["paths"][0]["path_sha256"] == before["path_sha256"]  # older evidence, not other access
    assert result["paths"][0]["status"] == "NOT_CURRENT"
    assert [item["edge_type"] for item in result["paths"][0]["non_current_hops"]] == E1[4:]


def test_freshness_changes_with_the_clock_alone(world, monkeypatch):
    monkeypatch.setenv("AI_INVENTORY_MAX_AGE_HOURS", "10")
    assert _e1(world, later=timedelta(hours=9))["paths"][0]["status"] == "CURRENT"
    stale = _e1(world, later=timedelta(hours=11))["paths"][0]["non_current_hops"]
    assert [(h["edge_type"], h["status_reason"]) for h in stale] == [("PROVIDES_TOOL", "freshness_window_elapsed")]
    monkeypatch.setenv("MAX_DISCOVERY_AGE_HOURS", "10")
    stale = _e1(world, later=timedelta(hours=11))["paths"][0]["non_current_hops"]
    assert [h["edge_type"] for h in stale] == ["PROVIDES_TOOL", "IAM_GRANT", "STATEMENT_MATCH"]
    assert _e1(world, later=timedelta(days=2))["paths"] == []  # the delegation has ended


def test_iam_status_agrees_with_campaign_eligibility(world, monkeypatch):
    def check(expected):
        with db.get_connection() as conn:
            eligible = repo.eligible_published_snapshot(conn, ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE)
            found = adapters.publication(
                adapters.Reader(conn, datetime.now(timezone.utc)), ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE)
        assert found["status"] == expected
        assert (eligible is not None) == (expected[0] == "CURRENT")

    check(("CURRENT", None))
    _failed_scan()
    check(("STALE", "newer_attempt_unpublished"))
    past = type("Past", (datetime,), {"now": classmethod(lambda cls, tz=None: datetime.now(tz) - timedelta(hours=30))})
    with monkeypatch.context() as patch:
        patch.setattr(source_scanner, "datetime", past)
        old = _scan(_role([_document(READ)]))["snapshot_id"]
    check(("STALE", "freshness_window_elapsed"))
    with db.get_connection() as conn:
        repo.record_evidence_invalidation(conn, old, "EVIDENCE_DEFECT", "Wrong account", "admin")
    check(("INVALIDATED", "evidence_invalidated"))
    result = source_scanner.publish_source(ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE, iter([_role([_document(READ)])]),
                                           covered=[], unassessed=[])
    assert result["status"] == "COMPLETE"
    check(("CURRENT", None))
    assert _last(_e1(world)) == ("STATEMENT_MATCH", "UNKNOWN", "not_assessed")
    with db.get_connection() as conn:
        assert adapters.publication(adapters.Reader(conn, datetime.now(timezone.utc)), OTHER,
                                    evidence.IAM_ROLE_POLICY_SCOPE) is None


# --- live authority (5.5) ---

def _owners(conn, *names):
    source = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
    inventory.record_observation(conn, ACCOUNT, source, datetime.now(timezone.utc).isoformat(), [
        {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops",
         "owners": [{"type": "USER", "ref": name} for name in names]},
        {"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"},
        {"kind": "RESOURCE", "external_id": "share", "name": "File share", "attributes": {"locator": "/srv/share/"}},
    ], [])


def _transfer(conn, w, *owners):
    _owners(conn, "alice", "frank")
    for owner in owners:
        agents.propose_owner(conn, ACCOUNT, w["principal"], owner, "admin", "Move")
        agents.accept_ownership(conn, ACCOUNT, w["principal"], owner)


def _republish(conn, w):
    content = _content(_pins(conn), tools=(("files-mcp/read_file", "ALLOW"),))
    version = bp.create_version(conn, ACCOUNT, w["blueprint"], "bob", content)
    bp.submit(conn, ACCOUNT, w["blueprint"], version, "bob")
    bp.approve(conn, ACCOUNT, w["blueprint"], version, "dana")


DELEGATION_STATES = {
    "current": (lambda conn, w: None, ("CURRENT", None)),
    "revoked": (lambda conn, w: delegations.revoke(conn, ACCOUNT, w["grant"], "alice", "Done"),
                ("INVALIDATED", "delegation_revoked")),
    "transferred": (lambda conn, w: _transfer(conn, w, "frank"), ("INVALIDATED", "owner_changed")),
    "transferred_back": (lambda conn, w: _transfer(conn, w, "frank", "alice"), ("INVALIDATED", "owner_changed")),
    "suspended": (lambda conn, w: agents.suspend(conn, ACCOUNT, w["principal"], "adam", "Incident"),
                  ("INVALIDATED", "principal_not_effective")),
    "owner_unlisted": (lambda conn, w: _owners(conn, "frank"), ("INVALIDATED", "principal_not_effective")),
    "republished": (_republish, ("INVALIDATED", "blueprint_version_replaced")),
    "blueprint_revoked": (lambda conn, w: bp.revoke(conn, ACCOUNT, w["blueprint"], 1, "sec", "Incident"),
                          ("INVALIDATED", "blueprint_version_replaced")),
    "tool_changed": (lambda conn, w: _refresh_inventory(conn, read_schema={**READ_SCHEMA, "required": ["path"]}),
                     ("INVALIDATED", "blueprint_not_effective")),
}


@pytest.mark.parametrize("state", [*DELEGATION_STATES, "expired"])
def test_delegation_status_agrees_with_the_policy_decision_point(world, monkeypatch, state):
    change, expected = DELEGATION_STATES.get(state, (lambda conn, w: None, ("HISTORICAL", "delegation_expired")))
    now = datetime.now(timezone.utc) + timedelta(days=2 if state == "expired" else 0)
    with db.get_connection() as conn:
        change(conn, world)
        principal = agents.load(conn, ACCOUNT, world["principal"])
        grant = delegations.load(conn, ACCOUNT, world["grant"])
        found = adapters.delegation_status(adapters.Reader(conn, now), principal, grant)
        bulk = adapters.Reader(conn, now)
        adapters.preload(bulk, ACCOUNT, [principal])
        adapters.preload_blueprints(bulk, ACCOUNT)
        adapters.preload_delegated(bulk, ACCOUNT)
        assert adapters.delegation_status(bulk, principal, grant) == found
        monkeypatch.setattr(delegations, "_now", lambda: now)
        problems = pdp._authority(conn, world["ident"])[3]
    assert found == expected
    assert (found[0] == "CURRENT") == (not problems), problems


def test_accountable_owner_states(world):
    def owner_hop(change):
        with db.get_connection() as conn:
            change(conn)
            found = adapters.accountable_owner(adapters.Reader(conn, datetime.now(timezone.utc)),
                                               agents.load(conn, ACCOUNT, world["principal"]))
            conn.rollback()
        return found["claim_status"], found["status_reason"], (found["from"] or {}).get("label")

    assert owner_hop(lambda conn: None) == ("CURRENT", None, "alice")

    def propose(conn):
        _owners(conn, "alice", "frank")
        agents.propose_owner(conn, ACCOUNT, world["principal"], "frank", "adam", "Move")
    assert owner_hop(propose) == ("CURRENT", None, "alice")  # accountable until the transfer is accepted
    assert owner_hop(lambda conn: _owners(conn, "frank")) == ("INVALIDATED", "owner_not_in_inventory", "alice")
    assert owner_hop(lambda conn: agents.decommission(conn, ACCOUNT, world["principal"], "adam", "Retired")) == (
        "HISTORICAL", "principal_decommissioned", "alice")
    with db.get_connection() as conn:
        agents.decommission(conn, ACCOUNT, world["principal"], "adam", "Retired")
        world["principal"] = agents.register(conn, ACCOUNT, world["p"]["ops-agent"]["asset_id"], "alice", "adam")
    assert owner_hop(lambda conn: None) == ("UNKNOWN", "owner_pending", None)


# --- inventory edges ---

def test_disputed_tool_and_missing_provider(world):
    p = world["p"]
    with db.get_connection() as conn:
        delegations.revoke(conn, ACCOUNT, world["grant"], "alice", "Replace")
        delete_tool = _tool_ids(p)[1]
        delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"], [delete_tool], _soon(), "alice")
        bp.attest_tool(conn, ACCOUNT, delete_tool, "WRITE", "Unclear", "dana", override_reason="?", disputed=True)
    [gap] = _e1(world)["paths"][0]["non_current_hops"]
    assert (gap["edge_type"], gap["claim_status"], gap["status_reason"]) == (
        "PROVIDES_TOOL", "DISPUTED", "tool_attestation_disputed")
    # CONNECTS_TO is not a provider: the server stays connected but no longer reports the tool.
    now = datetime.now(timezone.utc).isoformat()
    with db.get_connection() as conn:
        source = inventory.register_source(conn, ACCOUNT, "MCP", "files-mcp", "admin")
        inventory.record_observation(conn, ACCOUNT, source, now, [
            {"kind": "MCP_SERVER", "external_id": "files-mcp", "name": "files-mcp", "attributes": {"url": "https://files"}},
            {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops", "owners": [{"type": "USER", "ref": "alice"}]},
        ], [{"from": ["AGENT", "ops-agent"], "relation": "CONNECTS_TO", "to": ["MCP_SERVER", "files-mcp"]}])
    assert _last(_e1(world)) == ("PROVIDES_TOOL", "UNKNOWN", "provider_not_in_inventory")


# --- declared runtime identity (7.3) ---

def test_every_unusable_declaration_is_an_unknown_hop(world):
    p = world["p"]
    _declare(p, _arn("not-collected-yet"))
    assert _last(_e1(world)) == (EDGE, "UNKNOWN", "not_resolved_at_declaration")
    _scan(_role([_document(READ)], name="not-collected-yet"))  # collected later: still needs a new declaration
    assert _last(_e1(world)) == (EDGE, "UNKNOWN", "not_resolved_at_declaration")
    _declare(p, _arn("not-collected-yet"))
    assert _last(_e1(world))[0] == "STATEMENT_MATCH"
    _scan(_role([_document(ADMIN)], name="not-collected-yet", unique_id="AROA2"))
    assert _last(_e1(world)) == (EDGE, "UNKNOWN", "declared_principal_replaced")
    _scan(_role([_document(READ)], name="other"))
    assert _last(_e1(world)) == (EDGE, "UNKNOWN", "declared_arn_unresolved")
    _declare(p, _arn("other"))
    with db.get_connection() as conn:
        _refresh_inventory(conn, url="https://moved")
    assert _last(_e1(world)) == (EDGE, "UNKNOWN", "server_endpoint_changed")


def test_not_declared_and_non_aws_are_different(world, monkeypatch):
    _declare(world["p"], "GitHub App installation", "NON_AWS")
    [path] = _e1(world)["paths"]
    assert (path["terminal"], path["status"], path["hops"][-1]["edge_type"]) == ("NON_AWS", "CURRENT", EDGE)
    assert path["limitations"] == ["RUNTIME_IDENTITY_NOT_VERIFIED"]
    monkeypatch.setattr(runtime_identity, "active_claim", lambda *a: None)
    result = _e1(world)
    assert _last(result) == (EDGE, "UNKNOWN", "not_declared")
    assert result["paths"][0]["terminal"] is None


def test_declaring_changes_no_asset_and_history_is_kept(world):
    def state():
        with db.get_connection() as conn:
            return (_pins(conn), bp.check_effective(conn, ACCOUNT, world["blueprint"])["effective"])
    before = state()
    assert before[1] is True
    second = _declare(world["p"])
    with pytest.raises(ValueError, match="Unknown runtime identity type"):  # nothing would read it
        _declare(world["p"], edge="CONFIGURED_HOSTED_AS")
    assert state() == before
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT claim_id FROM governance_runtime_identity_claims WHERE superseded_at IS NULL")
        assert {row[0] for row in cur.fetchall()} == {second["claim_id"]}
        cur.execute("SELECT COUNT(*) FROM governance_runtime_identity_claims")
        assert cur.fetchone()[0] == 2
    for statement in ("UPDATE governance_runtime_identity_claims SET target_ref='x'",
                      "UPDATE governance_runtime_identity_claims SET superseded_at=NULL",
                      "UPDATE governance_runtime_identity_claims SET superseded_at='x',reason='y' WHERE superseded_at IS NULL",
                      "DELETE FROM governance_runtime_identity_claims"):
        with pytest.raises(Exception, match="immutable"):
            with db.get_connection() as conn:
                conn.cursor().execute(statement)


@pytest.mark.parametrize("target_type,target", [
    ("IAM_ROLE", "arn:aws:iam::111111111111:user/x"), ("IAM_USER", "arn:aws:iam::111111111111:role/x"),
    ("IAM_ROLE", "arn:aws:iam::111111111111:role/x\n"[:-1] + " y"), ("IAM_ROLE", "AdminRole"),
    ("NON_AWS", "arn:aws:iam::111111111111:role/x"), ("NON_AWS", "  "), ("OTHER", "x")])
def test_declaration_rejects_bad_targets(world, target_type, target):
    with pytest.raises(ValueError):
        _declare(world["p"], target, target_type)
    with pytest.raises(ValueError, match="not in the current inventory"):
        _declare({"files-mcp": world["p"]["gpt"]})


def test_an_owner_cannot_declare_the_identity_behind_their_own_agent(world):
    def declare(sub, server="files-mcp"):
        with db.get_connection() as conn:
            return runtime_identity.declare(conn, ACCOUNT, world["p"][server]["asset_id"], EDGE, "NON_AWS", "SaaS", sub, "x")
    _scan(_role([_document(ADMIN)]))
    with pytest.raises(ValueError, match="another agent admin"):
        declare("alice")
    assert _e1(world)["paths"][0]["hops"][-1]["evidence"]["grant_severity"] == "CRITICAL"
    with db.get_connection() as conn:
        _owners(conn, "alice", "frank")
        agents.propose_owner(conn, ACCOUNT, world["principal"], "frank", "adam", "Moving team")
    with pytest.raises(ValueError, match="another agent admin"):
        declare("frank")  # about to own it
    assert declare("adam")["target_type"] == "NON_AWS"


def test_concurrent_declarations_leave_one_active(world, request):
    if db._is_sqlite_now():
        pytest.skip("Postgres concurrency")
    barrier = threading.Barrier(2)

    def declare(name):
        barrier.wait()
        return _declare(world["p"], _arn(name))["claim_id"]
    with ThreadPoolExecutor(2) as pool:
        made = set(pool.map(declare, ("a", "b")))
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT claim_id FROM governance_runtime_identity_claims WHERE superseded_at IS NULL")
        [(active,)] = cur.fetchall()
    assert active in made


# --- IAM evidence (8.1, 8.2) ---

def test_trust_policy_is_never_a_grant_of_the_role(world):
    _scan(_role([]))
    assert _last(_e1(world)) == ("IAM_GRANT", "UNKNOWN", "no_identity_policy_observed")
    _scan(_role([_document({**ADMIN, "Effect": "Deny"})]))
    assert _last(_e1(world)) == ("IAM_GRANT", "UNKNOWN", "no_allow_statement_observed")


@pytest.mark.parametrize("document,expected", [
    (_document(READ), "DEFINITE"),
    (_document({**READ, "Condition": {"Bool": {"aws:SecureTransport": "true"}}}), "POSSIBLE"),
    (_document({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}), "POSSIBLE"),
    (_document({"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "x"}), "POSSIBLE"),
    (_document({"Effect": "Allow", "Action": 7, "Resource": "*"}), "UNANALYZABLE"),
    (_document({"Effect": "Allow", "Resource": "*"}), "UNANALYZABLE"),
    (_document({"Effect": "Maybe", "Action": "*", "Resource": "*"}), "UNANALYZABLE"),
    (_document("text"), "UNANALYZABLE"),
    ({"Version": "2008-10-17", "Statement": [READ]}, "UNANALYZABLE"),
    ({"Version": "2012-10-17"}, "UNANALYZABLE"),
    (None, "UNANALYZABLE"),
])
def test_statement_interpretation(world, document, expected):
    _scan(_role([document]))
    [path] = _e1(world)["paths"]
    assert path["hops"][-1]["interpretation"] == expected
    assert path["status"] == ("CURRENT" if expected == "DEFINITE" else "NOT_CURRENT")
    assert "DENY_PRESENT_NOT_SUBTRACTED" not in path["limitations"]


def test_deny_is_a_limitation_and_downgrades_nothing(world):
    _scan(_role([_document(ADMIN, {"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"})]))
    [path] = _e1(world)["paths"]
    assert path["status"] == "CURRENT" and path["hops"][-1]["evidence"]["grant_severity"] == "CRITICAL"
    assert "DENY_PRESENT_NOT_SUBTRACTED" in path["limitations"]


# --- limits, scope and consistency ---

def test_caps_report_truncation_and_keep_the_worst(world, monkeypatch):
    _scan(_role([_document(READ), _document(READ), _document(ADMIN)]))
    monkeypatch.setattr(paths, "MAX_PATHS", 1)
    result = _e1(world)
    assert (result["truncated"], result["complete"], len(result["paths"])) == (True, False, 1)
    assert result["paths"][0]["hops"][-1]["evidence"]["grant_severity"] == "CRITICAL"
    monkeypatch.setattr(paths, "MAX_PATHS", 200)
    assert _e1(world)["truncated"] is False
    monkeypatch.setattr(adapters, "MAX_CANDIDATES", 2)
    result = _e1(world)
    assert (result["truncated"], result["complete"], len(result["paths"])) == (True, False, 2)


def test_path_into_another_account_is_withheld_without_a_hint(world):
    _scan(_role([_document(ADMIN)], account=OTHER), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))
    assert len(_e1(world, scopes=(ACCOUNT, OTHER))["paths"]) == 1
    withheld = _e1(world)
    assert withheld["paths"] == [] and withheld["complete"] is True
    assert OTHER not in json.dumps(withheld)
    _declare(world["p"], _arn("absent", OTHER))  # nor does it say whether the other account has the role
    absent = _e1(world)
    assert {**absent, "evaluated_at": ""} == {**withheld, "evaluated_at": ""}
    assert _e1(world, scopes=(OTHER,)) is None


def test_one_evaluation_sees_one_committed_state(world, monkeypatch):
    if db._is_sqlite_now():
        pytest.skip("SQLite's read lock keeps the writer out instead")
    load = adapters.live_delegations

    def then_everything_changes(reader, principal):
        found = load(reader, principal)
        with db.get_connection() as conn:
            delegations.revoke(conn, ACCOUNT, world["grant"], "alice", "Mid-read")
        _scan(_role([_document(ADMIN)]))
        return found
    with monkeypatch.context() as patch:
        patch.setattr(adapters, "live_delegations", then_everything_changes)
        [path] = _e1(world)["paths"]
    assert path["status"] == "CURRENT" and path["hops"][-1]["evidence"]["statement"] == READ
    assert _e1(world)["paths"] == []


# --- API ---

@pytest.fixture
def call(monkeypatch):
    from fastapi.testclient import TestClient

    from api import review_service
    from common import auth

    for name, group in (("AGENT_ADMIN_GROUP", "agent-admins"), ("AUDITOR_GROUP", "auditors"),
                        ("GOVERNANCE_ANALYST_GROUP", "analysts"), ("AGENT_REVIEWER_GROUP", "agent-reviewers"),
                        ("OIDC_ACCOUNT_SCOPE_CLAIM", "accounts"), ("ENABLE_UNIFIED_GOVERNANCE", "true")):
        monkeypatch.setenv(name, group)
    monkeypatch.setattr(auth, "verify_access_token", lambda token: dict(zip(
        ("sub", "groups", "accounts"), (lambda s, g, a: (s, [g], [a]))(*token.split("|")))))
    client = TestClient(review_service.app)

    def request(method, path, who=None, **kwargs):
        headers = {"Authorization": f"Bearer {who[0]}|{who[1]}|{who[2]}"} if who else {}
        return client.request(method, path, headers=headers, **kwargs)
    return request


def test_api_roles_and_account_isolation(world, call, capsys):
    url = f"/governance/paths?template=E1&subject={world['principal']}"
    body = {"account_id": ACCOUNT, "server_asset_id": world["p"]["files-mcp"]["asset_id"],
            "target_type": "IAM_ROLE", "target_ref": _arn(), "reason": "Manifest"}
    for group in ("analysts", "auditors"):
        response = call("GET", url, ("ann", group, ACCOUNT))
        assert response.status_code == 200 and len(response.json()["paths"]) == 1
        assert call("POST", "/governance/runtime-identities", ("ann", group, ACCOUNT), json=body).status_code == 403
        hidden = call("GET", url, ("eve", group, OTHER))
        unknown = call("GET", url[:-4] + "none", ("ann", group, ACCOUNT))
        assert hidden.status_code == unknown.status_code == 404
        assert hidden.json()["error"]["message"] == unknown.json()["error"]["message"]
    for group in ("agent-admins", "agent-reviewers", "staff"):
        assert call("GET", url, ("adam", group, ACCOUNT)).status_code == 403
    assert call("GET", url).status_code == 401
    assert call("GET", url.replace("E1", "T1"), ("ann", "analysts", ACCOUNT)).status_code == 422

    admin = ("adam", "agent-admins", ACCOUNT)
    capsys.readouterr()
    found = call("POST", "/governance/runtime-identities", admin, json=body)
    absent = call("POST", "/governance/runtime-identities", admin, json={**body, "target_ref": _arn("absent")})
    assert found.status_code == absent.status_code == 201
    varying = {"claim_id", "declared_at", "target_ref"}  # neither answer says whether the ARN resolved
    assert {k: v for k, v in found.json().items() if k not in varying} == {
        k: v for k, v in absent.json().items() if k not in varying}
    assert "pinned" not in found.text
    assert call("POST", "/governance/runtime-identities", ("eve", "agent-admins", OTHER), json=body).status_code == 403
    assert call("POST", "/governance/runtime-identities", admin,
                json={**body, "server_asset_id": "nope"}).status_code == 409
    call("GET", url, ("ann", "analysts", ACCOUNT))
    output = capsys.readouterr().out
    log = json.loads(output.strip().splitlines()[-1])
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM governance_runtime_identity_claims")
        stored = str(cur.fetchall())
    assert not any(secret in stored + output for secret in (world["token"], KEY))
    assert log["details"]["paths"] == 1 and _arn() not in json.dumps(log)
    assert call("GET", "/me", ("ann", "analysts", ACCOUNT)).json()["permissions"] == [
        "agents:read", "governance_findings:acknowledge", "governance_findings:read", "governance_paths:read",
        "identity_links:manage", "identity_links:read"]


def test_api_fails_closed_when_evidence_is_unavailable(world, call, monkeypatch):
    def broken(*_):
        raise RuntimeError("secret detail")
    monkeypatch.setattr(adapters, "live_delegations", broken)
    response = call("GET", f"/governance/paths?template=E1&subject={world['principal']}", ("ann", "analysts", ACCOUNT))
    assert response.status_code == 503 and "secret detail" not in response.text


def test_disabled_feature_looks_like_an_unknown_path(call, monkeypatch):
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    analyst = ("ann", "analysts", "111111111111")
    unknown = call("GET", "/no-such-route")
    for method in ("GET", "POST", "PUT"):
        for path in ("/governance/paths", "/governance/paths/", "/governance/runtime-identities"):
            for who in (None, analyst):
                response = call(method, path, who, content=b"{not json")
                assert (response.status_code, response.json()) == (404, unknown.json())
                assert response.headers.keys() == unknown.headers.keys()


def test_disabled_feature_grants_nothing(database, call, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    me = call("GET", "/me", ("ann", "analysts", ACCOUNT)).json()
    assert me["roles"] == [] and me["permissions"] == []
