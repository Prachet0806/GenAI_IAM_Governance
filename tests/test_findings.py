"""UG4: findings, acknowledgements and source freshness."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from common import evidence, repo
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.agent_runtime import policy as pdp
from common.ai_assets import registry as inventory
from common.blueprints import registry as bp
from common.db import db
from common.governance import adapters, certification, claims, findings, gateway_config
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_governance_paths import (  # noqa: F401
    ADMIN, READ, _arn, _declare, _document, _failed_scan, _refresh_inventory, _role, _scan, call, world)
from tests.test_agent_runtime import _soon, _tool_ids
from tests.test_blueprints import READ_SCHEMA, _content, _pins, _record_mcp
from tests.test_identity_links import ISSUER, _act, _collect, _iam_user, _link, center  # noqa: F401
from tests.test_migrations import postgres_schema  # noqa: F401

URL = f"/governance/findings?account_id={ACCOUNT}"
ANN = ("ann", "analysts", ACCOUNT)


def _compute(*, scopes=(ACCOUNT,), later=timedelta(), account=ACCOUNT, **kwargs):
    with adapters.read_snapshot() as reader:
        reader.now += later
        return findings.compute(reader, ISSUER, account, list(scopes), **kwargs)


def _of(kind, **kwargs):
    return [item for item in _compute(**kwargs)["findings"] if item["type"] == kind]


def _one(kind, **kwargs):
    [item] = _of(kind, **kwargs)
    return item


def _unknown():
    return [item["reason"] for item in _compute()["unknown"]]


def _external_trust(name="deploy", unique_id="AROA9"):
    role = _role([], name=name, unique_id=unique_id)
    role["Policies"][-1]["Document"] = _document(
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::333333333333:root"}, "Action": "sts:AssumeRole"})
    return role


def _certify(*kinds, account=ACCOUNT):
    """rita approves the account's open targets: ownership, delegations or both."""
    with adapters.read_snapshot() as reader:
        planned, _ = certification.plan_batch(reader, account)
    planned = [item for item in planned if ("DELEGATION" if item["delegation_id"] else "OWNERSHIP") in kinds]
    with db.get_connection() as conn:
        batch = certification.create_batch(conn, account, "Q4", "rita", "2030-01-01T00:00:00+00:00", "cara", planned)
        cur = conn.cursor()
        db.execute(cur, "SELECT item_id FROM agent_certification_items WHERE batch_id=?", (batch["batch_id"],))
        items = [row[0] for row in cur.fetchall()]
    for item_id in items:
        with db.get_connection() as conn:
            certification.decide(conn, item_id, "rita", [account], "APPROVED", "", None, True, True)
    return items


def _assert_sources_exist(found):
    keys = {"grant_observations": "observation_id", "grant_risk_assessments": "assessment_id",
            "published_snapshots": "snapshot_id", "ai_tool_attestations": "attestation_id",
            "agent_delegations": "delegation_id", "agent_principals": "principal_id",
            "governance_runtime_identity_claims": "claim_id", "governance_identity_links": "link_id",
            "agent_certification_items": "item_id"}
    with db.get_connection() as conn:
        cur = conn.cursor()
        for item in found:
            assert item["sources"], item["type"]
            for pin in item["sources"]:
                table, key = pin["table"], pin["key"]
                where = {
                    "ai_assets": ("asset_id=? AND observation_id=?", (key, pin["observation_id"])),
                    "identity_center_directory_users": ("principal_id=? AND snapshot_id=?", (key, pin["snapshot_id"])),
                    "blueprint_versions": ("blueprint_id||':'||version=?", (key,)),
                    "gateway_upstream_config_events": (
                        "deployment_id||'|'||account_id||'|'||upstream_url||'|'||seq=?", (key,)),
                }.get(table) or (f"{keys[table]}=?", (key,))
                db.execute(cur, f"SELECT COUNT(*) FROM {table} WHERE {where[0]}", where[1])
                assert cur.fetchone()[0] == 1, (item["type"], pin)


def _assert_bulk_and_single_reads_agree(monkeypatch):
    """Findings read every agent at once; the same rules reading one agent at a time must say the same."""
    with adapters.read_snapshot() as reader:
        bulk = findings.compute(reader, ISSUER, ACCOUNT, [ACCOUNT])
        with monkeypatch.context() as patch:
            for name in ("preload", "preload_blueprints", "preload_links"):
                patch.setattr(adapters, name, lambda *_: None)
            assert findings.compute(adapters.Reader(reader.conn, reader.now), ISSUER, ACCOUNT, [ACCOUNT]) == bulk


# --- one finding of each type, with every source row ---

def test_every_type_is_produced_and_traces_to_rows(world, center, monkeypatch):  # noqa: F811
    p, seen = world["p"], []

    def collect(*kinds):
        _assert_bulk_and_single_reads_agree(monkeypatch)
        found = [_one(kind) for kind in kinds]
        _assert_sources_exist(found)
        for item in found:
            assert item["evidence_basis"] == next(name for name in claims.WEAKEST_FIRST if item["evidence_summary"][name.lower()])
            assert sum(item["evidence_summary"].values()) >= len(item["sources"])
            assert all(row["evidence_basis"] == claims.BASIS[row["provenance"]] for row in item["sources"])
        seen.extend(kinds)
        return found

    [certified] = _certify("OWNERSHIP")
    _scan(_role([_document(ADMIN), None]), _external_trust())
    [uncertified] = collect("ACCESS_NOT_CERTIFIED")
    assert uncertified["severity"]["value"] == "CRITICAL" and uncertified["sources"][0]["key"] == certified
    assert uncertified["path"] == {"template": "E1", "subject": world["principal"]}
    high, trust, _, server = collect("HIGH_RISK_GRANT", "POSSIBLE_TRUST_PATH", "GRANT_RISK_UNKNOWN",
                                     "SERVER_HIGH_SEVERITY_IDENTITY")
    assert high["severity"] == {"scale": "IAM_GRANT_SEVERITY", "value": "CRITICAL"}
    assert high["subject"] == {"type": "IAM_ROLE", "ref": f"{ACCOUNT}:AROA1", "label": "mcp-files"}
    assert trust["subject"]["label"] == "deploy" and trust["severity"]["value"] == "HIGH"
    assert (server["path_kind"], server["severity"]["value"]) == ("DECLARED_EXPOSURE", "CRITICAL")
    assert server["objects"][0]["label"] == _arn()
    affected = server["detail"]["affected_agents"]  # where to look next
    assert [item["ref"] for item in affected.pop("preview")] == [world["principal"]]
    assert affected == {"total": 1, "gateway_allows": 1, "certified": 0, "called": 0}
    assert (high["evidence_basis"], server["evidence_basis"]) == ("OBSERVED", "DECLARED")  # one declared step decides it
    assert server["evidence_summary"]["observed"] > 0

    not_linked, expiring = collect("OWNER_IDENTITY_NOT_LINKED", "DELEGATION_EXPIRING")
    assert not_linked["path"] == {"template": "T2", "subject": "alice"}
    assert expiring["path"] == {"template": "E1", "subject": world["principal"]}

    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", json.dumps(
        {ACCOUNT: {"https://files": "same-token", "https://mail": "same-token"}}))
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY", "r" * 40)
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "k1")
    gateway_config.record(*gateway_config.settings())
    [shared] = collect("UPSTREAM_CREDENTIAL_SHARED")
    assert "same-token" not in json.dumps(shared)

    center.users["u-carol"]["UserStatus"] = "DISABLED"
    _collect()
    link = _link("u-carol", person="alice")
    [disabled] = collect("OWNER_IDENTITY_DISABLED")
    assert not any(word in json.dumps(disabled).lower() for word in ("inactive", "left", "accountable"))
    _act(link, "REVOKED", "bea")
    collect("OWNER_IDENTITY_LINK_REVOKED")
    assert not _of("OWNER_IDENTITY_NOT_LINKED")

    with db.get_connection() as conn:
        tool = next(a for a in inventory.current_assets(conn, ACCOUNT) if a["external_id"] == "files-mcp/read_file")
        bp.attest_tool(conn, ACCOUNT, tool["asset_id"], "READ", "Looked again", "dana", disputed=True,
                       override_reason="It also writes")
    collect("TOOL_DISPUTED", "BLUEPRINT_NOT_EFFECTIVE", "DELEGATION_INVALID")

    _failed_scan()
    collect("EVIDENCE_NOT_CURRENT")
    with db.get_connection() as conn:
        _refresh_inventory(conn, url="https://moved")
        manual = inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
        inventory.record_observation(conn, ACCOUNT, manual, (
            datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat(), [
            {"kind": "AGENT", "external_id": "ops-agent", "name": "Ops", "owners": [{"type": "USER", "ref": "frank"}]}], [])
    changed, server = collect("OWNER_CHANGED", "SERVER_IDENTITY_UNKNOWN")
    assert changed["detail"]["reason"] == "owner_not_in_inventory"
    assert server["detail"]["reason"] == "server_endpoint_changed"
    assert server["evidence_basis"] == "UNKNOWN" and server["evidence_summary"]["declared"] == 1
    with db.get_connection() as conn:
        _record_mcp(conn, (datetime.now(timezone.utc) + timedelta(seconds=2)).isoformat(), read_schema={**READ_SCHEMA, "description": "New text"})
    found = _of("TOOL_NOT_ATTESTED")
    _assert_sources_exist(found)
    assert {item["severity"]["scale"] for item in found} == {"AI_TOOL_RISK"}
    assert {*seen, "TOOL_NOT_ATTESTED"} == set(findings.TYPES)


def test_access_beyond_an_approval_is_found_until_it_is_approved(world):  # noqa: F811
    kind, more = "ACCESS_NOT_CERTIFIED", _document({**READ, "Resource": "*"})
    _scan(_role([_document(READ), more]))
    assert not _of(kind)  # nothing was approved yet
    _certify("DELEGATION")
    _scan(_role([_document(READ)]))
    _failed_scan()
    assert not _of(kind)  # less access, and then older evidence
    _scan(_role([_document(READ), more, _document(ADMIN)]))
    assert (_one(kind)["detail"]["new_paths"], _one(kind)["severity"]["value"]) == (1, "CRITICAL")
    with db.get_connection() as conn:
        grant = delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"], _tool_ids(world["p"])[1:],
                                  _soon(), "alice")
    assert _one(kind)["detail"]["new_paths"] == 1  # a delegation nobody certified is not a change to one
    _certify("OWNERSHIP")
    assert not _of(kind)
    with db.get_connection() as conn:
        delegations.revoke(conn, ACCOUNT, grant, "alice", "Renewing")
        delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"], _tool_ids(world["p"]), _soon(), "alice")
    assert not _of(kind)  # the same access under a new delegation
    _declare(world["p"], "SaaS API key", "NON_AWS")
    assert _one(kind)["severity"]["value"] == "UNKNOWN"  # declared elsewhere, so nobody approved where it goes


# --- identity across scans, engines and time ---

def test_keys_are_the_same_on_every_database_and_scan(world):  # noqa: F811
    _scan(_role([_document(ADMIN)]))
    first = _compute(producer="IAM")["findings"]
    # Fixed values: SQLite and Postgres must both produce exactly these.
    assert [(item["type"], item["finding_key"], item["evidence_sha256"]) for item in first] == [(
        "HIGH_RISK_GRANT", "cec4366618113e9f4aa5454db4fb93bd558d2b99b88209f141508f20699ba216",
        "72b31b4826cb8268b4a9d8ba2e200d687ba96e9d59d85db63f51e1b0b98a98ee")]
    _scan(_role([_document(ADMIN)]))
    again = _compute(producer="IAM")["findings"]
    assert [(i["finding_key"], i["evidence_sha256"]) for i in again] == [
        (i["finding_key"], i["evidence_sha256"]) for i in first]
    assert again[0]["sources"] != first[0]["sources"]


def test_one_table_can_hold_two_kinds_of_evidence(world):  # noqa: F811
    with db.get_connection() as conn:
        manual = inventory.register_source(conn, ACCOUNT, "MANUAL", "typed", "admin")
        inventory.record_observation(conn, ACCOUNT, manual, datetime.now(timezone.utc).isoformat(), [
            {"kind": "MCP_SERVER", "external_id": "typed-mcp", "name": "typed-mcp", "attributes": {"url": "https://typed"}}], [])
        _record_mcp(conn, datetime.now(timezone.utc).isoformat(), read_schema={**READ_SCHEMA, "description": "New"})
    _declare(world["p"], "SaaS API key", "NON_AWS")
    [typed] = _of("SERVER_IDENTITY_UNKNOWN")
    [asset] = typed["sources"]
    assert (asset["table"], asset["evidence_basis"], asset["confirmation"]) == ("ai_assets", "DECLARED", "ONE_PERSON")
    discovered = _one("TOOL_NOT_ATTESTED")["sources"][0]
    assert (discovered["table"], discovered["evidence_basis"], discovered["confirmation"]) == ("ai_assets", "OBSERVED", None)


def test_certifying_agents_never_settles_who_a_server_is(world):  # noqa: F811
    kind = "SERVER_HIGH_SEVERITY_IDENTITY"
    _scan(_role([_document(ADMIN)]))
    before = _one(kind)
    _certify("OWNERSHIP", "DELEGATION")
    after = _one(kind)
    assert (before["detail"]["affected_agents"]["certified"], after["detail"]["affected_agents"]["certified"]) == (0, 1)
    assert (after["finding_key"], after["evidence_sha256"]) == (before["finding_key"], before["evidence_sha256"])
    assert after["path_kind"] == "DECLARED_EXPOSURE" and after["evidence_basis"] == "DECLARED"
    _scan(_role([_document(READ)]))
    assert not _of(kind)  # it ends when the declared identity holds nothing severe, or is another one
    _scan(_role([_document(ADMIN)]))
    assert _one(kind)["finding_key"] == before["finding_key"]
    _declare(world["p"], "SaaS API key", "NON_AWS")
    assert not _of(kind)


def _more_agents(world, *names):  # noqa: F811
    """Agents that hold the same tool as the first one, each with its own owner."""
    made = {}
    with db.get_connection() as conn:
        extra = inventory.register_source(conn, ACCOUNT, "MANUAL", "more", "admin")
        inventory.record_observation(conn, ACCOUNT, extra, datetime.now(timezone.utc).isoformat(), [
            {"kind": "AGENT", "external_id": name, "name": name, "owners": [{"type": "USER", "ref": f"owner-{name}"}]}
            for name in names], [])
        p = _pins(conn)
        for name in names:
            blueprint = bp.create_blueprint(conn, ACCOUNT, name, "alice", "bob", {**_content(p), "agent": p[name]})
            bp.submit(conn, ACCOUNT, blueprint, 1, "bob")
            bp.approve(conn, ACCOUNT, blueprint, 1, "dana")
            made[name] = agents.register(conn, ACCOUNT, p[name]["asset_id"], f"owner-{name}", "admin")
            agents.accept_ownership(conn, ACCOUNT, made[name], f"owner-{name}")
            delegations.grant(conn, ACCOUNT, made[name], blueprint, [p["files-mcp/read_file"]["asset_id"]],
                              _soon(), f"owner-{name}")
    return made


def test_every_affected_agent_can_be_listed(world, call):  # noqa: F811
    _scan(_role([_document(ADMIN)]))
    _certify("DELEGATION")  # only the first agent exists yet
    names = [f"agent-{n}" for n in range(6)]
    made = _more_agents(world, *names)
    with db.get_connection() as conn:
        agents.suspend(conn, ACCOUNT, made["agent-3"], "adam", "Paused")
        session = pdp.start_execution(conn, world["ident"], None)
        for n, outcome in enumerate(("SUCCEEDED", "SUCCEEDED", "UNKNOWN")):
            request = pdp.decide(conn, world["ident"], session, n, "files-mcp", "read_file", {"path": "/srv/share/a"})
            pdp.record_invocation(conn, request["request_id"], session, outcome, None, None, 1)
    finding = _one("SERVER_HIGH_SEVERITY_IDENTITY")
    affected = finding["detail"]["affected_agents"]
    assert len(affected.pop("preview")) == findings.PREVIEW  # however many there are
    assert affected == {"total": 7, "gateway_allows": 6, "certified": 1, "called": 1}
    url = f"/governance/findings/{finding['finding_key']}/agents?account_id={ACCOUNT}"

    def listed(query=""):
        response = call("GET", url + query, ANN)
        assert response.status_code == 200, response.text
        return response.json()

    def labels(query=""):
        return [item["agent"]["label"] for item in listed(query)["agents"]]
    assert labels() == [*names, "ops-agent"] and listed()["next_offset"] is None
    pages = [listed(f"&limit=3&offset={offset}") for offset in (0, 3, 6)]
    assert [item["agent"]["label"] for page in pages for item in page["agents"]] == labels()
    assert [(page["total"], page["next_offset"]) for page in pages] == [(7, 3), (7, 6), (7, None)]
    assert labels("&gateway=REFUSED") == ["agent-3"]  # it holds a delegation that would not work
    assert labels("&certification=CERTIFIED") == labels("&called=true") == ["ops-agent"]
    assert labels("&called=false&gateway=ALLOWED&limit=1") == ["agent-0"]
    assert labels("&owner=owner-agent-2") == ["agent-2"] and labels("&owner=nobody") == []
    [ops], [paused] = listed("&called=true")["agents"], listed("&gateway=REFUSED")["agents"]
    assert ops["successful_calls"] == 2 and ops["last_success_at"] and ops["owner_sub"] == "alice"
    [grant] = paused["delegations"]
    assert (grant["claim_status"], grant["status_reason"]) == ("INVALIDATED", "principal_not_effective")
    _scan(_role([_document(ADMIN), _document({**READ, "Resource": "*"})]))
    assert labels("&certification=ACCESS_GREW") == ["ops-agent"] and labels("&certification=CERTIFIED") == []
    assert call("GET", url + "&limit=101", ANN).status_code == call("GET", url + "&gateway=x", ANN).status_code == 422
    # Neither another account's reader nor a finding of another type gives a list.
    eve = ("eve", "analysts", OTHER)
    assert call("GET", url, eve).status_code == 403
    assert call("GET", url.replace(ACCOUNT, OTHER), eve).status_code == 404
    other = _of("HIGH_RISK_GRANT")[0]["finding_key"]
    assert call("GET", url.replace(finding["finding_key"], other), ANN).status_code == 404


@pytest.mark.parametrize("producer", [None, "CROSS_DOMAIN"])  # one producer alone must load in bulk as well
def test_queries_do_not_grow_with_agents_or_owners(world, monkeypatch, producer):  # noqa: F811
    _scan(_role([_document(ADMIN)]))  # so that a server's finding counts its agents
    execute, count = db.execute, []

    def statements():
        count.clear()
        with monkeypatch.context() as patch:
            patch.setattr(db, "execute", lambda *args: count.append(1) or execute(*args))
            result = _compute(producer=producer)
        return len(count), len([item for item in result["findings"] if item["type"] == "OWNER_IDENTITY_NOT_LINKED"])

    before = statements()
    _more_agents(world, *(f"agent-{n}" for n in range(3)))
    assert (before[1], statements()) == (1, (before[0], 4))


def test_time_alone_changes_findings(world):  # noqa: F811
    assert not _of("EVIDENCE_NOT_CURRENT") and _of("DELEGATION_EXPIRING")
    later = _compute(later=timedelta(hours=25))["findings"]  # past the scan window and the one-day delegation
    stale = [item for item in later if item["type"] == "EVIDENCE_NOT_CURRENT"]
    assert [item["status_reason"] for item in stale] == ["freshness_window_elapsed"]
    assert not {"DELEGATION_EXPIRING", "OWNER_IDENTITY_NOT_LINKED"} & {item["type"] for item in later}


def test_an_expiry_far_away_is_not_expiring(world):  # noqa: F811
    with db.get_connection() as conn:
        grant = delegations.load(conn, ACCOUNT, world["grant"])
        delegations.grant(conn, ACCOUNT, world["principal"], world["blueprint"], grant["tools"],
                          (datetime.now(timezone.utc) + timedelta(days=20)).isoformat(), "alice")
    assert _one("DELEGATION_EXPIRING")["objects"][0]["ref"] == world["grant"]
    assert len(_of("DELEGATION_EXPIRING", later=timedelta(days=14))) == 1


# --- rules that must not overstate ---

def test_owner_status_is_reported_unknown_instead_of_guessed(world, center):  # noqa: F811
    assert _unknown() == ["no_identity_center_link_in_scope"]
    del center.users["u-carol"]["UserStatus"]
    _collect()
    _link("u-carol", person="alice")
    assert _unknown() == ["status_not_reported"]
    center.users["u-carol"]["UserStatus"] = "DISABLED"
    _collect()
    assert _of("OWNER_IDENTITY_DISABLED") and _unknown() == []
    center.directory_fails = True
    from lambdas.identity_center_discovery.handler import discover_identity_center_directory
    discover_identity_center_directory({"account_id": ACCOUNT}, None)
    assert not _of("OWNER_IDENTITY_DISABLED") and _unknown() == ["not_in_a_current_directory_in_scope"]


def test_non_aws_and_low_severity_identities_give_no_server_finding(world):  # noqa: F811
    kinds = {item["type"] for item in _compute(producer="CROSS_DOMAIN")["findings"]}
    assert not {"SERVER_HIGH_SEVERITY_IDENTITY", "SERVER_IDENTITY_UNKNOWN"} & kinds  # one read-only statement
    _declare(world["p"], "SaaS API key", "NON_AWS")
    kinds = {item["type"] for item in _compute(producer="CROSS_DOMAIN")["findings"]}
    assert not {"SERVER_HIGH_SEVERITY_IDENTITY", "SERVER_IDENTITY_UNKNOWN"} & kinds


def test_withheld_evidence_is_neither_returned_nor_counted(world, call, monkeypatch):  # noqa: F811
    def without_times(result):  # rows without a time of their own are read as of the request
        for item in result["findings"]:
            for pin in item["sources"]:
                del pin["as_of"]
        return result
    without = without_times(_compute(producer="CROSS_DOMAIN"))
    _scan(_role([_document(ADMIN)], account=OTHER, unique_id="AROA7"), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))
    _iam_user(account=OTHER)
    _link(_arn("carol", OTHER, "user"), "IAM_USER", person="alice", account=OTHER)
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY", "r" * 40)
    monkeypatch.setenv("GOVERNANCE_CREDENTIAL_REF_KEY_ID", "k1")
    monkeypatch.setenv("MCP_GATEWAY_UPSTREAM_TOKENS", json.dumps(
        {ACCOUNT: {"https://files": "t"}, OTHER: {"https://files": "t"}}))
    gateway_config.record(*gateway_config.settings())
    hidden = without_times(_compute(producer="CROSS_DOMAIN"))
    assert hidden == without and OTHER not in json.dumps(hidden)
    listed = call("GET", URL + "&producer=CROSS_DOMAIN", ANN).json()
    assert listed["total"] == len(without["findings"]) and OTHER not in json.dumps(listed)
    both = {item["type"] for item in _compute(producer="CROSS_DOMAIN", scopes=(ACCOUNT, OTHER))["findings"]}
    assert both == {"SERVER_HIGH_SEVERITY_IDENTITY", "UPSTREAM_CREDENTIAL_SHARED"}


def test_a_cap_is_reported_and_keeps_the_worst(world, monkeypatch):  # noqa: F811
    _scan(_role([None, None, _document(ADMIN)]))
    monkeypatch.setattr(adapters, "MAX_CANDIDATES", 1)
    result = _compute(producer="IAM")
    assert result["truncated"] and [item["type"] for item in result["findings"]] == ["HIGH_RISK_GRANT"]


def test_invalidated_evidence_is_named(world):  # noqa: F811
    with db.get_connection() as conn:
        snapshot = repo.published_snapshot(conn, ACCOUNT, evidence.IAM_ROLE_POLICY_SCOPE)[0]
        db.execute(conn.cursor(), "INSERT INTO evidence_invalidations VALUES (?,?,?,?,?,?,?)", (
            "i-1", snapshot, "0" * 64, "EVIDENCE_DEFECT", "Wrong account", "admin", "2026-12-23T00:00:00+00:00"))
    assert _one("EVIDENCE_NOT_CURRENT")["claim_status"] == "INVALIDATED"


# --- API ---

def test_acknowledgement_lasts_until_the_evidence_changes(world, call):  # noqa: F811
    _scan(_role([_document(ADMIN)]))
    item = call("GET", URL + "&type=HIGH_RISK_GRANT", ANN).json()["findings"][0]
    url = f"/governance/findings/{item['finding_key']}"
    body = {"account_id": ACCOUNT, "evidence_sha256": item["evidence_sha256"], "note": "Ticket 7"}

    def acknowledged():
        return call("GET", f"{url}?account_id={ACCOUNT}", ANN).json()["acknowledgement"]
    assert item["acknowledgement"] is acknowledged() is None
    assert call("POST", url + "/acknowledge", ("aud", "auditors", ACCOUNT), json=body).status_code == 403
    assert call("POST", url + "/acknowledge", ANN, json={**body, "evidence_sha256": "0" * 64}).status_code == 409
    assert call("POST", url + "/acknowledge", ANN, json={**body, "note": " "}).status_code == 409
    assert call("POST", url + "/acknowledge", ANN, json=body).status_code == 201
    assert (acknowledged()["actor_sub"], acknowledged()["note"]) == ("ann", "Ticket 7")
    _scan(_role([_document(ADMIN)]))
    assert acknowledged()["note"] == "Ticket 7"  # same content, new scan
    _scan(_role([_document(ADMIN, READ)]))
    assert acknowledged() is None  # same finding, new content
    for statement in ("UPDATE governance_finding_acknowledgements SET note='x'",
                      "DELETE FROM governance_finding_acknowledgements"):
        with pytest.raises(Exception, match="immutable"):
            with db.get_connection() as conn:
                conn.cursor().execute(statement)


def test_filters_never_mix_severity_scales(world, call):  # noqa: F811
    _scan(_role([_document(ADMIN)]))
    with db.get_connection() as conn:
        _record_mcp(conn, (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat(), read_schema={**READ_SCHEMA, "description": "New text"})

    def scales(query):
        response = call("GET", URL + query, ANN).json()
        assert response["total"] == len(response["findings"]) > 0
        return {(item["severity"] or {}).get("scale") for item in response["findings"]}
    assert scales("") == {None, "IAM_GRANT_SEVERITY", "AI_TOOL_RISK"}
    assert scales("&severity_scale=IAM_GRANT_SEVERITY") == {"IAM_GRANT_SEVERITY"}
    assert scales("&severity_scale=AI_TOOL_RISK") == {"AI_TOOL_RISK"}
    assert scales("&severity_scale=IAM_GRANT_SEVERITY&severity=CRITICAL") == {"IAM_GRANT_SEVERITY"}
    assert call("GET", URL + "&severity=HIGH", ANN).status_code == 422
    everything = call("GET", URL, ANN).json()["findings"]
    paged, offset = [], 0
    while offset is not None:
        page = call("GET", f"{URL}&limit=2&offset={offset}", ANN).json()
        paged, offset = paged + page["findings"], page["next_offset"]
    assert [item["finding_key"] for item in paged] == [item["finding_key"] for item in everything]


def test_api_roles_and_accounts(world, call, monkeypatch):  # noqa: F811
    _scan(_role([_document(ADMIN)]))
    key = _one("HIGH_RISK_GRANT")["finding_key"]
    urls = [URL, f"/governance/findings/{key}?account_id={ACCOUNT}", f"/governance/freshness?account_id={ACCOUNT}"]
    body = {"account_id": ACCOUNT, "evidence_sha256": "0" * 64, "note": "x"}
    for url in urls:
        assert call("GET", url, ANN).status_code == call("GET", url, ("aud", "auditors", ACCOUNT)).status_code == 200
        assert call("GET", url).status_code == 401
        for who in (("eve", "analysts", OTHER), ("adam", "agent-admins", ACCOUNT), ("rob", "staff", ACCOUNT)):
            assert call("GET", url, who).status_code == 403
    assert call("POST", f"/governance/findings/{key}/acknowledge", ("eve", "analysts", OTHER), json=body).status_code == 403
    # Asking for this account's finding through your own account finds nothing.
    eve = ("eve", "analysts", OTHER)
    assert call("GET", f"/governance/findings/{key}?account_id={OTHER}", eve).status_code == 404
    assert call("POST", f"/governance/findings/{key}/acknowledge", eve, json={**body, "account_id": OTHER}).status_code == 404
    assert call("GET", URL.replace(ACCOUNT, OTHER), eve).json()["total"] == 0

    def broken(*_):
        raise RuntimeError("secret detail")
    monkeypatch.setattr(adapters, "publication", broken)
    for url in urls:
        response = call("GET", url, ANN)
        assert response.status_code == 503 and "secret detail" not in response.text
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    assert all(call("GET", url, ANN).status_code == 404 for url in urls)


def test_freshness_names_every_source(world, call):  # noqa: F811
    def sources():
        rows = call("GET", f"/governance/freshness?account_id={ACCOUNT}", ANN).json()["sources"]
        return {row["name"]: row for row in rows}
    before = sources()
    role = before[evidence.IAM_ROLE_POLICY_SCOPE]
    assert (role["status"], role["status_reason"], role["window_hours"]) == ("CURRENT", None, 24)
    assert role["latest_attempt"] == {"attempt_id": role["current_publication"], "status": "COMPLETE"}
    never = before[evidence.IDENTITY_CENTER_DIRECTORY_SCOPE]
    assert (never["status"], never["status_reason"], never["latest_attempt"]) == ("UNKNOWN", "never_published", None)
    assert before["MANUAL: platform"]["status"] == "CURRENT" and before["MANUAL: platform"]["current_publication"]
    _failed_scan()
    role = sources()[evidence.IAM_ROLE_POLICY_SCOPE]
    assert (role["status"], role["status_reason"]) == ("STALE", "newer_attempt_unpublished")
    assert role["latest_attempt"]["status"] == "FAILED"
    assert role["current_publication"] == before[evidence.IAM_ROLE_POLICY_SCOPE]["current_publication"]
