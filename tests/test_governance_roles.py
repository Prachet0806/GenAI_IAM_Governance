"""UG6: who may call what (docs/unified-governance.md, 13), as one table, and the agent owner summary (13.1).

An endpoint without a row in TABLE fails the first test.
"""

import json

import pytest

from common.agent_identity import registry as agents
from common.db import db
from common.governance import adapters, findings, paths
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_certification import _due, _iam_review, api  # noqa: F401
from tests.test_governance_paths import (  # noqa: F401
    ADMIN, READ, _arn, _declare, _document, _failed_scan, _role, _scan, call, world)
from tests.test_identity_links import ISSUER, _act, _iam_user, _link
from tests.test_migrations import postgres_schema  # noqa: F401

# role: (sub, group). Everyone below is signed in; "person" and "owner" hold no group.
ROLES = {
    "analyst": ("bea", "analysts"), "auditor": ("aud", "auditors"), "campaign_admin": ("cid", "campaign-admins"),
    "agent_admin": ("adam", "agent-admins"), "iam_reviewer": ("ira", "reviewers"),
    "agent_reviewer": ("rita", "agent-reviewers"), "blueprint_author": ("bob", "authors"),
    "blueprint_approver": ("dana", "approvers"), "remediation_approver": ("ruth", "remediators"),
    "remediation_operator": ("opal", "operators"), "owner": ("alice", "staff"), "person": ("carol", "staff"),
}
_GROUPS = {"BLUEPRINT_AUTHOR_GROUP": "authors", "BLUEPRINT_APPROVER_GROUP": "approvers",
           "REMEDIATION_APPROVER_GROUP": "remediators", "REMEDIATION_OPERATOR_GROUP": "operators"}
_READER = {"analyst": 200, "auditor": 200}
_CERTIFIER = {"campaign_admin": 200, "auditor": 200, "agent_reviewer": 200}
_EXPORTER = {"campaign_admin": 200, "auditor": 200}
_LINK = {"analyst": 200, "auditor": 403}
# endpoint: (status by role, status for every other role, status for the same allowed roles in another account)
TABLE = {
    "GET /governance/runtime-identities": ({"agent_admin": 200}, 403, 403),
    "POST /governance/runtime-identities": ({"agent_admin": 201}, 403, 403),
    "GET /governance/paths": (_READER, 403, 404),
    "GET /governance/findings": (_READER, 403, 403),
    "GET /governance/findings/{finding_key}": (_READER, 403, 403),
    "GET /governance/findings/{finding_key}/agents": (_READER, 403, 403),
    "POST /governance/findings/{finding_key}/acknowledge": ({"analyst": 201}, 403, 403),
    "GET /governance/freshness": (_READER, 403, 403),
    "GET /governance/identity-links": ({}, 200, 200),  # everyone, but each person sees only their own links
    "POST /governance/identity-links": ({"analyst": 201}, 403, 403),
    "POST /governance/identity-links/{link_id}/confirm": ({**_LINK, "person": 403}, 404, 404),
    "POST /governance/identity-links/{link_id}/resolve": ({**_LINK, "person": 403}, 404, 404),
    "POST /governance/identity-links/{link_id}/dispute": ({**_LINK, "person": 200}, 404, 404),
    "POST /governance/identity-links/{link_id}/revoke": ({**_LINK, "person": 200}, 404, 404),
    "GET /governance/certifications": ({**_CERTIFIER, "iam_reviewer": 200}, 403, 200),
    "GET /governance/certifications/{item_id}": ({**_CERTIFIER, "iam_reviewer": 404}, 403, 404),
    "POST /governance/certifications/batches": ({"campaign_admin": 201}, 403, 403),
    "POST /governance/certifications/{item_id}/assign": ({"campaign_admin": 200}, 403, 404),
    "POST /governance/certifications/{item_id}/decision": ({"agent_reviewer": 200}, 403, 404),
    "GET /governance/activity": ({"auditor": 200}, 403, 403),
    "GET /agents/{principal_id}/runtime-summary": ({"owner": 200}, 404, 404),
    "GET /exports": (_EXPORTER, 403, 200),
    "POST /exports": ({"campaign_admin": 201, "auditor": 201}, 403, 403),
    "GET /exports/{export_id}": (_EXPORTER, 403, 403),
    "GET /exports/{export_id}/verify": (_EXPORTER, 403, 403),
    "GET /exports/{export_id}/download": (_EXPORTER, 403, 403),
}
sqlite_only = pytest.mark.parametrize("database", ["sqlite"], indirect=True)  # the rules do not touch SQL


def test_every_endpoint_has_a_row():
    from api import review_service

    def governed(path):
        return path.startswith(("/governance/", "/exports")) or path.endswith("/runtime-summary")
    routes = {f"{method} {path}" for path, item in review_service.app.openapi()["paths"].items() if governed(path)
              for method in map(str.upper, item)}
    assert routes == set(TABLE)
    assert all(set(statuses) <= set(ROLES) for statuses, _, _ in TABLE.values())


@pytest.fixture
def scene(world, api, monkeypatch, tmp_path):  # noqa: F811
    """One of everything an endpoint can name, and a function giving a valid request for each endpoint."""
    from api import review_service
    for name, group in _GROUPS.items():
        monkeypatch.setenv(name, group)
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("LOCAL_ONLY", "true")
    monkeypatch.chdir(tmp_path)  # exports are written below the working directory and read below the API's
    monkeypatch.setattr(review_service, "__file__", str(tmp_path / "api" / "review_service.py"))
    user = _iam_user()
    with db.get_connection() as conn:
        _iam_review(conn)
    batch = {"account_id": ACCOUNT, "name": "Q4", "reviewer_sub": "rita", "due_at": _due()}
    admin, auditor = ("cara", "campaign-admins", ACCOUNT), ("aud", "auditors", ACCOUNT)

    def request(endpoint):
        method, path = endpoint.split(" ")
        body, query = None, ""
        if "{link_id}" in path:
            confirmed = not path.endswith(("/confirm", "/revoke"))  # a person may withdraw only an unconfirmed one
            link = _link(user, "IAM_USER", confirm=confirmed)
            if path.endswith("/resolve"):
                _act(link, "DISPUTED", "cat")
            path, body = path.replace("{link_id}", link), {"reason": "Checked"}
        elif path.endswith("/identity-links") and method == "POST":
            body = {"human_sub": "carol", "account_id": ACCOUNT, "target_type": "IAM_USER", "target": user,
                    "reason": "HR record"}
        elif path.endswith("/identity-links"):
            _link(user, "IAM_USER")
        elif path.endswith("/runtime-identities") and method == "POST":
            body = {"account_id": ACCOUNT, "server_asset_id": world["p"]["files-mcp"]["asset_id"],
                    "target_type": "IAM_ROLE", "target_ref": _arn(), "reason": "Manifest"}
        elif path.endswith("/paths"):
            query = f"?template=E1&subject={world['principal']}"
        elif path.endswith(("/findings", "/freshness", "/activity", "/runtime-identities")):
            query = f"?account_id={ACCOUNT}"
        elif "{finding_key}" in path:
            if path.endswith("/agents"):
                _scan(_role([_document(ADMIN)]))
            listed = api("GET", f"/governance/findings?account_id={ACCOUNT}", auditor).json()["findings"]
            # Only a finding about a server has agents. While its identity is withheld, there is no such finding.
            found = next((item for item in listed if path.endswith("/agents") and "affected_agents" in item["detail"]),
                         listed[0])
            path, query = path.replace("{finding_key}", found["finding_key"]), f"?account_id={ACCOUNT}"
            if method == "POST":
                query, body = "", {"account_id": ACCOUNT, "evidence_sha256": found["evidence_sha256"], "note": "Seen"}
        elif path.endswith("/batches"):
            body = batch
        elif "/certifications" in path:
            api("POST", "/governance/certifications/batches", admin, json=batch)  # refused if one is already open
            item = next(row for row in api("GET", "/governance/certifications", admin).json()["items"]
                        if row["item_type"] == "AGENT_DELEGATION")["item_id"]
            path = path.replace("{item_id}", item)
            body = {"reviewer_sub": "rita"} if path.endswith("/assign") else {
                "decision": "APPROVED", "acknowledge_declared_identity": True} if method == "POST" else None
        elif path.startswith("/exports"):
            api("POST", "/governance/certifications/batches", admin, json=batch)
            if method == "POST":
                body = {"account_id": ACCOUNT}
            else:
                made = api("POST", "/exports", auditor, json={"account_id": ACCOUNT})
                path = path.replace("{export_id}", made.json()["export_id"])
        path = path.replace("{principal_id}", world["principal"])
        return method, path + query, {"json": body} if body is not None else {}
    return request


@sqlite_only
@pytest.mark.parametrize("endpoint", TABLE)
def test_role_table(scene, api, endpoint):  # noqa: F811
    by_role, others, outside = TABLE[endpoint]
    method, url, body = scene(endpoint)

    def ask(role, account=ACCOUNT):
        return api(method, url, (*ROLES[role], account), **body)
    assert api(method, url, **body).status_code == 401
    expected = {role: by_role.get(role, others) for role in ROLES}
    # Another account first, then refusals, so nothing an allowed role changes can affect them.
    # A person's own identity links are theirs whatever their account scope is.
    for role in ROLES if "/identity-links" not in url else set(ROLES) - {"person"}:
        response = ask(role, OTHER)
        assert response.status_code == outside if expected[role] < 300 else response.status_code in (403, 404), role
        assert ACCOUNT not in response.text, role
    refused = {role: ask(role).status_code for role, status in expected.items() if status >= 400}
    assert refused == {role: status for role, status in expected.items() if status >= 400}
    allowed = [role for role, status in expected.items() if status < 300]
    # A write changes state, so each allowed role gets its own fresh subject.
    for index, role in enumerate(allowed):
        if index and method == "POST" and "{link_id}" in endpoint:
            if not url.endswith("/revoke"):
                _act(url.split("/")[3], "REVOKED", "ann")
            method, url, body = scene(endpoint)
        assert ask(role).status_code == expected[role], role


@sqlite_only
def test_a_group_that_is_not_configured_matches_nobody(scene, api, monkeypatch):  # noqa: F811
    for name in (*_GROUPS, "AGENT_ADMIN_GROUP", "AUDITOR_GROUP", "GOVERNANCE_ANALYST_GROUP", "AGENT_REVIEWER_GROUP",
                 "CAMPAIGN_ADMIN_GROUP", "REVIEWER_GROUP"):
        monkeypatch.setenv(name, "")
    for who in (("ann", "", ACCOUNT), ("ann", "analysts", ACCOUNT)):
        assert api("GET", f"/governance/freshness?account_id={ACCOUNT}", who).status_code == 403
        assert api("GET", "/agents", who).json()["agents"] == []


@sqlite_only
def test_no_read_hints_at_a_withheld_path(world, scene, api):  # noqa: F811
    _scan(_role([_document(ADMIN)], account=OTHER, unique_id="AROA7"), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))
    seen = 0
    for endpoint in (key for key in TABLE if key.startswith("GET")):
        method, url, _ = scene(endpoint)
        for role in ROLES:
            response = api(method, url, (*ROLES[role], ACCOUNT))
            assert OTHER not in response.text, (endpoint, role)
            seen += response.status_code == 200
    assert seen > 20


@sqlite_only
def test_analysts_read_agents_only_while_the_feature_is_on(world, api, monkeypatch):  # noqa: F811
    analyst = (*ROLES["analyst"], ACCOUNT)
    assert len(api("GET", "/agents", analyst).json()["agents"]) == 1
    assert api("GET", f"/agents/{world['principal']}/activity", analyst).status_code == 200
    assert api("GET", "/me", analyst).json()["unified_governance"] is True
    monkeypatch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
    assert api("GET", "/agents", analyst).json()["agents"] == []
    assert api("GET", f"/agents/{world['principal']}", analyst).status_code == 403
    assert api("GET", "/me", analyst).json()["unified_governance"] is False
    owner = (*ROLES["owner"], ACCOUNT)
    hidden = api("GET", f"/agents/{world['principal']}/runtime-summary", owner)
    assert (hidden.status_code, hidden.json()) == (404, api("GET", "/no-such-route").json())


def test_agent_admins_see_what_is_declared_but_not_whether_it_resolved(world, api):  # noqa: F811
    def listed():
        [server] = api("GET", f"/governance/runtime-identities?account_id={ACCOUNT}",
                       (*ROLES["agent_admin"], ACCOUNT)).json()["servers"]
        assert (server["name"], server["urls"]) == ("files-mcp", ["https://files"])
        return server["declaration"]

    first = listed()
    assert {key: first[key] for key in ("target_type", "target_ref", "declared_by", "withheld", "server_moved")} == {
        "target_type": "IAM_ROLE", "target_ref": _arn(), "declared_by": "adam", "withheld": False, "server_moved": False}
    _declare(world["p"], _arn("no-such-role"))
    assert listed().keys() == first.keys() and "no-such-role" in listed()["target_ref"]  # nothing says it is unknown
    _declare(world["p"], _arn(account=OTHER))
    hidden = listed()
    assert (hidden["withheld"], hidden["target_type"], hidden["target_ref"], hidden["reason"]) == (True, None, None, None)


# --- agent owner summary (13.1) ---

def _summary(world, scopes=(ACCOUNT,)):  # noqa: F811
    with adapters.read_snapshot() as reader:
        return paths.owner_summary(reader, ACCOUNT, agents.load(reader.conn, ACCOUNT, world["principal"]), list(scopes))


def _exposure(world, **kwargs):  # noqa: F811
    [row] = _summary(world, **kwargs)
    return row["declared_identity_exposure"]


def test_a_condition_does_not_hide_high_severity_from_the_owner(world):  # noqa: F811
    condition = {"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}
    _scan(_role([_document({**ADMIN, **condition})]))
    assert _exposure(world) in ("HIGH", "CRITICAL")
    _scan(_role([_document({**READ, **condition})]))
    assert _exposure(world) == "UNKNOWN"  # below HIGH, only complete evidence gives a value


def test_owner_summary_returns_exactly_two_facts_per_server(world, api):  # noqa: F811
    url, owner = f"/agents/{world['principal']}/runtime-summary", (*ROLES["owner"], ACCOUNT)
    _scan(_role([_document(ADMIN)]))
    body = api("GET", url, owner).json()
    assert body == {"principal_id": world["principal"], "servers": [{
        "server": "files-mcp", "declared_runtime_identity": {"type": "IAM_ROLE", "declared": _arn()},
        "declared_identity_exposure": "CRITICAL"}]}
    api("GET", url, (*ROLES["person"], ACCOUNT))  # refused, so not a read
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT entity_type,entity_id,details FROM audit_logs WHERE action='agent_runtime_summary_read'")
        [(kind, ref, details)] = cur.fetchall()
    assert (kind, ref) == ("agent_principal", world["principal"])
    assert (json.loads(details) if isinstance(details, str) else details) == {"actor_sub": "alice"}


def test_owner_summary_never_understates_incomplete_evidence(world, monkeypatch):  # noqa: F811
    complete = _exposure(world)
    assert complete in ("LOW", "MEDIUM")
    _scan(_role([_document(READ), None]))  # one policy could not be read
    assert _exposure(world) == "UNKNOWN"
    _scan(_role([_document(READ), None, _document(ADMIN)]))  # a known worst case stands
    assert _exposure(world) == "CRITICAL"
    _scan(_role([_document(READ)]))
    assert _exposure(world) == complete
    with monkeypatch.context() as patch:
        patch.setattr(paths, "MAX_PATHS", 0)
        assert _exposure(world) == "UNKNOWN"
    _failed_scan()
    assert _exposure(world) == "UNKNOWN"  # stale, so no current path
    _scan(_role([_document(ADMIN)]))
    _failed_scan()
    assert _exposure(world) == "UNKNOWN"


def test_owner_summary_hides_an_identity_outside_the_owners_accounts(world):  # noqa: F811
    _scan(_role([_document(ADMIN)], account=OTHER, unique_id="AROA7"), account=OTHER)
    _declare(world["p"], _arn(account=OTHER))
    assert _summary(world) == [{
        "server": "files-mcp", "declared_runtime_identity": None, "declared_identity_exposure": "UNKNOWN"}]
    assert _exposure(world, scopes=(ACCOUNT, OTHER)) == "CRITICAL"
    _declare(world["p"], "vault-role", "NON_AWS")
    assert _summary(world) == [{
        "server": "files-mcp", "declared_runtime_identity": {"type": "NON_AWS", "declared": "vault-role"},
        "declared_identity_exposure": "UNKNOWN"}]


def test_a_disabled_owner_identity_is_described_without_judging_the_person():
    text = " ".join(findings.TYPES["OWNER_IDENTITY_DISABLED"]).lower()
    assert not any(word in text for word in ("inactive", "left", "not accountable", "terminated", "no longer"))
