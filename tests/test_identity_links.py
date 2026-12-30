"""UG2: Identity Center directory, declared identity links, human paths (T2) and role trust (E1_TRUST)."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

from common import config, evidence, repo, source_scanner, workspaces
from common.db import db
from common.governance import adapters, identity_links, paths
from lambdas.generate_reviews.handler import generate_campaign
from lambdas.identity_center_discovery import handler as identity_center
from lambdas.risk_evaluation.handler import evaluate_risk
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_governance_paths import (  # noqa: F401
    ADMIN, E1, READ, _arn, _declare, _document, _role, _scan, call, world)
from tests.test_migrations import postgres_schema  # noqa: F401

ISSUER = "https://login.example"
INSTANCE = "arn:aws:sso:::instance/ssoins-1"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1/ps-1"


class _Center:
    """Fake Identity Center: carol is assigned directly, dave and erin through group g-ops."""

    def __init__(self):
        self.assignments = {ACCOUNT: [("USER", "u-carol"), ("GROUP", "g-ops")]}
        self.members = {"g-ops": ["u-dave", "u-erin"]}
        self.users = {
            "u-carol": {"UserName": "carol", "UserStatus": "ENABLED",
                        "ExternalIds": [{"Issuer": "https://scim.example", "Id": "ext-1"}]},
            "u-dave": {"UserName": "dave", "UserStatus": "DISABLED"},
            "u-erin": {"UserName": "erin"},
        }
        self.directory_fails = False

    def list_instances(self, **_):
        return {"Instances": [{"InstanceArn": INSTANCE, "IdentityStoreId": "d-1"}]}

    def list_permission_sets_provisioned_to_account(self, **_):
        return {"PermissionSets": [PERMISSION_SET]}

    def describe_permission_set(self, **_):
        return {"PermissionSet": {"Name": "Reader"}}

    def get_inline_policy_for_permission_set(self, **_):
        return {"InlinePolicy": json.dumps(_document(READ))}

    def list_managed_policies_in_permission_set(self, **_):
        return {"AttachedManagedPolicies": []}

    def list_customer_managed_policy_references_in_permission_set(self, **_):
        return {"CustomerManagedPolicyReferences": []}

    def list_account_assignments(self, AccountId, NextToken=None, **_):
        found = [{"PrincipalType": kind, "PrincipalId": ref} for kind, ref in self.assignments.get(AccountId, [])]
        return {"AccountAssignments": found[1:]} if NextToken else {
            "AccountAssignments": found[:1], **({"NextToken": "2"} if len(found) > 1 else {})}

    def list_group_memberships(self, GroupId, **_):
        if self.directory_fails:
            raise RuntimeError("AccessDenied")
        return {"GroupMemberships": [{"MemberId": {"UserId": user}} for user in self.members[GroupId]]}

    def describe_user(self, UserId, **_):
        return self.users[UserId]

    def describe_group(self, GroupId, **_):
        return {"DisplayName": GroupId}


@pytest.fixture
def center(database, monkeypatch):  # noqa: F811
    fake = _Center()
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setattr(identity_center, "_clients", lambda: (fake, fake, fake))
    monkeypatch.setattr(config, "iam_source_mode", lambda: "AWS")
    return fake


def _collect(account=ACCOUNT, directory=True):
    event = {"account_id": account}
    assert identity_center.discover_identity_center(event, None)["status"] == "COMPLETE"
    evaluate_risk(None, None)
    return identity_center.discover_identity_center_directory(event, None) if directory else None


def _iam_user(name="carol", unique_id="AIDA1", account=ACCOUNT, documents=(READ,)):
    arn = _arn(name, account, "user")
    result = source_scanner.publish_source(account, evidence.IAM_USER_POLICY_SCOPE, iter([{
        "UserId": unique_id, "UserName": name, "Arn": arn, "CreateDate": datetime.now(timezone.utc),
        "PrincipalKind": "IAM_USER", "Policies": [
            {"GrantType": "DIRECT_INLINE", "PolicyArn": f"p{i}", "AttachmentId": f"p{i}", "PolicyName": f"p{i}",
             "Document": _document(statement)} for i, statement in enumerate(documents)]}]), covered=[], unassessed=[])
    assert result["status"] == "COMPLETE"
    evaluate_risk(None, None)
    return arn


def _link(target, target_type="IDC_USER", person="carol", account=ACCOUNT, confirm=True):
    with db.get_connection() as conn:
        link_id = identity_links.propose(conn, ISSUER, person, account, target_type, target, "ann", "HR record")
    return _act(link_id, "CONFIRMED", "bea") and link_id if confirm else link_id


def _act(link_id, event, actor):
    with db.get_connection() as conn:
        return identity_links.act(conn, link_id, event, actor, "Checked")


def _t2(person="carol", scopes=(ACCOUNT,)):
    with adapters.read_snapshot() as reader:
        return paths.human_authority(reader, ISSUER, person, list(scopes))


def _edges(result):
    return [([hop["edge_type"] for hop in path["hops"]], path["status"]) for path in result["paths"]]


def _last(result):
    [path] = result["paths"]
    return tuple(path["hops"][-1][key] for key in ("edge_type", "claim_status", "status_reason"))


# --- directory scope (6.2) ---

def test_directory_records_members_status_and_external_ids(center):
    result = _collect()
    assert (result["status"], result["principals_seen"], result["grants_seen"]) == ("COMPLETE", 3, 0)
    with db.get_connection() as conn:
        cur = conn.cursor()
        cur.execute("SELECT user_name,user_status,external_ids FROM identity_center_directory_users ORDER BY user_name")
        assert cur.fetchall() == [("carol", "ENABLED", '[["https://scim.example","ext-1"]]'),
                                  ("dave", "DISABLED", "[]"), ("erin", None, "[]")]  # missing is not "enabled"
        cur.execute("""SELECT u.user_name,m.group_principal_id FROM identity_center_directory_memberships m
            JOIN identity_center_directory_users u ON u.principal_id=m.user_principal_id ORDER BY u.user_name""")
        group = evidence.stable_id(INSTANCE, "GROUP", "g-ops")
        assert cur.fetchall() == [("dave", group), ("erin", group)]
        cur.execute("SELECT coverage FROM collection_receipts WHERE run_id=" + f"'{result['snapshot_id']}'")
        pinned = json.loads(cur.fetchone()[0])["directory_sha256"]
    rows = [{"principal_id": evidence.stable_id(INSTANCE, "USER", ref), "identity_store_id": "d-1", "user_id": ref,
             "user_name": user["UserName"], "user_status": user.get("UserStatus"),
             "external_ids": [[e["Issuer"], e["Id"]] for e in user.get("ExternalIds", [])],
             "groups": [] if ref == "u-carol" else [group]} for ref, user in center.users.items()]
    assert pinned == source_scanner._directory_sha256(sorted(rows, key=lambda row: row["principal_id"]))
    for table in ("identity_center_directory_users", "identity_center_directory_memberships"):
        for statement in (f"DELETE FROM {table}", f"UPDATE {table} SET snapshot_id=snapshot_id"):
            with pytest.raises(Exception, match="immutable"):
                with db.get_connection() as conn:
                    conn.cursor().execute(statement)


def test_directory_never_starts_or_blocks_a_campaign(center):
    first = _collect()
    center.directory_fails = True
    assert identity_center.discover_identity_center_directory({"account_id": ACCOUNT}, None)["status"] == "FAILED"
    with db.get_connection() as conn:
        assert repo.eligible_published_snapshot(conn, ACCOUNT, evidence.IDENTITY_CENTER_SCOPE)
        assert repo.published_snapshot(
            conn, ACCOUNT, evidence.IDENTITY_CENTER_DIRECTORY_SCOPE)[0] == first["snapshot_id"]
    center.directory_fails = False
    _collect()
    with db.get_connection() as conn:
        for listed in (repo.list_source_coverage(conn, ACCOUNT), workspaces.snapshot_candidates(conn, None)["snapshots"]):
            eligible = {item["source_scope"] for item in listed if item["eligible_for_campaign"]}
            assert eligible == {evidence.IDENTITY_CENTER_SCOPE}
    assert generate_campaign({"account_id": ACCOUNT, "source_scope": evidence.IDENTITY_CENTER_DIRECTORY_SCOPE},
                             None)["reason"] == "unsupported_source_scope"


# --- declared links (6.4) ---

def test_two_person_rule_and_state_changes(center):
    _collect()
    for actor, message in (("carol", "propose a link to yourself"), ("", "actor")):
        with pytest.raises(ValueError, match=message):
            with db.get_connection() as conn:
                identity_links.propose(conn, ISSUER, "carol", ACCOUNT, "IDC_USER", "u-carol", actor, "x")
    link = _link("u-carol", confirm=False)

    def refused(event, actor, message):
        with pytest.raises(ValueError, match=message):
            _act(link, event, actor)

    refused("CONFIRMED", "ann", "proposer cannot confirm")
    refused("CONFIRMED", "carol", "to yourself")
    refused("RESOLVED", "bea", "no open dispute")
    with pytest.raises(ValueError, match="already has an open link"):
        _link("u-carol")
    assert _act(link, "DISPUTED", "carol")["state"] == "DISPUTED"
    refused("CONFIRMED", "bea", "DISPUTED")
    refused("DISPUTED", "bea", "already DISPUTED")
    refused("RESOLVED", "carol", "resolve a dispute about it")
    assert _act(link, "RESOLVED", "ann")["state"] == "PROPOSED"
    assert _act(link, "CONFIRMED", "bea")["state"] == "CONFIRMED"
    refused("CONFIRMED", "cid", "only|Only")
    assert _act(link, "DISPUTED", "bea")["state"] == "DISPUTED"
    refused("RESOLVED", "bea", "raised the dispute")
    assert _act(link, "RESOLVED", "ann")["state"] == "CONFIRMED"
    with pytest.raises(ValueError, match="linked to another person"):
        _link("u-carol", person="mallory")
    refused("REVOKED", "carol", "dispute it")
    assert _act(link, "REVOKED", "ann")["state"] == "REVOKED"
    for event in ("CONFIRMED", "DISPUTED", "REVOKED"):
        refused(event, "dan", "REVOKED")
    assert _link("u-carol") != link
    proposed = _link("u-erin", person="erin", confirm=False)
    assert _act(proposed, "REVOKED", "erin")["state"] == "REVOKED"  # one that nobody confirmed can be withdrawn
    for statement in ("UPDATE governance_identity_links SET human_sub='x'", "DELETE FROM governance_identity_link_events",
                      "UPDATE governance_identity_link_events SET event='REVOKED'"):
        with pytest.raises(Exception, match="immutable"):
            with db.get_connection() as conn:
                conn.cursor().execute(statement)


def test_only_an_exact_published_user_can_be_linked(center):
    _collect()
    arn = _iam_user()
    for target_type, target, account in (
            ("IDC_USER", "carol", ACCOUNT), ("IDC_USER", "carol@example.com", ACCOUNT), ("IDC_USER", "ext-1", ACCOUNT),
            ("IDC_USER", "u-carol", OTHER), ("IAM_USER", arn, OTHER), ("IAM_USER", "carol", ACCOUNT),
            ("IAM_USER", _arn("absent", kind="user"), ACCOUNT), ("IAM_USER", _arn("carol"), ACCOUNT)):
        with pytest.raises(ValueError, match="not in this account"):
            _link(target, target_type, account=account)


def test_concurrent_confirmations_link_one_person(center):
    if db._is_sqlite_now():
        pytest.skip("Postgres concurrency")
    _collect()
    links = [_link("u-carol", person=person, confirm=False) for person in ("carol", "mallory")]
    barrier = threading.Barrier(2)

    def confirm(link):
        barrier.wait()
        try:
            return _act(link, "CONFIRMED", "bea")["state"]
        except ValueError:
            return "refused"
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(confirm, links)) == ["CONFIRMED", "refused"]


# --- human paths (T2) ---

def test_each_human_form_resolves_to_a_statement(center):
    _collect()
    _link("u-carol")
    _link(_iam_user(), "IAM_USER")
    _link("u-dave", person="dave")
    result = _t2()
    assert sorted(_edges(result)) == [
        (["SAME_PERSON", "IAM_GRANT", "STATEMENT_MATCH"], "CURRENT"),
        (["SAME_PERSON", "IDC_ASSIGNMENT", "STATEMENT_MATCH"], "CURRENT")]
    assert result["path_kind"] == "STANDING_AUTHORITY" and "standing_authority" not in result
    same_person = result["paths"][0]["hops"][0]
    assert (same_person["provenance"], same_person["source"]["confirmation"]) == ("DECLARED", "TWO_PEOPLE")
    assert same_person["evidence"] == {"proposed_by": "ann", "confirmed_by": "bea"}
    [path] = _t2("dave")["paths"]
    assert [hop["edge_type"] for hop in path["hops"]] == [
        "SAME_PERSON", "MEMBER_OF", "IDC_ASSIGNMENT", "STATEMENT_MATCH"]
    assert path["status"] == "CURRENT" and path["hops"][1]["to"]["label"] == "g-ops"
    assert path["hops"][3]["evidence"]["statement"] == READ


def test_link_state_decides_the_first_hop(center):
    _collect()
    link = _link("u-carol", confirm=False)
    assert _last(_t2()) == ("SAME_PERSON", "UNKNOWN", "no_link_in_scope")  # unconfirmed: no edge
    _act(link, "CONFIRMED", "bea")
    _act(link, "DISPUTED", "carol")
    [gap] = _t2()["paths"][0]["non_current_hops"]
    assert (gap["edge_type"], gap["claim_status"], gap["status_reason"]) == ("SAME_PERSON", "DISPUTED", "link_disputed")
    _act(link, "REVOKED", "ann")
    assert _last(_t2()) == ("SAME_PERSON", "UNKNOWN", "no_link_in_scope")


def test_group_access_follows_the_directory(center):
    _collect()
    _link("u-dave", person="dave")
    center.directory_fails = True
    identity_center.discover_identity_center_directory({"account_id": ACCOUNT}, None)
    [gap] = _t2("dave")["paths"][0]["non_current_hops"]  # a failed scan withdraws nothing
    assert (gap["edge_type"], gap["claim_status"], gap["status_reason"]) == (
        "MEMBER_OF", "STALE", "newer_attempt_unpublished")
    center.directory_fails, center.members = False, {"g-ops": ["u-erin"]}
    _collect()
    assert _last(_t2("dave")) == ("IDC_ASSIGNMENT", "UNKNOWN", "no_assignment_in_scope")


def test_group_assignment_without_a_directory_is_unknown(center):
    _collect(directory=False)
    # A link needs a directory row, so take it from another account that has published one.
    center.assignments[OTHER] = [("USER", "u-dave")]
    _collect(OTHER)
    _link("u-dave", person="dave", account=OTHER)
    assert _last(_t2("dave")) == ("MEMBER_OF", "UNKNOWN", "no_directory_evidence")


def test_iam_user_whose_policies_were_removed_is_unknown(center):
    _link(_iam_user(), "IAM_USER")
    _iam_user(documents=())
    assert _last(_t2()) == ("IAM_GRANT", "UNKNOWN", "no_pinned_observation")


def test_human_paths_never_hint_at_another_account(center):
    _iam_user(account=OTHER)
    unlinked = _t2()
    _link(_arn("carol", OTHER, "user"), "IAM_USER", account=OTHER)
    assert {**_t2(), "evaluated_at": ""} == {**unlinked, "evaluated_at": ""}
    assert len(_edges(_t2(scopes=(OTHER,)))) == 1
    center.assignments = {ACCOUNT: [("USER", "u-dave")], OTHER: [("USER", "u-carol")]}
    _collect()
    _collect(OTHER)
    _link("u-carol", account=OTHER)
    assert _last(_t2()) == ("IDC_ASSIGNMENT", "UNKNOWN", "no_assignment_in_scope")
    assert OTHER not in json.dumps(_t2())


# --- role trust (8.3) ---

def _trust(principal=None, **extra):
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", **extra}
    return _document({**statement, "Principal": principal} if principal else statement)


ROOT = f"arn:aws:iam::{ACCOUNT}:root"
DENY = {"Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::333333333333:root"}, "Action": "sts:AssumeRole"}


@pytest.mark.parametrize("document,target,may_assume,expected", [
    (_trust({"AWS": _arn()}), ACCOUNT, False, "DEFINITE"),
    (_trust({"AWS": ["arn:aws:iam::333333333333:root", _arn()]}), ACCOUNT, False, "DEFINITE"),
    (_trust({"AWS": "AROA1"}), ACCOUNT, False, "DEFINITE"),
    (_trust({"AWS": _arn()}), OTHER, False, "POSSIBLE"),
    (_trust({"AWS": _arn()}), OTHER, True, "DEFINITE"),
    (_trust({"AWS": ROOT}), ACCOUNT, False, "POSSIBLE"),
    (_trust({"AWS": ROOT}), ACCOUNT, True, "DEFINITE"),
    (_trust({"AWS": ACCOUNT}), OTHER, True, "DEFINITE"),
    (_trust("*"), ACCOUNT, True, "POSSIBLE"),
    (_trust({"AWS": "*"}), ACCOUNT, True, "POSSIBLE"),
    (_trust({"AWS": _arn()}, Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}), ACCOUNT, True, "POSSIBLE"),
    (_trust(NotPrincipal={"AWS": "arn:aws:iam::333333333333:root"}), ACCOUNT, True, "POSSIBLE"),
    (_document(_trust({"AWS": _arn()})["Statement"][0], DENY), ACCOUNT, True, "POSSIBLE"),
    (_trust({"AWS": f"arn:aws:sts::{ACCOUNT}:assumed-role/mcp-files/job-7"}), ACCOUNT, True, "POSSIBLE"),
    (_trust({"Service": "ec2.amazonaws.com"}), ACCOUNT, True, None),
    (_trust({"Federated": "arn:aws:iam::111111111111:saml-provider/x"}), ACCOUNT, True, None),
    (_trust({"AWS": _arn("mcp-files-2")}), ACCOUNT, True, None),
    (_trust({"AWS": "arn:aws:iam::333333333333:root"}), ACCOUNT, True, None),
    (_trust({"AWS": _arn()}, Action="sts:TagSession"), ACCOUNT, True, None),
])
def test_role_trust_interpretation(document, target, may_assume, expected):
    caller = {"type": "IAM_ROLE", "ref": f"{ACCOUNT}:AROA1", "label": _arn()}
    assert adapters.trust_interpretation(document, caller, target, may_assume) == expected


def _trusting(name, unique_id, trust, account=ACCOUNT):
    role = _role([_document(ADMIN)], name=name, unique_id=unique_id, account=account)
    role["Policies"][-1]["Document"] = trust
    return role


def _e1_trust(w, scopes=(ACCOUNT,)):
    with adapters.read_snapshot() as reader:
        return paths.agent_exposure(reader, ACCOUNT, w["principal"], list(scopes), trust=True)


def test_agent_path_through_a_trusting_role(world):  # noqa: F811
    _scan(_role([_document(READ)]))
    assert _e1_trust(world)["paths"] == []
    _scan(_role([_document(READ)]), _trusting("deploy", "AROA9", _trust({"AWS": _arn()})),
          _trusting("batch", "AROA8", _trust({"Service": "ec2.amazonaws.com"})))
    result = _e1_trust(world)
    [path] = result["paths"]
    assert [hop["edge_type"] for hop in path["hops"]] == [*E1[:4], "ROLE_TRUST", *E1[4:]]
    assert (path["status"], path["path_kind"], result["template"]) == ("CURRENT", "DECLARED_EXPOSURE", "E1_TRUST")
    assert path["hops"][4]["to"]["label"] == _arn("deploy") and path["hops"][6]["evidence"]["statement"] == ADMIN
    assert result["standing_authority"]["status"] == "NOT_AVAILABLE"
    assert "STANDING_AUTHORITY" not in json.dumps(result)


def test_cross_account_trust_needs_both_sides_and_both_scopes(world):  # noqa: F811
    _scan(_trusting("deploy", "AROA9", _trust({"AWS": _arn()}), OTHER), account=OTHER)
    both = (ACCOUNT, OTHER)
    assert _e1_trust(world)["paths"] == []
    assert OTHER not in json.dumps(_e1_trust(world))
    [path] = _e1_trust(world, both)["paths"]
    assert [(gap["edge_type"], gap["interpretation"]) for gap in path["non_current_hops"]] == [("ROLE_TRUST", "POSSIBLE")]
    assume = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": _arn("deploy", OTHER)}
    _scan(_role([_document(assume)]))
    assert _e1_trust(world, both)["paths"][0]["status"] == "CURRENT"
    _scan(_role([_document({**assume, "Condition": {"Bool": {"aws:SecureTransport": "true"}}})]))
    assert _e1_trust(world, both)["paths"][0]["status"] == "NOT_CURRENT"


# --- API (13, 14) ---

def test_link_api_roles_scope_and_self_service(center, call):  # noqa: F811
    _collect()
    ann, bea = ("ann", "analysts", ACCOUNT), ("bea", "analysts", ACCOUNT)
    outsider, auditor, carol = ("eve", "analysts", OTHER), ("aud", "auditors", ACCOUNT), ("carol", "staff", ACCOUNT)
    url, reason = "/governance/identity-links", {"reason": "HR record"}
    body = {"human_sub": "carol", "account_id": ACCOUNT, "target_type": "IDC_USER", "target": "u-carol", **reason}
    for who in (outsider, auditor, carol, ("adam", "agent-admins", ACCOUNT)):
        assert call("POST", url, who, json=body).status_code == 403
    assert call("POST", url, ann, json={**body, "target": "carol@example.com"}).status_code == 409
    created = call("POST", url, ann, json=body)
    assert created.status_code == 201 and created.json()["state"] == "PROPOSED"
    link = f"{url}/{created.json()['link_id']}"

    def listed(who):
        return [item["state"] for item in call("GET", url, who).json()["links"]]
    assert listed(auditor) == listed(carol) == ["PROPOSED"]
    assert listed(outsider) == listed(("zed", "staff", ACCOUNT)) == []
    for action in ("confirm", "resolve", "revoke", "dispute"):
        hidden = call("POST", f"{link}/{action}", outsider, json=reason)
        missing = call("POST", f"{url}/none/{action}", ann, json=reason)
        assert hidden.status_code == missing.status_code == 404
        assert hidden.json()["error"]["message"] == missing.json()["error"]["message"]
        assert call("POST", f"{link}/{action}", auditor, json=reason).status_code == 403
        assert call("POST", f"{link}/{action}", ("zed", "staff", ACCOUNT), json=reason).status_code == 404
    assert call("POST", f"{link}/confirm", carol, json=reason).status_code == 403
    assert call("POST", f"{link}/confirm", ("carol", "analysts", ACCOUNT), json=reason).status_code == 409
    assert call("POST", f"{link}/confirm", ann, json=reason).status_code == 409
    assert call("POST", f"{link}/confirm", bea, json=reason).json()["state"] == "CONFIRMED"
    paths_url = "/governance/paths?template=T2&subject=carol"
    assert call("GET", paths_url, auditor).json()["paths"][0]["status"] == "CURRENT"
    assert call("GET", paths_url, carol).status_code == 403
    assert "u-carol" not in call("GET", paths_url, outsider).text
    assert call("POST", f"{link}/dispute", carol, json=reason).json()["state"] == "DISPUTED"
    assert call("POST", f"{link}/revoke", carol, json={"reason": " "}).status_code == 409
    refused = call("POST", f"{link}/revoke", carol, json=reason)  # it stops carol reviewing carol's own access
    assert (refused.status_code, "dispute it" in refused.text) == (409, True)
    assert call("POST", f"{link}/revoke", bea, json=reason).json()["state"] == "REVOKED"
    assert call("GET", url + "?limit=1", ann).json()["next_offset"] is None


@pytest.mark.parametrize("scope,target_type,target,reviewed", [
    (evidence.IAM_USER_POLICY_SCOPE, "IAM_USER", _arn("carol", kind="user"), "%/carol"),
    (evidence.IDENTITY_CENTER_SCOPE, "IDC_USER", "u-carol", "%/u-carol"),
    (evidence.IDENTITY_CENTER_SCOPE, "IDC_USER", "u-dave", "%/g-ops"),  # through a group
])
def test_reviewer_cannot_decide_their_own_access(  # noqa: F811
        center, call, monkeypatch, scope, target_type, target, reviewed):
    monkeypatch.setenv("REVIEWER_GROUP", "reviewers")
    _iam_user()
    _collect()
    campaign = generate_campaign({"account_id": ACCOUNT, "source_scope": scope}, None)["campaign_id"]
    with db.get_connection() as conn:
        for reviewer in ("carol", "rita"):
            repo.assign_campaign_reviewer(conn, campaign, reviewer, "admin")
        cur = conn.cursor()
        db.execute(cur, """SELECT r.review_id FROM access_reviews r JOIN grant_paths g ON g.grant_id=r.grant_id
            WHERE r.campaign_id=? AND g.principal_arn LIKE ?""", (campaign, reviewed))
        review = cur.fetchone()[0]
    carol, rita = (("carol", "reviewers", ACCOUNT), ("rita", "reviewers", ACCOUNT))

    def reason(who):
        return call("GET", f"/reviews/{review}", who).json()["can_decide_reason"]

    link = _link(target, target_type, confirm=False)
    assert reason(carol) is None  # a proposed link proves nothing yet
    _act(link, "CONFIRMED", "bea")
    _act(link, "DISPUTED", "carol")  # disputing it yourself does not lift the block
    assert (reason(carol), reason(rita)) == ("OWN_ACCESS", None)
    with pytest.raises(ValueError, match="dispute it"):
        _act(link, "REVOKED", "carol")  # nor does revoking it, which takes someone else
    with monkeypatch.context() as patch:  # with the feature off nobody could correct a link, so links do not count
        patch.setenv("ENABLE_UNIFIED_GOVERNANCE", "false")
        assert reason(carol) is None
    body = {"decision": "APPROVED", "comment": "Mine"}
    refused = call("POST", f"/reviews/{review}/decision", carol, json=body)
    assert (refused.status_code, "own access" in refused.text) == (403, True)
    assert call("POST", f"/reviews/{review}/decision", rita, json=body).status_code == 200
