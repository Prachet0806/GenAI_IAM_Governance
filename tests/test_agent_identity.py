"""M4 agent identity: principals, accepted ownership, inventory-checked effectiveness."""

import pytest

from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.db import db
from tests.test_ai_assets import ACCOUNT, OTHER, database  # noqa: F401
from tests.test_migrations import postgres_schema  # noqa: F401


def _inventory(conn, when, owners=("alice",), with_agent=True):
    """The platform source's complete report at `when`; returns the agent's asset id."""
    cur = conn.cursor()
    db.execute(cur, "SELECT source_id FROM ai_asset_sources WHERE account_id=? AND name='platform'", (ACCOUNT,))
    row = cur.fetchone()
    source = row[0] if row else inventory.register_source(conn, ACCOUNT, "MANUAL", "platform", "admin")
    assets = [{"kind": "MODEL", "external_id": "gpt", "name": "GPT", "version": "1"}]
    if with_agent:
        assets.append({"kind": "AGENT", "external_id": "ops-agent", "name": "Ops",
                       "owners": [{"type": "USER", "ref": ref} for ref in owners]})
    inventory.record_observation(conn, ACCOUNT, source, when, assets, [])
    return next((a["asset_id"] for a in inventory.current_assets(conn, ACCOUNT) if a["kind"] == "AGENT"), None)


def test_ownership_must_be_accepted_and_transfers_need_the_new_owner(database):
    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z")
        with pytest.raises(ValueError, match="not a USER owner"):
            agents.register(conn, ACCOUNT, agent, "mallory", "adam")
        with pytest.raises(ValueError, match="not in the current inventory"):
            agents.register(conn, ACCOUNT, "missing", "alice", "adam")
        principal = agents.register(conn, ACCOUNT, agent, "alice", "adam", "Onboarding")
        assert principal.startswith("agt_")
        assert agents.check_effective(conn, ACCOUNT, principal) == {
            "effective": False, "problems": ["Agent principal is PENDING"]}
        with pytest.raises(ValueError, match="already has a principal"):
            agents.register(conn, ACCOUNT, agent, "alice", "adam")
        with pytest.raises(ValueError, match="waiting for you"):
            agents.accept_ownership(conn, ACCOUNT, principal, "adam")
        agents.accept_ownership(conn, ACCOUNT, principal, "alice")
        assert agents.check_effective(conn, ACCOUNT, principal)["effective"] is True

        with pytest.raises(ValueError, match="not a USER owner"):
            agents.propose_owner(conn, ACCOUNT, principal, "frank", "adam", "Team move")
        _inventory(conn, "2026-12-02T00:00:00Z", owners=("alice", "frank"))
        agents.propose_owner(conn, ACCOUNT, principal, "frank", "adam", "Team move")
        assert agents.load(conn, ACCOUNT, principal)["owner_sub"] == "alice"  # until frank accepts
        agents.accept_ownership(conn, ACCOUNT, principal, "frank")
        loaded = agents.load(conn, ACCOUNT, principal)
        assert (loaded["owner_sub"], loaded["pending_owner_sub"], loaded["status"]) == ("frank", None, "ACTIVE")

        agents.suspend(conn, ACCOUNT, principal, "adam", "Incident 7")
        assert agents.check_effective(conn, ACCOUNT, principal)["effective"] is False
        with pytest.raises(ValueError):
            agents.suspend(conn, ACCOUNT, principal, "adam", "Again")
        agents.reactivate(conn, ACCOUNT, principal, "adam", "Resolved")
        agents.decommission(conn, ACCOUNT, principal, "adam", "Retired")
        with pytest.raises(ValueError):
            agents.reactivate(conn, ACCOUNT, principal, "adam", "Undo")
        assert [(e["event"], e["actor_sub"], e["owner_sub"]) for e in agents.history(conn, ACCOUNT, principal)] == [
            ("REGISTERED", "adam", "alice"), ("OWNER_ACCEPTED", "alice", "alice"),
            ("OWNER_PROPOSED", "adam", "frank"), ("OWNER_ACCEPTED", "frank", "frank"),
            ("SUSPENDED", "adam", None), ("REACTIVATED", "adam", None), ("DECOMMISSIONED", "adam", None)]
        again = agents.register(conn, ACCOUNT, agent, "frank", "adam")
        assert again != principal  # principal ids are never reused


def test_whoever_proposed_an_owner_cannot_accept_it(database):
    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z", owners=("alice", "adam"))
        principal = agents.register(conn, ACCOUNT, agent, "adam", "adam")
        with pytest.raises(ValueError, match="cannot accept"):
            agents.accept_ownership(conn, ACCOUNT, principal, "adam")
        agents.propose_owner(conn, ACCOUNT, principal, "alice", "adam", "Proper owner")
        agents.accept_ownership(conn, ACCOUNT, principal, "alice")
        agents.propose_owner(conn, ACCOUNT, principal, "adam", "bea", "Handover")
        agents.accept_ownership(conn, ACCOUNT, principal, "adam")  # proposed by someone else
        assert agents.load(conn, ACCOUNT, principal)["owner_sub"] == "adam"


def test_inventory_changes_stop_an_active_principal_without_writes(database):
    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z")
        principal = agents.register(conn, ACCOUNT, agent, "alice", "adam")
        agents.accept_ownership(conn, ACCOUNT, principal, "alice")
        _inventory(conn, "2026-12-02T00:00:00Z", owners=("frank",))
        assert agents.check_effective(conn, ACCOUNT, principal)["problems"] == [
            "Owner is no longer a USER owner of this agent in the inventory"]
        _inventory(conn, "2026-12-03T00:00:00Z", with_agent=False)
        assert agents.check_effective(conn, ACCOUNT, principal)["problems"] == [
            "Agent is not in the current inventory"]
        assert agents.load(conn, ACCOUNT, principal)["status"] == "ACTIVE"


def test_principals_are_retained_final_and_account_isolated(database):
    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z")
        principal = agents.register(conn, ACCOUNT, agent, "alice", "adam")
        agents.decommission(conn, ACCOUNT, principal, "adam", "Never used")
    for statement in ("UPDATE agent_principals SET status='ACTIVE'",
                      "UPDATE agent_principals SET agent_asset_id='other'",
                      "DELETE FROM agent_principals",
                      "UPDATE agent_principal_events SET actor_sub='x'",
                      "DELETE FROM agent_principal_events"):
        with pytest.raises(Exception):
            with db.get_connection() as conn:
                db.execute(conn.cursor(), statement)
    with db.get_connection() as conn:
        live = agents.register(conn, ACCOUNT, agent, "alice", "adam")
    with pytest.raises(Exception):  # one live principal per agent, even past the registry check
        with db.get_connection() as conn:
            db.execute(conn.cursor(), """INSERT INTO agent_principals
                (principal_id,account_id,agent_asset_id,status,pending_owner_sub,registered_by,
                 registered_at,updated_at) VALUES ('agt_dup',?,?,'PENDING','alice','x','t','t')""",
                (ACCOUNT, agent))
    with pytest.raises(Exception):  # identity columns of a live principal never change
        with db.get_connection() as conn:
            db.execute(conn.cursor(), "UPDATE agent_principals SET agent_asset_id='other' WHERE principal_id=?",
                       (live,))
    with db.get_connection() as conn:
        db.execute(conn.cursor(), "UPDATE agent_principals SET updated_at='later' WHERE principal_id=?", (live,))
        assert agents.load(conn, OTHER, live) is None
        assert agents.history(conn, OTHER, live) == []
        assert agents.list_principals(conn, [OTHER]) == []
        with pytest.raises(ValueError):
            agents.accept_ownership(conn, OTHER, live, "alice")


def test_racing_registrations_create_one_principal(database):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z")
    barrier = Barrier(2)

    def register(admin):
        barrier.wait()
        try:
            with db.get_connection() as conn:
                return agents.register(conn, ACCOUNT, agent, "alice", admin)
        except Exception as exc:  # the loser fails on the unique index, row lock or busy database
            return type(exc).__name__

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(register, ["adam", "bea"]))
    assert sum(o.startswith("agt_") for o in outcomes) == 1, outcomes
    with db.get_connection() as conn:
        assert len(agents.list_principals(conn, None, account_id=ACCOUNT)) == 1


def test_api_roles_ownership_and_scope(database, monkeypatch):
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

    def call(method, path, who, body=None):
        return client.request(method, path, json=body, headers={"Authorization": f"Bearer {who}"})

    admin, auditor = f"adam|agent-admins|{ACCOUNT}", f"ann|auditors|{ACCOUNT}"
    owner, stranger = f"alice|staff|{ACCOUNT}", f"zed|staff|{ACCOUNT}"
    outsider = f"eve|agent-admins|{OTHER}"
    with db.get_connection() as conn:
        agent = _inventory(conn, "2026-12-01T00:00:00Z")

    body = {"account_id": ACCOUNT, "agent_asset_id": agent, "owner_sub": "alice"}
    assert call("POST", "/agents", auditor, body).status_code == 403
    assert call("POST", "/agents", outsider, body).status_code == 403
    created = call("POST", "/agents", admin, body)
    assert created.status_code == 201
    pid = created.json()["principal_id"]
    assert call("POST", "/agents", admin, body).status_code == 409

    assert call("GET", f"/agents/{pid}", stranger).status_code == 403
    assert call("GET", f"/agents/{pid}", outsider).status_code == 403
    assert [a["principal_id"] for a in call("GET", "/agents", owner).json()["agents"]] == [pid]
    assert call("GET", "/me", owner).json()["agent_ownerships"] == 1  # proposed, not yet accepted
    assert call("GET", "/me", stranger).json()["agent_ownerships"] == 0
    assert call("GET", "/me", f"alice|staff|{OTHER}").json()["agent_ownerships"] == 0  # outside scope
    assert call("GET", "/agents", stranger).json()["agents"] == []
    assert call("POST", f"/agents/{pid}/accept-ownership", admin).status_code == 409
    accepted = call("POST", f"/agents/{pid}/accept-ownership", owner)
    assert accepted.json()["status"] == "ACTIVE"

    assert call("POST", f"/agents/{pid}/suspend", owner, {"reason": "x"}).status_code == 403
    assert call("POST", f"/agents/{pid}/suspend", admin, {"reason": " "}).status_code == 422
    assert call("POST", f"/agents/{pid}/suspend", admin, {"reason": "Incident"}).json()["status"] == "SUSPENDED"
    assert call("POST", f"/agents/{pid}/owner", admin, {"owner_sub": "frank", "reason": "Move"}).status_code == 409
    detail = call("GET", f"/agents/{pid}", auditor).json()
    assert detail["owner_sub"] == "alice" and detail["effective"]["effective"] is False
    assert [e["event"] for e in detail["history"]] == ["REGISTERED", "OWNER_ACCEPTED", "SUSPENDED"]
    assert call("GET", "/agents", outsider).json()["agents"] == []
    assert call("GET", "/me", admin).json()["permissions"] == ["agents:manage", "agents:read", "ai_assets:read"]


def test_tenure_of_a_delegation_older_than_tenure_tracking():
    grant = {"granted_by": "alice", "granted_at": "2026-12-02T00:00:00.000000+00:00", "owner_event_seq": None}
    alice = {"owner_sub": "alice"}
    first = (2, "alice", "2026-12-01T00:00:00.000000+00:00")
    frank = (4, "frank", "2026-12-03T00:00:00.000000+00:00")
    assert delegations.same_tenure(grant, alice, [first])
    assert delegations.same_tenure(grant, alice, [(1, "frank", "2026-11-01T00:00:00.000000+00:00"), first])
    assert not delegations.same_tenure(grant, alice, [first, frank])  # left and came back since the grant
    assert not delegations.same_tenure(grant, {"owner_sub": "frank"}, [first, frank])
    tracked = {**grant, "owner_event_seq": 2}
    assert delegations.same_tenure(tracked, alice, [first])
    assert not delegations.same_tenure(tracked, alice, [first, (6, "alice", first[2])])
    assert not delegations.same_tenure(tracked, alice, [])
