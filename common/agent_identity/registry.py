"""Agent principals: PENDING -> (owner accepts) ACTIVE <-> SUSPENDED -> DECOMMISSIONED.

A principal is the identity of one inventory agent in one account. It holds no permissions:
an agent never inherits its owner's access, and gets tool access only through delegation
(M5) under a published Blueprint. Ownership needs the proposed owner to accept while
authenticated, and the admin who proposed an owner cannot accept for them. A principal is
*effective* only while ACTIVE, its agent is in the current inventory, and its owner is still
listed there as a USER owner, so an inventory change stops it without any write.
"""

import uuid
from datetime import datetime, timezone

from common.ai_assets import registry as inventory
from common.db import db
from common.workspaces import _scope_filter

_FIELDS = ("principal_id", "account_id", "agent_asset_id", "status", "owner_sub",
           "pending_owner_sub", "registered_by", "registered_at", "updated_at")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _event(cur, account_id, principal_id, event, actor_sub, owner_sub=None, reason=None):
    db.execute(cur, """INSERT INTO agent_principal_events
        (event_id,principal_id,account_id,seq,event,actor_sub,owner_sub,reason,recorded_at)
        VALUES (?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM agent_principal_events WHERE principal_id=?),
        ?,?,?,?,?)""",
        (str(uuid.uuid4()), principal_id, account_id, principal_id, event, actor_sub, owner_sub,
         reason, _now()))


def inventory_agents(conn, account_id: str, agent_asset_id: str | None = None) -> dict[str, dict]:
    """One agent, or every agent with a principal, as the current inventory reports it, with its USER owners."""
    which, params = ("=?", (account_id, agent_asset_id)) if agent_asset_id is not None else (
        "IN (SELECT agent_asset_id FROM agent_principals WHERE account_id=?)", (account_id, account_id))
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.asset_id,a.kind FROM ai_assets a {inventory.CURRENT.format(t='a')}
        AND a.asset_id {which}""", params)
    kinds, owners = {}, {}
    for asset_id, kind in cur.fetchall():
        kinds.setdefault(asset_id, set()).add(kind)
    db.execute(cur, f"""SELECT w.asset_id,w.owner_ref FROM ai_asset_owners w {inventory.CURRENT.format(t='w')}
        AND w.asset_id {which} AND w.owner_type='USER'""", params)
    for asset_id, owner in cur.fetchall():
        owners.setdefault(asset_id, set()).add(owner)
    return {asset_id: {"asset_id": asset_id, "user_owners": sorted(owners.get(asset_id, ()))}
            for asset_id, found in kinds.items() if found == {"AGENT"}}


def inventory_agent(conn, account_id: str, agent_asset_id: str) -> dict | None:
    return inventory_agents(conn, account_id, agent_asset_id).get(agent_asset_id)


def _require_inventory_owner(conn, account_id, agent_asset_id, owner_sub):
    agent = inventory_agent(conn, account_id, agent_asset_id)
    if agent is None:
        raise ValueError("Agent is not in the current inventory")
    if owner_sub not in agent["user_owners"]:
        raise ValueError("Owner is not a USER owner of this agent in the current inventory")


def register(conn, account_id: str, agent_asset_id: str, owner_sub: str, actor_sub: str,
             reason: str | None = None) -> str:
    if not owner_sub or not actor_sub:
        raise ValueError("Owner and registering actor are required")
    _require_inventory_owner(conn, account_id, agent_asset_id, owner_sub)
    cur = conn.cursor()
    db.execute(cur, """SELECT 1 FROM agent_principals WHERE account_id=? AND agent_asset_id=?
        AND status<>'DECOMMISSIONED'""", (account_id, agent_asset_id))
    if cur.fetchone():
        raise ValueError("This agent already has a principal")
    principal_id = "agt_" + uuid.uuid4().hex
    now = _now()
    db.execute(cur, """INSERT INTO agent_principals
        (principal_id,account_id,agent_asset_id,status,owner_sub,pending_owner_sub,
         registered_by,registered_at,updated_at) VALUES (?,?,?,'PENDING',NULL,?,?,?,?)""",
        (principal_id, account_id, agent_asset_id, owner_sub, actor_sub, now, now))
    _event(cur, account_id, principal_id, "REGISTERED", actor_sub, owner_sub, reason)
    return principal_id


def load(conn, account_id: str, principal_id: str) -> dict | None:
    cur = conn.cursor()
    db.execute(cur, f"SELECT {','.join(_FIELDS)} FROM agent_principals WHERE principal_id=? AND account_id=?",
               (principal_id, account_id))
    row = cur.fetchone()
    return dict(zip(_FIELDS, row)) if row else None


def _update(conn, account_id, principal_id, from_statuses, sets: dict, event, actor_sub, owner_sub, reason):
    cur = conn.cursor()
    marks = ",".join("?" * len(from_statuses))
    assignments = ",".join(f"{column}=?" for column in sets)
    db.execute(cur, f"""UPDATE agent_principals SET {assignments},updated_at=?
        WHERE principal_id=? AND account_id=? AND status IN ({marks})""",
        (*sets.values(), _now(), principal_id, account_id, *sorted(from_statuses)))
    if cur.rowcount != 1:
        raise ValueError(f"Agent principal is not {' or '.join(sorted(from_statuses))}")
    _event(cur, account_id, principal_id, event, actor_sub, owner_sub, reason)


def propose_owner(conn, account_id: str, principal_id: str, owner_sub: str, actor_sub: str, reason: str):
    """Start an ownership transfer; the current owner stays accountable until it is accepted."""
    if not reason:
        raise ValueError("An ownership change needs a reason")
    principal = load(conn, account_id, principal_id)
    if principal is None:
        raise ValueError("Agent principal not found")
    if owner_sub == principal["owner_sub"]:
        raise ValueError("This person already owns the agent")
    _require_inventory_owner(conn, account_id, principal["agent_asset_id"], owner_sub)
    _update(conn, account_id, principal_id, {"PENDING", "ACTIVE", "SUSPENDED"},
            {"pending_owner_sub": owner_sub}, "OWNER_PROPOSED", actor_sub, owner_sub, reason)


def accept_ownership(conn, account_id: str, principal_id: str, actor_sub: str):
    """The proposed owner accepts while authenticated; a first acceptance activates the agent."""
    principal = load(conn, account_id, principal_id)
    if principal is None or principal["pending_owner_sub"] != actor_sub:
        raise ValueError("No ownership of this agent is waiting for you")
    cur = conn.cursor()
    db.execute(cur, """SELECT actor_sub FROM agent_principal_events WHERE principal_id=?
        AND event IN ('REGISTERED','OWNER_PROPOSED') ORDER BY seq DESC LIMIT 1""", (principal_id,))
    if cur.fetchone()[0] == actor_sub:
        raise ValueError("Whoever proposed an owner cannot accept that ownership")
    _require_inventory_owner(conn, account_id, principal["agent_asset_id"], actor_sub)
    status = "ACTIVE" if principal["status"] == "PENDING" else principal["status"]
    cur = conn.cursor()
    db.execute(cur, """UPDATE agent_principals SET owner_sub=?,pending_owner_sub=NULL,status=?,updated_at=?
        WHERE principal_id=? AND account_id=? AND pending_owner_sub=? AND status<>'DECOMMISSIONED'""",
        (actor_sub, status, _now(), principal_id, account_id, actor_sub))
    if cur.rowcount != 1:
        raise ValueError("Agent principal changed concurrently")
    _event(cur, account_id, principal_id, "OWNER_ACCEPTED", actor_sub, actor_sub)


def suspend(conn, account_id: str, principal_id: str, actor_sub: str, reason: str):
    if not reason:
        raise ValueError("Suspension needs a reason")
    _update(conn, account_id, principal_id, {"ACTIVE"}, {"status": "SUSPENDED"},
            "SUSPENDED", actor_sub, None, reason)


def reactivate(conn, account_id: str, principal_id: str, actor_sub: str, reason: str):
    if not reason:
        raise ValueError("Reactivation needs a reason")
    _update(conn, account_id, principal_id, {"SUSPENDED"}, {"status": "ACTIVE"},
            "REACTIVATED", actor_sub, None, reason)


def decommission(conn, account_id: str, principal_id: str, actor_sub: str, reason: str):
    if not reason:
        raise ValueError("Decommissioning needs a reason")
    _update(conn, account_id, principal_id, {"PENDING", "ACTIVE", "SUSPENDED"},
            {"status": "DECOMMISSIONED", "pending_owner_sub": None},
            "DECOMMISSIONED", actor_sub, None, reason)


# --- reads ---

def principal_account(conn, principal_id: str) -> str | None:
    cur = conn.cursor()
    db.execute(cur, "SELECT account_id FROM agent_principals WHERE principal_id=?", (principal_id,))
    row = cur.fetchone()
    return row[0] if row else None


def list_principals(conn, scopes: list[str] | None, *, account_id: str | None = None,
                    person_sub: str | None = None) -> list[dict]:
    """Principals in the caller's scopes; with person_sub, only those they own or may accept."""
    values: list = []
    clauses = [_scope_filter("account_id", scopes, values) or "1=1"]
    if account_id:
        clauses.append("account_id=?")
        values.append(account_id)
    if person_sub is not None:
        clauses.append("(owner_sub=? OR pending_owner_sub=?)")
        values += [person_sub, person_sub]
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_FIELDS)} FROM agent_principals
        WHERE {' AND '.join(clauses)} ORDER BY account_id,registered_at,principal_id""", values)
    return [dict(zip(_FIELDS, row)) for row in cur.fetchall()]


def check_effective(conn, account_id: str, principal_id: str) -> dict:
    principal = load(conn, account_id, principal_id)
    if principal is None:
        return {"effective": False, "problems": ["Agent principal not found"]}
    problems = principal_problems(principal, inventory_agent(conn, account_id, principal["agent_asset_id"]))
    return {"effective": not problems, "problems": problems}


def principal_problems(principal: dict, agent: dict | None) -> list[str]:
    """Why this principal may not act, given its agent from the current inventory."""
    problems = []
    if principal["status"] != "ACTIVE":
        problems.append(f"Agent principal is {principal['status']}")
    if agent is None:
        problems.append("Agent is not in the current inventory")
    elif principal["owner_sub"] and principal["owner_sub"] not in agent["user_owners"]:
        problems.append("Owner is no longer a USER owner of this agent in the inventory")
    return problems


def history(conn, account_id: str, principal_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, """SELECT seq,event,actor_sub,owner_sub,reason,recorded_at FROM agent_principal_events
        WHERE principal_id=? AND account_id=? ORDER BY seq""", (principal_id, account_id))
    keys = ("seq", "event", "actor_sub", "owner_sub", "reason", "recorded_at")
    return [dict(zip(keys, row)) for row in cur.fetchall()]
