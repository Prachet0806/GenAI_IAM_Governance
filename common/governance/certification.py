"""Certification of agent ownership and delegations (docs/unified-governance.md, section 12).

A campaign admin creates a batch; the assigned agent reviewer decides. A rejection takes effect in the
same transaction, through the domain's own transition, and only on the target stored on the item.
"""

import json
import uuid
from datetime import datetime, timezone

from common import config
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets.models import sha256
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import adapters, claims, paths, runtime_identity
from common.workspaces import _scope_filter

MAX_BATCH = 200
_ITEM = ("item_id", "item_type", "batch_id", "batch_name", "account_id", "principal_id", "delegation_id",
         "path_sha256", "path_kind", "due_at", "created_by", "created_at")
_EVENT = ("item_id", "seq", "event", "actor_sub", "reviewer_sub", "reason", "path_sha256",
          "declared_identity_acknowledged", "outcome", "sod_bypassed", "created_at")
_FLAGS = ("declared_identity_acknowledged", "sod_bypassed")


def _now() -> str:
    return claims.iso(datetime.now(timezone.utc))


# --- records ---

def _items(conn, where: str, params) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, f"SELECT {','.join(_ITEM)} FROM agent_certification_items WHERE {where} "
                    "ORDER BY created_at DESC,item_id", params)
    items = [{**dict(zip(_ITEM, row)), "events": []} for row in cur.fetchall()]
    by_id = {item["item_id"]: item for item in items}
    if items:
        db.execute(cur, f"""SELECT {','.join(_EVENT)} FROM agent_certification_events
            WHERE item_id IN (SELECT item_id FROM agent_certification_items WHERE {where})
            ORDER BY item_id,seq""", params)
        for row in cur.fetchall():
            event = dict(zip(_EVENT, row))
            event.update({flag: bool(event[flag]) for flag in _FLAGS})
            by_id[event.pop("item_id")]["events"].append(event)
    for item in items:
        last = item["events"][-1]
        item["state"] = "PENDING" if last["event"] == "ASSIGNED" else last["event"]
        item["assigned_reviewer_sub"] = [
            event["reviewer_sub"] for event in item["events"] if event["event"] == "ASSIGNED"][-1]
    return items


def load(conn, item_id: str) -> dict | None:
    items = _items(conn, "item_id=?", (item_id,))
    return items[0] if items else None


def export_items(conn, scopes: list[str] | None) -> list[dict]:
    """Every item with its assignments and decision, for the audit export. No access path is included."""
    params: list = []
    return _items(conn, _scope_filter("account_id", scopes, params) or "1=1", params)


def _append(conn, item: dict, event: str, actor_sub: str, reviewer_sub: str, reason: str = "", **fields):
    row = {"item_id": item["item_id"], "seq": len(item["events"]) + 1, "event": event, "actor_sub": actor_sub,
           "reviewer_sub": reviewer_sub, "reason": reason, "path_sha256": None,
           "declared_identity_acknowledged": 0, "outcome": None, "sod_bypassed": 0, "created_at": _now(), **fields}
    db.execute(conn.cursor(), f"INSERT INTO agent_certification_events ({','.join(_EVENT)}) "
                              f"VALUES ({','.join('?' * len(_EVENT))})", [row[field] for field in _EVENT])


# --- what an item is about ---

def access_path(reader, item: dict, scopes: list[str]) -> dict:
    """The agent's paths in these accounts, limited to the item's delegation, and one hash over them."""
    exposure = paths.agent_exposure(reader, item["account_id"], item["principal_id"], scopes,
                                    delegation_id=item["delegation_id"])
    owner = adapters.accountable_owner(reader, agents.load(reader.conn, item["account_id"], item["principal_id"]))
    exposure["path_sha256"] = sha256([
        owner["evidence_sha256"], owner["claim_status"], owner["status_reason"], exposure["truncated"],
        sorted(path["path_sha256"] for path in exposure["paths"])])
    exposure["accountable_owner"] = owner
    return exposure


def _grouped(rows) -> dict:
    found: dict = {}
    for *key, person in rows:
        found.setdefault(tuple(key), set()).add(person)
    return found


def _blueprint_people(reader, account_id: str) -> tuple[dict, dict, dict, dict]:
    """For the account: tools and servers of each Blueprint version, its authors and approvers, who overrode
    each tool contract, and who declared each server's identity."""
    contents = {tuple(key): json.loads(content) for *key, content in reader.rows(
        "SELECT blueprint_id,version,content FROM blueprint_versions WHERE account_id=?", (account_id,))}
    authors = _grouped(reader.rows("""SELECT blueprint_id,version,author_sub FROM blueprint_versions WHERE account_id=?
        UNION SELECT blueprint_id,version,actor_sub FROM blueprint_events
        WHERE account_id=? AND event IN ('CREATED','UPDATED','SUBMITTED','PUBLISHED')""", (account_id, account_id)))
    declarers = _grouped(reader.rows("""SELECT server_asset_id,declared_by FROM governance_runtime_identity_claims
        WHERE account_id=? AND edge_type='CONFIGURED_TO_AUTHENTICATE_AS' AND superseded_at IS NULL""", (account_id,)))
    return contents, authors, blueprints.override_attesters(reader.conn, account_id), declarers


def exclusions(reader, item: dict, sub: str) -> list[str]:
    """Why this person may not decide this item (12.3). No group they hold changes the answer."""
    account_id = item["account_id"]
    principal = reader.once(("principals", account_id), lambda: {
        row["principal_id"]: row for row in agents.list_principals(reader.conn, None, account_id=account_id)
    })[item["principal_id"]]
    grants = adapters.live_delegations(reader, principal)
    if item["delegation_id"]:  # it may have ended since
        grants = [grant for grant in grants if grant["delegation_id"] == item["delegation_id"]] or [
            delegations.load(reader.conn, account_id, item["delegation_id"])]
    found = {
        "AGENT_OWNER": {principal["owner_sub"], principal["pending_owner_sub"]},
        "DELEGATION_GRANTOR": {grant["granted_by"] for grant in grants},
        "CERTIFICATION_ASSIGNER": {item["created_by"], *(
            event["actor_sub"] for event in item["events"] if event["event"] == "ASSIGNED")},
        "BLUEPRINT_AUTHOR_OR_APPROVER": set(), "OVERRIDE_ATTESTER": set(), "IDENTITY_DECLARER": set(),
    }
    contents, authors, attesters, declarers = reader.once(
        ("blueprint_people", account_id), lambda: _blueprint_people(reader, account_id))
    for version in {(grant["blueprint_id"], grant["blueprint_version"]) for grant in grants}:
        found["BLUEPRINT_AUTHOR_OR_APPROVER"] |= authors[version]
        for tool in contents[version]["tools"]:
            found["OVERRIDE_ATTESTER"] |= attesters.get((tool["asset_id"], tool["content_sha256"]), set())
        for server in contents[version]["mcp_servers"]:
            found["IDENTITY_DECLARER"] |= declarers.get((server["asset_id"],), set())
    return sorted(role for role, subs in found.items() if sub in subs)


def without_eligible_reviewer(reader, item_ids: list[str]) -> set[str]:
    """Those of these open items whose assigned reviewer may not decide them."""
    if not item_ids:
        return set()
    items = _items(reader.conn, f"item_id IN ({','.join('?' * len(item_ids))})", item_ids)
    for account_id in {item["account_id"] for item in items}:
        adapters.preload(reader, account_id, agents.list_principals(reader.conn, None, account_id=account_id))
    return {item["item_id"] for item in items if exclusions(reader, item, item["assigned_reviewer_sub"])}


# --- batches and assignment ---

def _open_targets(conn, account_id: str) -> set:
    cur = conn.cursor()
    db.execute(cur, """SELECT i.principal_id,i.delegation_id FROM agent_certification_items i WHERE i.account_id=?
        AND NOT EXISTS (SELECT 1 FROM agent_certification_events e WHERE e.item_id=i.item_id
                        AND e.event<>'ASSIGNED')""", (account_id,))
    return {tuple(row) for row in cur.fetchall()}


def plan_batch(reader, account_id: str) -> tuple[list[dict], bool]:
    """Items for every owned agent and live delegation that has none open, and whether more remain."""
    # shortcut: about 8 queries per item, so 5 s for a full batch; read the paths in bulk if batches grow.
    principals = [principal for principal in agents.list_principals(reader.conn, None, account_id=account_id)
                  if principal["status"] != "DECOMMISSIONED" and principal["owner_sub"]]
    adapters.preload(reader, account_id, principals)
    adapters.preload_blueprints(reader, account_id)
    targets = [(principal["principal_id"], delegation_id) for principal in principals for delegation_id in (
        None, *(grant["delegation_id"] for grant in adapters.live_delegations(reader, principal)))]
    already = _open_targets(reader.conn, account_id)
    targets = [target for target in targets if target not in already]
    items = []
    for principal_id, delegation_id in targets[:MAX_BATCH]:
        item = {"account_id": account_id, "principal_id": principal_id, "delegation_id": delegation_id}
        # Only this account's paths: a caller-dependent hash would show that something was withheld.
        path = access_path(reader, item, [account_id])
        items.append({**item, "path_sha256": path["path_sha256"], "path_kind": path["path_kind"]})
    return items, len(targets) > MAX_BATCH


def create_batch(conn, account_id: str, name: str, reviewer_sub: str, due_at: str, actor_sub: str,
                 planned: list[dict]) -> dict:
    if reviewer_sub == actor_sub and not config.separation_of_duties_bypassed():
        raise ValueError("You cannot assign items to yourself")
    runtime_identity.exclusive(conn, f"certification-batch:{account_id}")
    already = _open_targets(conn, account_id)  # again, now that no other batch can be created
    batch = {"batch_id": str(uuid.uuid4()), "batch_name": name, "due_at": due_at, "created_by": actor_sub,
             "created_at": _now()}
    created = 0
    for item in planned:
        if (item["principal_id"], item["delegation_id"]) in already:
            continue
        item = {**item, **batch, "item_id": str(uuid.uuid4()), "events": [],
                "item_type": "AGENT_DELEGATION" if item["delegation_id"] else "AGENT_OWNERSHIP"}
        db.execute(conn.cursor(), f"INSERT INTO agent_certification_items ({','.join(_ITEM)}) "
                                  f"VALUES ({','.join('?' * len(_ITEM))})", [item[field] for field in _ITEM])
        _append(conn, item, "ASSIGNED", actor_sub, reviewer_sub)
        created += 1
    if not created:
        raise ValueError("Every agent and delegation in this account already has an open item")
    return {"batch_id": batch["batch_id"], "items": created}


def _locked(conn, item_id: str) -> tuple:
    """(reader, item) for a writer. On Postgres, a row changed by someone else since now fails the write."""
    if not db._is_sqlite_now():
        conn.set_session(isolation_level="REPEATABLE READ")
    runtime_identity.exclusive(conn, f"certification-item:{item_id}")
    item = load(conn, item_id)
    if item["state"] != "PENDING":
        raise ValueError(f"This item is already {item['state']}")
    return adapters.Reader(conn, datetime.now(timezone.utc)), item


def assign(conn, item_id: str, reviewer_sub: str, actor_sub: str):
    reader, item = _locked(conn, item_id)
    if not config.separation_of_duties_bypassed() and (
            reviewer_sub == actor_sub or exclusions(reader, item, reviewer_sub)):
        raise ValueError("This person cannot decide this item")
    _append(conn, item, "ASSIGNED", actor_sub, reviewer_sub)


# --- decision ---

def _reject(conn, item: dict, actor_sub: str, reason: str) -> str:
    """Apply a rejection to the item's own target through its existing transition."""
    account_id, reason = item["account_id"], f"Certification item {item['item_id']}: {reason}"
    if item["delegation_id"]:
        if delegations.load(conn, account_id, item["delegation_id"])["status"] == "REVOKED":
            return "DELEGATION_ALREADY_REVOKED"
        delegations.revoke(conn, account_id, item["delegation_id"], actor_sub, reason, is_admin=True)
        return "DELEGATION_REVOKED"
    status = agents.load(conn, account_id, item["principal_id"])["status"]
    if status != "ACTIVE":
        return f"AGENT_ALREADY_{status}"
    agents.suspend(conn, account_id, item["principal_id"], actor_sub, reason)
    return "AGENT_SUSPENDED"


def decide(conn, item_id: str, actor_sub: str, scopes: list[str], decision: str, reason: str,
           acknowledged_path_sha256: str | None = None, acknowledge_declared_identity: bool = False) -> dict:
    """Record a decision and its effect together, or neither."""
    reader, item = _locked(conn, item_id)
    if item["assigned_reviewer_sub"] != actor_sub:
        raise ValueError("This item is no longer assigned to you")
    if decision == "REJECTED" and not reason.strip():
        raise ValueError("A rejection needs a reason")
    conflicts = exclusions(reader, item, actor_sub)
    if conflicts and not config.separation_of_duties_bypassed():
        raise ValueError("Separation of duties: you cannot decide this item (" + ", ".join(conflicts) + ")")
    path = access_path(reader, item, scopes)
    if path["path_sha256"] not in (item["path_sha256"], acknowledged_path_sha256):
        raise ValueError("The access path changed since this item was created; review it and acknowledge the change")
    if path["paths"] and not acknowledge_declared_identity:
        raise ValueError("Acknowledge that the runtime identity on this path is configured, not verified")
    outcome = _reject(conn, item, actor_sub, reason.strip()) if decision == "REJECTED" else "RECORDED"
    _append(conn, item, decision, actor_sub, actor_sub, reason.strip(), path_sha256=path["path_sha256"],
            declared_identity_acknowledged=int(acknowledge_declared_identity), outcome=outcome,
            sod_bypassed=int(bool(conflicts)))
    return load(conn, item_id)


# --- queue: IAM reviews and agent items in one list (12.1) ---

_QUEUE = ("item_type", "item_id", "account_id", "batch_id", "batch_name", "assigned_reviewer_sub", "due_at",
          "state", "decided_by", "decided_at", "principal_id", "delegation_id", "sod_bypassed")


def queue(reader, scopes: list[str], *, reviewer_sub: str | None = None, item_types: tuple[str, ...],
          state: str | None = None, limit: int = 50, offset: int = 0) -> list[dict]:
    params: list = []
    where = [_scope_filter("account_id", scopes, params) or "1=1", f"item_type IN ({','.join('?' * len(item_types))})"]
    params += item_types
    for column, value in (("assigned_reviewer_sub", reviewer_sub), ("state", state)):
        if value is not None:
            where.append(f"{column}=?")
            params.append(value)
    rows = reader.rows(f"""SELECT {','.join(_QUEUE)} FROM (
        SELECT 'IAM_GRANT' AS item_type,r.review_id AS item_id,c.account_id,r.campaign_id AS batch_id,
            c.name AS batch_name,r.assigned_reviewer_sub,CAST(COALESCE(r.due_at,c.due_at) AS TEXT) AS due_at,
            r.status AS state,r.reviewer_sub AS decided_by,CAST(r.reviewed_at AS TEXT) AS decided_at,
            NULL AS principal_id,NULL AS delegation_id,0 AS sod_bypassed,CAST(r.created_at AS TEXT) AS created_at
        FROM access_reviews r JOIN campaigns c ON c.campaign_id=r.campaign_id
        UNION ALL
        SELECT i.item_type,i.item_id,i.account_id,i.batch_id,i.batch_name,a.reviewer_sub,i.due_at,
            COALESCE(d.event,'PENDING'),d.actor_sub,d.created_at,i.principal_id,i.delegation_id,
            COALESCE(d.sod_bypassed,0),i.created_at
        FROM agent_certification_items i
        JOIN agent_certification_events a ON a.item_id=i.item_id AND a.seq=(
            SELECT MAX(seq) FROM agent_certification_events WHERE item_id=i.item_id AND event='ASSIGNED')
        LEFT JOIN agent_certification_events d ON d.item_id=i.item_id AND d.event<>'ASSIGNED'
        ) items WHERE {' AND '.join(where)}
        ORDER BY created_at DESC,item_id LIMIT ? OFFSET ?""", [*params, limit, offset])
    return [{**dict(zip(_QUEUE, row)), "sod_bypassed": bool(row[-1])} for row in rows]
