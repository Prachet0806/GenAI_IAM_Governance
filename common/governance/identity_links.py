"""Declared links between a person and their IAM or Identity Center user (docs/unified-governance.md, 6.4).

Two governance analysts, neither of them the linked person, stand behind every link. Terms are
immutable and state comes only from the events. Callers check roles and account scope.
"""

import uuid
from datetime import datetime, timezone

from common import evidence
from common.db import db
from common.governance import runtime_identity

TARGET_TYPES = ("IAM_USER", "IDC_USER")
_FIELDS = ("link_id", "human_issuer", "human_sub", "target_type", "target_ref", "target_label",
           "account_id", "snapshot_id")


def _resolve(conn, account_id: str, target_type: str, target: str) -> tuple[str, str, str] | None:
    """(reference, label, snapshot) of the user in the account's current publication, or None."""
    cur = conn.cursor()
    if target_type == "IAM_USER":
        if not target.startswith("arn:") or evidence.account_from_arn(target) != account_id:
            return None
        user_id = runtime_identity.resolve_arn(conn, "IAM_USER", target)
        db.execute(cur, "SELECT snapshot_id FROM source_publications WHERE account_id=? AND source_scope=?",
                   (account_id, evidence.IAM_USER_POLICY_SCOPE))
        row = cur.fetchone()
        return (f"{account_id}:{user_id}", target, row[0]) if user_id else None
    db.execute(cur, """SELECT u.principal_id,u.user_name,u.snapshot_id FROM source_publications p
        JOIN identity_center_directory_users u ON u.snapshot_id=p.snapshot_id
        WHERE p.account_id=? AND p.source_scope=? AND u.user_id=?""",
        (account_id, evidence.IDENTITY_CENTER_DIRECTORY_SCOPE, target))
    rows = cur.fetchall()
    return tuple(rows[0]) if len(rows) == 1 else None


def _with_events(conn, rows) -> list[dict]:
    links = [{**dict(zip(_FIELDS, row)), "events": []} for row in rows]
    if links:
        by_id = {link["link_id"]: link for link in links}
        cur = conn.cursor()
        db.execute(cur, f"""SELECT link_id,seq,event,actor_sub,reason,created_at
            FROM governance_identity_link_events WHERE link_id IN ({','.join('?' * len(by_id))})
            ORDER BY link_id,seq""", list(by_id))
        for link_id, *event in cur.fetchall():
            by_id[link_id]["events"].append(dict(zip(("seq", "event", "actor_sub", "reason", "created_at"), event)))
    for link in links:
        link["state"] = _state(link["events"])
    return links


def _state(events: list[dict]) -> str:
    names = [event["event"] for event in events]
    if "REVOKED" in names:
        return "REVOKED"
    if names.count("DISPUTED") > names.count("RESOLVED"):
        return "DISPUTED"
    return "CONFIRMED" if "CONFIRMED" in names else "PROPOSED"


def _select(conn, where: str, params, suffix: str = "") -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, f"SELECT {','.join(_FIELDS)} FROM governance_identity_links WHERE {where} "
                    f"ORDER BY human_sub,link_id {suffix}", params)
    return _with_events(conn, cur.fetchall())


def load(conn, link_id: str) -> dict | None:
    links = _select(conn, "link_id=?", (link_id,))
    return links[0] if links else None


def for_person(conn, issuer: str, sub: str) -> list[dict]:
    return _select(conn, "human_issuer=? AND human_sub=?", (issuer, sub))


def for_people(conn, issuer: str, subs: list[str]) -> dict[str, list[dict]]:
    found = {sub: [] for sub in subs}
    if subs:
        for link in _select(conn, f"human_issuer=? AND human_sub IN ({','.join('?' * len(subs))})", (issuer, *subs)):
            found[link["human_sub"]].append(link)
    return found


def is_own_access(conn, issuer: str, sub: str, account_id: str, principal_id: str) -> bool:
    """Whether a confirmed link says this person is the principal. An open dispute does not lift it."""
    targets = {("IAM_USER", f"{account_id}:{principal_id}"), ("IDC_USER", principal_id)}
    return any((link["target_type"], link["target_ref"]) in targets and link["state"] != "REVOKED"
               and any(event["event"] == "CONFIRMED" for event in link["events"])
               for link in for_person(conn, issuer, sub))


def visible(conn, issuer: str, sub: str, reader_scopes: list[str], limit: int, offset: int) -> list[dict]:
    """A person's own links, plus those found in accounts this reader may see."""
    where, params = "(human_issuer=? AND human_sub=?)", [issuer, sub]
    if "*" in reader_scopes:
        where = "1=1"
        params = []
    elif reader_scopes:
        where += f" OR account_id IN ({','.join('?' * len(reader_scopes))})"
        params += reader_scopes
    return _select(conn, where, [*params, limit, offset], "LIMIT ? OFFSET ?")


def _append(conn, link_id: str, seq: int, event: str, actor_sub: str, reason: str):
    if not actor_sub or not reason.strip():
        raise ValueError("An actor and a reason are required")
    db.execute(conn.cursor(), """INSERT INTO governance_identity_link_events
        (link_id,seq,event,actor_sub,reason,created_at) VALUES (?,?,?,?,?,?)""",
        (link_id, seq, event, actor_sub, reason.strip(),
         datetime.now(timezone.utc).isoformat(timespec="microseconds")))


def _held_by_another(conn, link: dict) -> bool:
    return any(other["state"] in ("CONFIRMED", "DISPUTED") for other in _select(
        conn, "target_type=? AND target_ref=? AND NOT (human_issuer=? AND human_sub=?)",
        (link["target_type"], link["target_ref"], link["human_issuer"], link["human_sub"])))


def propose(conn, issuer: str, human_sub: str, account_id: str, target_type: str, target: str,
            actor_sub: str, reason: str) -> str:
    human_sub, target = human_sub.strip(), target.strip()
    if not issuer or not human_sub or target_type not in TARGET_TYPES:
        raise ValueError("A link needs a configured issuer, a person and a known target type")
    if actor_sub == human_sub:
        raise ValueError("You cannot propose a link to yourself")
    found = _resolve(conn, account_id, target_type, target)
    if found is None:
        raise ValueError("The user is not in this account's current published evidence")
    link = {"link_id": str(uuid.uuid4()), "human_issuer": issuer, "human_sub": human_sub,
            "target_type": target_type, "target_ref": found[0], "target_label": found[1],
            "account_id": account_id, "snapshot_id": found[2]}
    exclusive_key = f"identity-link:{target_type}:{found[0]}"
    runtime_identity.exclusive(conn, exclusive_key)
    if any(other["state"] != "REVOKED" for other in _select(
            conn, "human_issuer=? AND human_sub=? AND target_type=? AND target_ref=?",
            (issuer, human_sub, target_type, found[0]))):
        raise ValueError("This person already has an open link to this user")
    if _held_by_another(conn, link):
        raise ValueError("This user is already linked to another person")
    db.execute(conn.cursor(), f"INSERT INTO governance_identity_links ({','.join(_FIELDS)}) "
                              f"VALUES ({','.join('?' * len(_FIELDS))})", [link[field] for field in _FIELDS])
    _append(conn, link["link_id"], 1, "PROPOSED", actor_sub, reason)
    return link["link_id"]


def act(conn, link_id: str, event: str, actor_sub: str, reason: str) -> dict:
    """Append CONFIRMED, DISPUTED, RESOLVED or REVOKED if the two-person rules allow it."""
    link = load(conn, link_id)
    runtime_identity.exclusive(conn, f"identity-link:{link['target_type']}:{link['target_ref']}")
    link = load(conn, link_id)  # again, now that no other writer can change it
    state, events = link["state"], link["events"]
    if event in ("CONFIRMED", "RESOLVED") and actor_sub == link["human_sub"]:
        raise ValueError("You cannot confirm a link to yourself or resolve a dispute about it")
    if event == "CONFIRMED":
        if state != "PROPOSED":
            raise ValueError(f"Only an open proposal can be confirmed; this link is {state}")
        if actor_sub == events[0]["actor_sub"]:
            raise ValueError("The proposer cannot confirm the link")
        if _held_by_another(conn, link):
            raise ValueError("This user is already linked to another person")
    elif event == "RESOLVED":
        if state != "DISPUTED":
            raise ValueError("The link has no open dispute")
        if actor_sub == [item for item in events if item["event"] == "DISPUTED"][-1]["actor_sub"]:
            raise ValueError("Whoever raised the dispute cannot resolve it")
    elif state == "REVOKED" or (event == "DISPUTED" and state == "DISPUTED"):
        raise ValueError(f"The link is already {state}")
    _append(conn, link_id, len(events) + 1, event, actor_sub, reason)
    return load(conn, link_id)
