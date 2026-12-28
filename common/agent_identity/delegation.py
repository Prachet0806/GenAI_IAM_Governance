"""Delegation grants and short-lived agent credentials (M5).

Chain: authenticated human -> agent owner -> agent principal -> delegation -> Blueprint tools.
Only the principal's current owner can delegate, and only to tools of the one published,
effective Blueprint version for that agent. A credential is a short HS256 token signed with a
key used for nothing else; the database keeps its id, so revoking it, its delegation or the
owner's ownership stops it at once. Tokens carry identity, never permissions: the policy
engine (M6) re-reads the delegation and Blueprint on every call.
"""

import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.blueprints import registry as blueprints
from common.db import db

ISSUER = "iam-governance"
AUDIENCE = "agent-mcp-gateway"
MAX_DELEGATION = timedelta(days=30)
MAX_CREDENTIAL_SECONDS = 3600
_DELEGATION_FIELDS = ("delegation_id", "account_id", "principal_id", "blueprint_id", "blueprint_version",
                      "blueprint_sha256", "tools", "granted_by", "granted_at", "expires_at", "status",
                      "revoked_by", "revoked_at", "revoke_reason", "owner_event_seq")


class CredentialRejected(ValueError):
    """The presented agent credential cannot identify a caller."""


class SigningKeyMissing(RuntimeError):
    """AGENT_CREDENTIAL_SIGNING_KEY is not configured, or a configured key is too short."""


def _now() -> datetime:
    # The one clock for delegation, credential and decision expiry (the policy uses it too).
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="microseconds")


def parse_time(value: str) -> datetime:
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if moment.tzinfo is None:
        raise ValueError("Times must include a timezone")
    return moment.astimezone(timezone.utc)


def _keys() -> list[bytes]:
    """The key that signs, then the one that is only accepted while keys are being rotated, if set."""
    keys = [os.getenv("AGENT_CREDENTIAL_SIGNING_KEY", "").encode()]
    if other := os.getenv("AGENT_CREDENTIAL_SECONDARY_KEY", "").encode():
        keys.append(other)
    if min(map(len, keys)) < 32:
        raise SigningKeyMissing("Agent credential signing key is not configured (32+ bytes)")
    return keys


def _decode(token: str) -> dict:
    import jwt

    for key in _keys():
        try:
            return jwt.decode(token, key, algorithms=["HS256"], audience=AUDIENCE, issuer=ISSUER,
                              options={"require": ["exp", "iat", "jti", "sub", "aud", "iss"]})
        except jwt.InvalidSignatureError:
            continue  # perhaps signed with the other key
        except jwt.PyJWTError:
            break
    raise CredentialRejected("Invalid agent credential")


def _event(cur, account_id, delegation_id, event, actor_sub, jti=None, reason=None):
    db.execute(cur, """INSERT INTO agent_delegation_events
        (event_id,delegation_id,account_id,seq,event,actor_sub,jti,reason,recorded_at)
        VALUES (?,?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM agent_delegation_events WHERE delegation_id=?),
        ?,?,?,?,?)""",
        (str(uuid.uuid4()), delegation_id, account_id, delegation_id, event, actor_sub, jti, reason, _iso(_now())))


def load(conn, account_id: str, delegation_id: str) -> dict | None:
    cur = conn.cursor()
    db.execute(cur, f"SELECT {','.join(_DELEGATION_FIELDS)} FROM agent_delegations "
                    "WHERE delegation_id=? AND account_id=?", (delegation_id, account_id))
    row = cur.fetchone()
    return _delegation(row) if row else None


def _delegation(row) -> dict:
    item = dict(zip(_DELEGATION_FIELDS, row))
    item["tools"] = json.loads(item["tools"])
    return item


def live(conn, account_id: str, now: str, principal_id: str | None = None) -> list[dict]:
    """Delegations neither revoked nor expired at this time, newest first, of one principal or the account."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_DELEGATION_FIELDS)} FROM agent_delegations
        WHERE account_id=? AND status='ACTIVE' AND expires_at>? {'AND principal_id=?' if principal_id else ''}
        ORDER BY granted_at DESC,delegation_id""", (account_id, now, *([principal_id] if principal_id else [])))
    return [_delegation(row) for row in cur.fetchall()]


def grant(conn, account_id: str, principal_id: str, blueprint_id: str, tools: list[str],
          expires_at: str, actor_sub: str, reason: str | None = None) -> str:
    cur = conn.cursor()
    if db._is_sqlite_now():
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
    else:
        db.execute(cur, "SELECT 1 FROM agent_principals WHERE principal_id=? AND account_id=? FOR SHARE",
                   (principal_id, account_id))
    principal = agents.load(conn, account_id, principal_id)
    if principal is None:
        raise ValueError("Agent principal not found")
    if principal["owner_sub"] != actor_sub:
        raise ValueError("Only the agent's current owner can delegate to it")
    effective = agents.check_effective(conn, account_id, principal_id)
    if not effective["effective"]:
        raise ValueError("Agent principal is not effective: " + "; ".join(effective["problems"]))
    if blueprints.blueprint_account(conn, blueprint_id) != account_id:
        raise ValueError("Blueprint not found")
    check = blueprints.check_effective(conn, account_id, blueprint_id)
    if not check["effective"]:
        raise ValueError("Blueprint has no effective published version: " + "; ".join(check["problems"]))
    content = blueprints.load_version(conn, account_id, blueprint_id, check["version"])["content"]
    if content["agent"]["asset_id"] != principal["agent_asset_id"]:
        raise ValueError("Blueprint is for a different agent")
    approved = {tool["asset_id"] for tool in content["tools"]}
    chosen = sorted(set(tools or []))
    if not chosen or not set(chosen) <= approved:
        raise ValueError("Delegate at least one tool, and only tools the Blueprint approves")
    expiry = parse_time(expires_at)
    now = _now()
    if not now < expiry <= now + MAX_DELEGATION:
        raise ValueError("Delegation must expire in the future and within 30 days")
    delegation_id = str(uuid.uuid4())
    db.execute(cur, """SELECT MAX(seq) FROM agent_principal_events WHERE principal_id=? AND account_id=?
        AND event='OWNER_ACCEPTED'""", (principal_id, account_id))
    owner_event_seq = cur.fetchone()[0]
    if owner_event_seq is None:
        raise ValueError("Agent ownership has no acceptance record")
    db.execute(cur, """INSERT INTO agent_delegations
        (delegation_id,account_id,principal_id,blueprint_id,blueprint_version,blueprint_sha256,tools,
         granted_by,granted_at,expires_at,owner_event_seq,status) VALUES (?,?,?,?,?,?,?,?,?,?,?,'ACTIVE')""",
        (delegation_id, account_id, principal_id, blueprint_id, check["version"], check["content_sha256"],
         json.dumps(chosen), actor_sub, _iso(now), _iso(expiry), owner_event_seq))
    _event(cur, account_id, delegation_id, "GRANTED", actor_sub, reason=reason)
    return delegation_id


def owner_acceptances(conn, account_id: str, principal_id: str | None = None) -> dict[str, list[tuple]]:
    """(seq, owner, time) of each accepted ownership, by principal, for one principal or the account."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT principal_id,seq,owner_sub,recorded_at FROM agent_principal_events
        WHERE account_id=? AND event='OWNER_ACCEPTED' {'AND principal_id=?' if principal_id else ''}""",
        (account_id, *([principal_id] if principal_id else [])))
    found = {}
    for key, *acceptance in cur.fetchall():
        found.setdefault(key, []).append(tuple(acceptance))
    return found


def same_tenure(grant: dict, principal: dict, acceptances: list[tuple]) -> bool:
    """Whether the owner who granted access still holds the same tenure, given the principal's acceptances."""
    if principal["owner_sub"] != grant["granted_by"]:
        return False
    if grant["owner_event_seq"] is not None:
        return max((seq for seq, _, _ in acceptances), default=None) == grant["owner_event_seq"]
    return not any(owner and owner != grant["granted_by"] and at >= grant["granted_at"] for _, owner, at in acceptances)


def ownership_matches(conn, grant: dict, principal: dict) -> bool:
    return same_tenure(grant, principal, owner_acceptances(
        conn, grant["account_id"], grant["principal_id"]).get(grant["principal_id"], []))


def _may_manage(conn, account_id, delegation, actor_sub, is_admin) -> bool:
    principal = agents.load(conn, account_id, delegation["principal_id"])
    return is_admin or (principal is not None and principal["owner_sub"] == actor_sub)


def revoke(conn, account_id: str, delegation_id: str, actor_sub: str, reason: str, *, is_admin: bool = False):
    if not reason:
        raise ValueError("Revoking a delegation needs a reason")
    delegation = load(conn, account_id, delegation_id)
    if delegation is None or not _may_manage(conn, account_id, delegation, actor_sub, is_admin):
        raise ValueError("Delegation not found")
    cur = conn.cursor()
    db.execute(cur, """UPDATE agent_delegations SET status='REVOKED',revoked_by=?,revoked_at=?,revoke_reason=?
        WHERE delegation_id=? AND account_id=? AND status='ACTIVE'""",
        (actor_sub, _iso(_now()), reason, delegation_id, account_id))
    if cur.rowcount != 1:
        raise ValueError("Delegation is already revoked")
    _event(cur, account_id, delegation_id, "REVOKED", actor_sub, reason=reason)


def issue_credential(conn, account_id: str, delegation_id: str, actor_sub: str,
                     ttl_seconds: int = 900) -> dict:
    """Mint a token for the agent runtime; the token itself is returned once and never stored."""
    import jwt

    key = _keys()[0]
    delegation = load(conn, account_id, delegation_id)
    if delegation is None:
        raise ValueError("Delegation not found")
    principal = agents.load(conn, account_id, delegation["principal_id"])
    if principal["owner_sub"] != actor_sub:
        raise ValueError("Only the agent's current owner can issue its credentials")
    now = _now()
    expiry = parse_time(delegation["expires_at"])
    if delegation["status"] != "ACTIVE" or expiry <= now:
        raise ValueError("Delegation is revoked or expired")
    if not ownership_matches(conn, delegation, principal):
        raise ValueError("Delegation was granted during a previous ownership tenure")
    if not agents.check_effective(conn, account_id, principal["principal_id"])["effective"]:
        raise ValueError("Agent principal is not effective")
    if not 60 <= int(ttl_seconds) <= MAX_CREDENTIAL_SECONDS:
        raise ValueError("Credential lifetime must be 60 to 3600 seconds")
    expires = min(now + timedelta(seconds=int(ttl_seconds)), expiry)
    jti = str(uuid.uuid4())
    token = jwt.encode({"iss": ISSUER, "aud": AUDIENCE, "sub": principal["principal_id"], "acct": account_id,
                        "did": delegation_id, "jti": jti, "iat": int(now.timestamp()),
                        "exp": int(expires.timestamp())}, key, algorithm="HS256")
    cur = conn.cursor()
    db.execute(cur, """INSERT INTO agent_credentials
        (jti,delegation_id,principal_id,account_id,issued_by,issued_at,expires_at) VALUES (?,?,?,?,?,?,?)""",
        (jti, delegation_id, principal["principal_id"], account_id, actor_sub, _iso(now), _iso(expires)))
    _event(cur, account_id, delegation_id, "CREDENTIAL_ISSUED", actor_sub, jti=jti)
    return {"token": token, "jti": jti, "expires_at": _iso(expires)}


def revoke_credential(conn, account_id: str, jti: str, actor_sub: str, *, is_admin: bool = False):
    cur = conn.cursor()
    db.execute(cur, "SELECT delegation_id FROM agent_credentials WHERE jti=? AND account_id=?", (jti, account_id))
    row = cur.fetchone()
    delegation = load(conn, account_id, row[0]) if row else None
    if delegation is None or not _may_manage(conn, account_id, delegation, actor_sub, is_admin):
        raise ValueError("Credential not found")
    db.execute(cur, "UPDATE agent_credentials SET revoked_at=? WHERE jti=? AND revoked_at IS NULL",
               (_iso(_now()), jti))
    if cur.rowcount != 1:
        raise ValueError("Credential is already revoked")
    _event(cur, account_id, delegation["delegation_id"], "CREDENTIAL_REVOKED", actor_sub, jti=jti)


def verify_credential(conn, token: str) -> dict:
    """Identity behind a token: valid signature and expiry, issued here, not revoked."""
    claims = _decode(token)
    cur = conn.cursor()
    db.execute(cur, """SELECT delegation_id,principal_id,account_id,expires_at,revoked_at
        FROM agent_credentials WHERE jti=?""", (str(claims["jti"]),))
    row = cur.fetchone()
    if (not row or row[4] is not None or (row[0], row[1], row[2]) != (
            claims.get("did"), claims["sub"], claims.get("acct")) or parse_time(row[3]) <= _now()):
        raise CredentialRejected("Agent credential is revoked or unknown")
    delegation_id, principal_id, account_id = row[:3]
    grant = load(conn, account_id, delegation_id)
    principal = agents.load(conn, account_id, principal_id)
    if (not grant or grant["status"] != "ACTIVE" or parse_time(grant["expires_at"]) <= _now()
            or not principal or not ownership_matches(conn, grant, principal)
            or not agents.check_effective(conn, account_id, principal_id)["effective"]):
        raise CredentialRejected("Agent delegation or principal is no longer effective")
    return {"jti": claims["jti"], "delegation_id": delegation_id, "principal_id": principal_id, "account_id": account_id}


def delegable(conn, account_id: str, principal_id: str) -> list[dict]:
    """Effective published Blueprints for this principal's agent, with the tools an owner may delegate."""
    principal = agents.load(conn, account_id, principal_id)
    names = {a["asset_id"]: a["external_id"] for a in inventory.current_assets(conn, account_id)}
    checks = blueprints.check_all_effective(conn, account_id)
    cur = conn.cursor()
    db.execute(cur, """SELECT blueprint_id,content FROM blueprint_versions
        WHERE account_id=? AND status='PUBLISHED'""", (account_id,))
    contents = {blueprint_id: json.loads(content) for blueprint_id, content in cur.fetchall()}
    result = []
    for item in blueprints.list_blueprints(conn, [account_id], account_id=account_id):
        check = checks[item["blueprint_id"]]
        if not check["effective"]:
            continue
        content = contents[item["blueprint_id"]]
        if content["agent"]["asset_id"] == principal["agent_asset_id"]:
            result.append({"blueprint_id": item["blueprint_id"], "name": item["name"], "version": check["version"],
                           "tools": [{"asset_id": t["asset_id"], "name": names.get(t["asset_id"], t["asset_id"]),
                                      "mode": t["mode"]} for t in content["tools"]]})
    return result


def list_delegations(conn, account_id: str, principal_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_DELEGATION_FIELDS)} FROM agent_delegations
        WHERE account_id=? AND principal_id=? ORDER BY granted_at DESC""", (account_id, principal_id))
    rows = [dict(zip(_DELEGATION_FIELDS, row)) for row in cur.fetchall()]
    now = _now()
    principal = agents.load(conn, account_id, principal_id)
    for row in rows:
        row["tools"] = json.loads(row["tools"])
        row["state"] = row["status"] if row["status"] == "REVOKED" or parse_time(row["expires_at"]) > now else "EXPIRED"
        if row["state"] == "ACTIVE" and not ownership_matches(conn, row, principal):
            row["state"] = "OWNER_CHANGED"
        db.execute(cur, """SELECT jti,issued_by,issued_at,expires_at,revoked_at FROM agent_credentials
            WHERE delegation_id=? ORDER BY issued_at DESC""", (row["delegation_id"],))
        row["credentials"] = [dict(zip(("jti", "issued_by", "issued_at", "expires_at", "revoked_at"), c))
                              for c in cur.fetchall()]
    return rows


def history(conn, account_id: str, delegation_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, """SELECT seq,event,actor_sub,jti,reason,recorded_at FROM agent_delegation_events
        WHERE delegation_id=? AND account_id=? ORDER BY seq""", (delegation_id, account_id))
    return [dict(zip(("seq", "event", "actor_sub", "jti", "reason", "recorded_at"), row)) for row in cur.fetchall()]
