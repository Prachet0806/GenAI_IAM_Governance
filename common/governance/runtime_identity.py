"""Declared upstream identity of an MCP server (docs/unified-governance.md, 7.3).

A declaration is configuration entered by an agent admin. It is never proof that the server
uses the identity, so nothing here produces AUTHENTICATES_AS or HOSTED_AS.
"""

import json
import re
import uuid
from datetime import datetime, timezone

from common import config, evidence
from common.ai_assets import registry as inventory
from common.db import db

EDGE_TYPES = ("CONFIGURED_TO_AUTHENTICATE_AS",)
SCOPES = {"IAM_ROLE": evidence.IAM_ROLE_POLICY_SCOPE, "IAM_USER": evidence.IAM_USER_POLICY_SCOPE}
_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:(role|user)/[\w+=,.@/-]{1,512}", re.ASCII)
_FIELDS = ("claim_id", "relationship_key", "account_id", "server_asset_id", "edge_type", "target_type",
           "target_ref", "pinned_principal_id", "pinned_server_url", "declared_by", "reason", "declared_at")


def relationship_key(account_id: str, edge_type: str, server_asset_id: str) -> str:
    return evidence.stable_id(account_id, edge_type, server_asset_id)


def server_urls(conn, account_id: str, server_asset_id: str) -> set:
    """URLs in every current sighting of this MCP server; empty if it is not in the inventory."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.attributes FROM ai_assets a {inventory.CURRENT.format(t='a')}
        AND a.asset_id=? AND a.kind='MCP_SERVER'""", (account_id, server_asset_id))
    return {json.loads(row[0]).get("url") for row in cur.fetchall()}


def resolve_arn(conn, target_type: str, arn: str) -> str | None:
    """AWS unique ID behind an ARN in that account's current publication, or None."""
    cur = conn.cursor()
    db.execute(cur, """SELECT DISTINCT gp.principal_id FROM source_publications sp
        JOIN grant_observations go ON go.snapshot_id=sp.snapshot_id
        JOIN grant_paths gp ON gp.grant_id=go.grant_id
        WHERE sp.account_id=? AND sp.source_scope=? AND go.principal_arn=? LIMIT 2""",
        (evidence.account_from_arn(arn), SCOPES[target_type], arn))
    rows = cur.fetchall()
    return rows[0][0] if len(rows) == 1 else None


def active_claim(conn, account_id: str, edge_type: str, server_asset_id: str) -> dict | None:
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_FIELDS)} FROM governance_runtime_identity_claims
        WHERE relationship_key=? AND superseded_at IS NULL""",
        (relationship_key(account_id, edge_type, server_asset_id),))
    row = cur.fetchone()
    return dict(zip(_FIELDS, row)) if row else None


def declared_servers(conn, account_id: str) -> list[dict]:
    """Every MCP server in the current inventory, with its addresses and its active upstream declaration."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.asset_id,a.external_id,a.attributes FROM ai_assets a
        {inventory.CURRENT.format(t='a')} AND a.kind='MCP_SERVER' ORDER BY a.external_id,a.asset_id""", (account_id,))
    servers: dict[str, dict] = {}
    for asset_id, name, attributes in cur.fetchall():
        server = servers.setdefault(asset_id, {
            "server_asset_id": asset_id, "name": name, "urls": set(), "declaration": None})
        server["urls"].add(json.loads(attributes).get("url"))
    db.execute(cur, f"""SELECT {','.join(_FIELDS)} FROM governance_runtime_identity_claims
        WHERE account_id=? AND edge_type=? AND superseded_at IS NULL""", (account_id, EDGE_TYPES[0]))
    for claim in (dict(zip(_FIELDS, row)) for row in cur.fetchall()):
        if claim["server_asset_id"] in servers:
            servers[claim["server_asset_id"]]["declaration"] = claim
    return list(servers.values())


def exclusive(conn, key: str):
    """Serialize writers of one key until the transaction ends."""
    if not db._is_sqlite_now():
        db.execute(conn.cursor(), "SELECT pg_advisory_xact_lock(hashtextextended(?,0))", (key,))
    elif not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def _owns_an_agent_using(conn, account_id: str, server_asset_id: str, sub: str) -> bool:
    cur = conn.cursor()
    db.execute(cur, """SELECT agent_asset_id FROM agent_principals WHERE account_id=? AND status<>'DECOMMISSIONED'
        AND (owner_sub=? OR pending_owner_sub=?)""", (account_id, sub, sub))
    owned = {row[0] for row in cur.fetchall()}
    if not owned:
        return False
    db.execute(cur, """SELECT content FROM blueprint_versions
        WHERE account_id=? AND status IN ('DRAFT','SUBMITTED','PUBLISHED')""", (account_id,))
    return any(content["agent"]["asset_id"] in owned and server_asset_id in {
        server["asset_id"] for server in content["mcp_servers"]} for content in (json.loads(row[0]) for row in cur.fetchall()))


def declare(conn, account_id: str, server_asset_id: str, edge_type: str, target_type: str,
            target_ref: str, actor_sub: str, reason: str) -> dict:
    """Record a declaration and supersede the active one for the same server and edge type."""
    target_ref, reason = target_ref.strip(), reason.strip()
    if edge_type not in EDGE_TYPES or target_type not in (*SCOPES, "NON_AWS"):
        raise ValueError("Unknown runtime identity type")
    if not reason or not actor_sub or not target_ref:
        raise ValueError("A declaration needs a target, an actor and a reason")
    if target_type != "NON_AWS":
        match = _ARN.fullmatch(target_ref)
        if not match or match.group(1) != target_type.removeprefix("IAM_").lower():
            raise ValueError(f"Target must be the ARN of one {target_type}")
    elif target_ref.startswith("arn:"):
        raise ValueError("A NON_AWS target is a description, not an ARN")
    # Otherwise an owner could alone make the findings about their own agent's access disappear.
    if not config.separation_of_duties_bypassed() and _owns_an_agent_using(conn, account_id, server_asset_id, actor_sub):
        raise ValueError("You own an agent that uses this server, so another agent admin must declare its identity")
    key = relationship_key(account_id, edge_type, server_asset_id)
    cur = conn.cursor()
    exclusive(conn, f"runtime-identity:{key}")
    urls = server_urls(conn, account_id, server_asset_id)
    if len(urls) != 1 or not all(urls):
        raise ValueError("MCP server is not in the current inventory with one URL")
    now = datetime.now(timezone.utc).isoformat(timespec="microseconds")
    claim = {"claim_id": str(uuid.uuid4()), "relationship_key": key, "account_id": account_id,
             "server_asset_id": server_asset_id, "edge_type": edge_type, "target_type": target_type,
             "target_ref": target_ref,
             "pinned_principal_id": None if target_type == "NON_AWS" else resolve_arn(conn, target_type, target_ref),
             "pinned_server_url": urls.pop(), "declared_by": actor_sub, "reason": reason, "declared_at": now}
    db.execute(cur, """UPDATE governance_runtime_identity_claims SET superseded_at=?
        WHERE relationship_key=? AND superseded_at IS NULL""", (now, key))
    db.execute(cur, f"""INSERT INTO governance_runtime_identity_claims ({','.join(_FIELDS)})
        VALUES ({','.join('?' * len(_FIELDS))})""", [claim[field] for field in _FIELDS])
    return claim
