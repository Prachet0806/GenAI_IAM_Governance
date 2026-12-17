"""Runtime policy decision point (M6) and action telemetry (M7).

Every tool call an agent sends through the gateway is decided here from current state:
principal and owner, delegation, published Blueprint version, MCP server, tool and its pinned
schema hash, input schema, argument rules and resource boundaries. The rows that grant authority are
locked while deciding, so a revocation either precedes a decision and denies it or follows its
commit; a call already allowed may still complete. The decision is stored before anything is forwarded, keyed by
<execution>:<JSON-RPC id>, so a request id cannot be decided twice and an unstored decision
authorizes nothing. REQUIRE_APPROVAL tools need the agent owner's approval of the exact call
(delegation, server, tool, arguments); any change to the arguments needs a new approval, and an
approval authorizes one call within APPROVAL_LIFETIME of the request.
"""

import json
import secrets
import uuid
from datetime import timedelta

from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import models
from common.blueprints import models as blueprint_models
from common.blueprints import registry as blueprints
from common.db import db

MAX_ARGUMENT_BYTES = 64 * 1024
# Open requests per agent; past this the agent must wait for its owner, so it cannot flood them.
MAX_PENDING_APPROVALS = 20
# From request to use; after this the agent must ask again.
APPROVAL_LIFETIME = timedelta(hours=24)
_APPROVAL_FIELDS = ("approval_id", "principal_id", "server_asset_id", "tool_asset_id", "tool_name", "arguments", "status",
                    "requested_by_request", "requested_at", "decided_by", "decided_at", "decision_reason",
                    "used_by_request")


class ReplayedRequest(ValueError):
    """This execution already has a decision for this request id."""


def _now() -> str:
    return delegations._now().isoformat(timespec="microseconds")


def _expired_before() -> str:
    return (delegations._now() - APPROVAL_LIFETIME).isoformat(timespec="microseconds")


def _lock_authority(conn, ident: dict):
    """Hold the rows that grant authority until this decision commits."""
    if db._is_sqlite_now():
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        return
    cur = conn.cursor()
    db.execute(cur, "SELECT 1 FROM agent_credentials WHERE jti=? FOR SHARE", (ident["jti"],))
    db.execute(cur, "SELECT blueprint_id,blueprint_version FROM agent_delegations WHERE delegation_id=? FOR SHARE",
               (ident["delegation_id"],))
    version = cur.fetchone()
    db.execute(cur, "SELECT 1 FROM agent_principals WHERE principal_id=? FOR NO KEY UPDATE", (ident["principal_id"],))
    db.execute(cur, "SELECT 1 FROM blueprint_versions WHERE blueprint_id=? AND version=? FOR SHARE", version)


def _authority(conn, ident: dict) -> tuple[dict, dict, dict, list[str]]:
    """(principal, delegation, why this credential grants nothing now)."""
    account_id, principal_id = ident["account_id"], ident["principal_id"]
    principal = agents.load(conn, account_id, principal_id)
    problems = list(agents.check_effective(conn, account_id, principal_id)["problems"])
    cur = conn.cursor()
    db.execute(cur, "SELECT revoked_at,expires_at FROM agent_credentials WHERE jti=?", (ident["jti"],))
    revoked_at, credential_expiry = cur.fetchone()
    if revoked_at is not None:
        problems.append("Agent credential is revoked")
    grant = delegations.load(conn, account_id, ident["delegation_id"])
    now = delegations._now()
    if grant["status"] != "ACTIVE":
        problems.append("Delegation is revoked")
    elif delegations.parse_time(grant["expires_at"]) <= now:
        problems.append("Delegation has expired")
    elif int(delegations.parse_time(credential_expiry).timestamp()) <= int(now.timestamp()):
        problems.append("Agent credential has expired")
    if not delegations.ownership_matches(conn, grant, principal):
        problems.append("Delegation was granted by a previous owner")
    published = blueprints.check_effective(conn, account_id, grant["blueprint_id"], include_inventory=True)
    if (published["version"], published.get("content_sha256")) != (grant["blueprint_version"], grant["blueprint_sha256"]):
        problems.append("Delegated Blueprint version is no longer the published version")
    return principal, grant, published, problems + published["problems"]


def _require_authority(conn, ident: dict) -> tuple[dict, dict, dict]:
    _lock_authority(conn, ident)
    principal, grant, published, problems = _authority(conn, ident)
    if problems:
        raise ValueError("Agent is not authorized: " + "; ".join(problems))
    return principal, grant, published


def create_handoff(conn, ident: dict, parent_execution_id: str, child_principal_id: str) -> str:
    """Issue a short-lived, single-use token to a specific child principal."""
    _require_authority(conn, ident)
    if not owns_execution(conn, ident, parent_execution_id):
        raise ValueError("Parent execution is not owned by this credential")
    account_id = ident["account_id"]
    if not agents.check_effective(conn, account_id, child_principal_id)["effective"]:
        raise ValueError("Child principal is not effective in this account")
    token = secrets.token_urlsafe(32)
    cur = conn.cursor()
    db.execute(cur, "DELETE FROM agent_execution_handoffs WHERE expires_at<=?", (_now(),))
    db.execute(cur, """INSERT INTO agent_execution_handoffs
        (token_sha256,parent_execution_id,account_id,child_principal_id,expires_at) VALUES (?,?,?,?,?)""",
        (models.sha256(token), parent_execution_id, account_id, child_principal_id,
         (delegations._now() + timedelta(minutes=2)).isoformat(timespec="microseconds")))
    return token


def start_execution(conn, ident: dict, claimed_parent: str | None = None,
                    *, handoff: str | None = None) -> str:
    """Open a credential-bound session and consume any authenticated parent handoff."""
    account_id, principal_id = ident["account_id"], ident["principal_id"]
    principal, _, _ = _require_authority(conn, ident)
    cur = conn.cursor()
    if claimed_parent:
        db.execute(cur, "SELECT 1 FROM agent_executions WHERE execution_id=? AND account_id=?",
                   (claimed_parent, account_id))
        if cur.fetchone() is None:
            raise ValueError("Parent execution not found")
    verified_parent = None
    if handoff is not None:
        if claimed_parent or not isinstance(handoff, str) or len(handoff) != 43:
            raise ValueError("Invalid parent execution handoff")
        now = _now()
        db.execute(cur, """UPDATE agent_execution_handoffs SET used_at=?
            WHERE token_sha256=? AND account_id=? AND child_principal_id=? AND used_at IS NULL
              AND expires_at>? RETURNING parent_execution_id""",
            (now, models.sha256(handoff), account_id, principal_id, now))
        row = cur.fetchone()
        if not row:
            raise ValueError("Invalid or expired parent execution handoff")
        verified_parent = row[0]
    execution_id = str(uuid.uuid4())
    db.execute(cur, """INSERT INTO agent_executions
        (execution_id,account_id,principal_id,owner_sub,claimed_parent_execution_id,started_at,
         delegation_id,credential_jti,verified_parent_execution_id) VALUES (?,?,?,?,?,?,?,?,?)""",
        (execution_id, account_id, principal_id, principal["owner_sub"], claimed_parent or None, _now(),
         ident["delegation_id"], ident["jti"], verified_parent))
    return execution_id


def owns_execution(conn, ident: dict, execution_id: str | None) -> bool:
    cur = conn.cursor()
    db.execute(cur, """SELECT principal_id,account_id,delegation_id,credential_jti
        FROM agent_executions WHERE execution_id=?""", (execution_id or "",))
    return cur.fetchone() == (ident["principal_id"], ident["account_id"], ident["delegation_id"], ident["jti"])


def delegated_tools(conn, ident: dict, server_name: str) -> list[dict]:
    """Return only delegated tools from the inventory that satisfied the Blueprint pins."""
    _, grant, published = _require_authority(conn, ident)
    prefix = f"{server_name}/"
    server_id = models.asset_id(ident["account_id"], "MCP_SERVER", server_name)
    scopes = set(grant["tools"])
    tools = []
    for provider, aid in published["provided"]:
        seen = published["sightings"].get(aid)
        if provider == server_id and aid in scopes and seen:
            attrs = seen[0][2]
            external_id = attrs["_external_id"]
            if external_id.startswith(prefix):
                tools.append({"name": external_id[len(prefix):], "description": attrs.get("description"),
                              "inputSchema": attrs.get("input_schema")})
    return sorted(tools, key=lambda tool: tool["name"])


def _approve_or_request(cur, account_id, principal_id, request_id, server_id, tool_id, tool_name, action, arguments):
    """Use an approval of this exact action, or open (or reuse) a pending one; approval id None at the cap."""
    db.execute(cur, """UPDATE agent_action_approvals SET expired_at=? WHERE principal_id=? AND expired_at IS NULL
        AND status IN ('PENDING','APPROVED') AND requested_at<=?""", (_now(), principal_id, _expired_before()))
    db.execute(cur, """UPDATE agent_action_approvals SET status='USED',used_by_request=?
        WHERE principal_id=? AND action_sha256=? AND status='APPROVED' AND expired_at IS NULL""",
        (request_id, principal_id, action))
    used = cur.rowcount == 1
    if not used:
        db.execute(cur, """SELECT COUNT(*) FROM agent_action_approvals WHERE principal_id=? AND status='PENDING'
            AND expired_at IS NULL AND action_sha256<>?""", (principal_id, action))
        if cur.fetchone()[0] >= MAX_PENDING_APPROVALS:
            return False, None
        db.execute(cur, """INSERT INTO agent_action_approvals
            (approval_id,account_id,principal_id,action_sha256,server_asset_id,tool_asset_id,tool_name,arguments,status,
             requested_by_request,requested_at) VALUES (?,?,?,?,?,?,?,?,'PENDING',?,?) ON CONFLICT DO NOTHING""",
            (str(uuid.uuid4()), account_id, principal_id, action, server_id, tool_id, tool_name,
             models.canonical_json(arguments), request_id, _now()))
    db.execute(cur, f"""SELECT approval_id FROM agent_action_approvals WHERE principal_id=? AND action_sha256=?
        AND {"used_by_request=?" if used else "status IN ('PENDING','APPROVED') AND expired_at IS NULL"}""",
        (principal_id, action, request_id) if used else (principal_id, action))
    return used, cur.fetchone()[0]


def decide(conn, ident: dict, execution_id: str, rpc_id, server_name: str, tool_name: str, arguments) -> dict:
    """Decide and store one tool call. Raises ReplayedRequest if this request id was decided before."""
    account_id, principal_id = ident["account_id"], ident["principal_id"]
    request_id = f"{execution_id}:{rpc_id}"
    _lock_authority(conn, ident)
    cur = conn.cursor()
    db.execute(cur, "SELECT 1 FROM agent_policy_decisions WHERE request_id=?", (request_id,))
    if cur.fetchone():
        raise ReplayedRequest("This request id was already decided")

    principal, grant, published, reasons = _authority(conn, ident)
    server_id = models.asset_id(account_id, "MCP_SERVER", server_name)
    tool_id = models.asset_id(account_id, "TOOL", f"{server_name}/{tool_name}")
    content = blueprints.load_version(conn, account_id, grant["blueprint_id"], grant["blueprint_version"])["content"]
    pin = next((tool for tool in content["tools"] if tool["asset_id"] == tool_id), None)
    server_pin = next((server for server in content["mcp_servers"] if server["asset_id"] == server_id), None)
    current = {aid: seen[0][2] for aid, seen in published.get("sightings", {}).items()}
    destination = current.get(server_id, {}).get("url")
    if server_pin is None:
        reasons.append("MCP server is not in the Blueprint")
    elif not isinstance(destination, str) or not destination:
        reasons.append("MCP server has no validated URL")
    if pin is None:
        reasons.append("Tool is not in the Blueprint")
    elif tool_id not in grant["tools"]:
        reasons.append("Tool is not delegated to this agent")
    elif (server_id, tool_id) not in published.get("provided", ()):
        reasons.append("Tool is not provided by this MCP server in the current inventory")
    argument_hash = models.sha256(None)
    try:
        encoded = json.dumps(arguments, separators=(",", ":"), ensure_ascii=False, sort_keys=True, allow_nan=False)
        valid_arguments = isinstance(arguments, dict) and len(encoded.encode("utf-8")) <= MAX_ARGUMENT_BYTES
        if valid_arguments:
            argument_hash = models.sha256(arguments)
    except (ValueError, RecursionError, TypeError):
        valid_arguments = False
    if not valid_arguments:
        reasons.append("Arguments must be a JSON object of at most 64 KiB")
    elif pin is not None:
        if tool_id in current:
            reasons += blueprint_models.schema_violations(current[tool_id].get("input_schema"), arguments)
        reasons += blueprint_models.parameter_violations(
            pin, arguments, [locator for r in pin["resources"] if isinstance(
                locator := current.get(r, {}).get("locator"), str) and locator])

    approval_id = None
    if reasons:
        decision = "DENY"
    elif pin["mode"] == "ALLOW":
        decision = "ALLOW"
    else:
        action = models.sha256({"delegation_id": grant["delegation_id"], "principal_id": principal_id,
                                "blueprint_sha256": grant["blueprint_sha256"],
                                "server_sha256": server_pin["content_sha256"],
                                "tool_sha256": pin["content_sha256"], "arguments": arguments})
        used, approval_id = _approve_or_request(cur, account_id, principal_id, request_id, server_id, tool_id,
                                                f"{server_name}/{tool_name}",
                                                action, arguments)
        decision = "ALLOW" if used else "REQUIRE_APPROVAL" if approval_id else "DENY"
        reasons = (["Owner approved this exact call"] if used else ["Tool needs the owner's approval of this exact call"]
                   if approval_id else [f"Agent already has {MAX_PENDING_APPROVALS} calls waiting for approval"])

    record = {"request_id": request_id, "account_id": account_id, "principal_id": principal_id,
              "owner_sub": principal["owner_sub"], "delegation_id": grant["delegation_id"],
              "credential_jti": ident["jti"], "execution_id": execution_id,
              "blueprint_id": grant["blueprint_id"], "blueprint_version": grant["blueprint_version"],
              "server_asset_id": server_id, "server_sha256": server_pin["content_sha256"] if server_pin else None,
              "evidence_version": 2, "tool_name": tool_name,
              "tool_asset_id": tool_id if pin else None, "tool_sha256": pin["content_sha256"] if pin else None,
              "arguments_sha256": argument_hash,
              "decision": decision, "reasons": reasons, "approval_id": approval_id, "decided_at": _now()}
    evidence = models.sha256(record)
    db.execute(cur, f"""INSERT INTO agent_policy_decisions ({','.join(record)},evidence_sha256)
        VALUES ({','.join('?' * (len(record) + 1))}) ON CONFLICT(request_id) DO NOTHING""",
        [*(json.dumps(v) if k == "reasons" else v for k, v in record.items()), evidence])
    if cur.rowcount != 1:
        raise ReplayedRequest("This request id was already decided")
    return {**record, "evidence_sha256": evidence, "destination": destination if decision == "ALLOW" else None}


def record_invocation(conn, request_id: str, execution_id: str, outcome: str, response_sha256: str | None,
                      error_code: str | None, latency_ms: int):
    cur = conn.cursor()
    db.execute(cur, """INSERT INTO agent_tool_invocations
        (request_id,execution_id,outcome,response_sha256,error_code,latency_ms,completed_at) VALUES (?,?,?,?,?,?,?)""",
        (request_id, execution_id, outcome, response_sha256, error_code, latency_ms, _now()))


# --- approvals (the agent's owner, signed in) ---

def list_approvals(conn, account_id: str, principal_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_APPROVAL_FIELDS)} FROM agent_action_approvals
        WHERE account_id=? AND principal_id=? ORDER BY requested_at DESC LIMIT 200""", (account_id, principal_id))
    cutoff = _expired_before()
    rows = [dict(zip(_APPROVAL_FIELDS, row)) for row in cur.fetchall()]
    for row in rows:
        row["arguments"] = json.loads(row["arguments"])
        if row["status"] in ("PENDING", "APPROVED") and row["requested_at"] <= cutoff:
            row["status"] = "EXPIRED"
    return rows


def decide_approval(conn, account_id: str, principal_id: str, approval_id: str, actor_sub: str,
                    approve: bool, reason: str | None):
    principal = agents.load(conn, account_id, principal_id)
    if principal is None or principal["owner_sub"] != actor_sub:
        raise PermissionError("Only the agent's current owner can decide its approvals")
    if not approve and not reason:
        raise ValueError("Denying an approval needs a reason")
    cur = conn.cursor()
    db.execute(cur, """UPDATE agent_action_approvals SET status=?,decided_by=?,decided_at=?,decision_reason=?
        WHERE approval_id=? AND account_id=? AND principal_id=? AND status='PENDING' AND expired_at IS NULL
        AND requested_at>?""", ("APPROVED" if approve else "DENIED", actor_sub, _now(), reason, approval_id,
                                account_id, principal_id, _expired_before()))
    if cur.rowcount != 1:
        raise ValueError("Approval is not pending or has expired")


# --- telemetry (M7) ---

def activity(conn, account_id: str, principal_id: str, limit: int = 200) -> list[dict]:
    """Recent decisions with their execution chain and, when forwarded, the call's outcome."""
    keys = ("request_id", "execution_id", "claimed_parent_execution_id", "verified_parent_execution_id", "owner_sub", "delegation_id", "credential_jti",
            "blueprint_id", "blueprint_version", "server_asset_id", "tool_name", "tool_asset_id", "tool_sha256",
            "arguments_sha256", "decision", "reasons", "approval_id", "decided_at", "evidence_sha256",
            "server_sha256", "evidence_version",
            "outcome", "error_code", "latency_ms", "response_sha256", "completed_at")
    cur = conn.cursor()
    db.execute(cur, """SELECT d.request_id,d.execution_id,e.claimed_parent_execution_id,e.verified_parent_execution_id,d.owner_sub,d.delegation_id,
            d.credential_jti,d.blueprint_id,d.blueprint_version,d.server_asset_id,d.tool_name,d.tool_asset_id,
            d.tool_sha256,d.arguments_sha256,d.decision,d.reasons,d.approval_id,d.decided_at,d.evidence_sha256,
            d.server_sha256,d.evidence_version,i.outcome,i.error_code,i.latency_ms,i.response_sha256,i.completed_at
        FROM agent_policy_decisions d
        LEFT JOIN agent_executions e ON e.execution_id=d.execution_id
        LEFT JOIN agent_tool_invocations i ON i.request_id=d.request_id
        WHERE d.account_id=? AND d.principal_id=? ORDER BY d.decided_at DESC LIMIT ?""",
        (account_id, principal_id, limit))
    rows = [dict(zip(keys, row)) for row in cur.fetchall()]
    for row in rows:
        row["reasons"] = json.loads(row["reasons"])
        row["evidence_verified"] = verify_decision({**row, "account_id": account_id, "principal_id": principal_id})
    return rows


def verify_decision(row: dict) -> bool:
    """Recompute a stored decision's evidence hash."""
    fields = ("request_id", "account_id", "principal_id", "owner_sub", "delegation_id", "credential_jti",
              "execution_id", "blueprint_id", "blueprint_version", "server_asset_id", "tool_name", "tool_asset_id",
              "tool_sha256", "arguments_sha256", "decision", "reasons", "approval_id", "decided_at")
    if row.get("evidence_version") == 2:
        fields += ("server_sha256", "evidence_version")
    return models.sha256({k: row[k] for k in fields}) == row["evidence_sha256"]
