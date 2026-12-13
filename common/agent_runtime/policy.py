"""Runtime policy decision point (M6) and action telemetry (M7).

Every tool call an agent sends through the gateway is decided here from current state:
principal and owner, delegation, published Blueprint version, MCP server, tool and its pinned
schema hash, and argument rules. The decision is stored before anything is forwarded, keyed by
<execution>:<JSON-RPC id>, so a request id cannot be decided twice and an unstored decision
authorizes nothing. REQUIRE_APPROVAL tools need the agent owner's approval of the exact call
(delegation, server, tool, arguments); any change to the arguments needs a new approval, and an
approval authorizes one call.
"""

import json
import uuid

from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import models
from common.ai_assets import registry as inventory
from common.blueprints import models as blueprint_models
from common.blueprints import registry as blueprints
from common.db import db

MAX_ARGUMENT_BYTES = 64 * 1024
# Open requests per agent; past this the agent must wait for its owner, so it cannot flood them.
MAX_PENDING_APPROVALS = 20
_APPROVAL_FIELDS = ("approval_id", "principal_id", "server_asset_id", "tool_asset_id", "tool_name", "arguments", "status",
                    "requested_by_request", "requested_at", "decided_by", "decided_at", "decision_reason",
                    "used_by_request")


class ReplayedRequest(ValueError):
    """This execution already has a decision for this request id."""


def _now() -> str:
    return delegations._now().isoformat(timespec="microseconds")


def start_execution(conn, ident: dict, claimed_parent: str | None = None) -> str:
    """One execution per gateway session; a parent links an agent called by another execution."""
    account_id, principal_id = ident["account_id"], ident["principal_id"]
    check = agents.check_effective(conn, account_id, principal_id)
    if not check["effective"]:
        raise ValueError("Agent principal is not effective: " + "; ".join(check["problems"]))
    cur = conn.cursor()
    if claimed_parent:
        db.execute(cur, "SELECT 1 FROM agent_executions WHERE execution_id=? AND account_id=?",
                   (claimed_parent, account_id))
        if cur.fetchone() is None:
            raise ValueError("Parent execution not found")
    execution_id = str(uuid.uuid4())
    db.execute(cur, """INSERT INTO agent_executions
        (execution_id,account_id,principal_id,owner_sub,claimed_parent_execution_id,started_at) VALUES (?,?,?,?,?,?)""",
        (execution_id, account_id, principal_id, agents.load(conn, account_id, principal_id)["owner_sub"],
         claimed_parent or None, _now()))
    return execution_id


def owns_execution(conn, ident: dict, execution_id: str | None) -> bool:
    cur = conn.cursor()
    db.execute(cur, "SELECT principal_id,account_id FROM agent_executions WHERE execution_id=?",
               (execution_id or "",))
    return cur.fetchone() == (ident["principal_id"], ident["account_id"])


def _current(conn, account_id: str, asset_ids: list[str]) -> dict:
    """asset_id -> attributes for assets in the current inventory."""
    if not asset_ids:
        return {}
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.asset_id,a.attributes FROM ai_assets a {inventory.CURRENT.format(t='a')}
        AND a.asset_id IN ({','.join('?' * len(asset_ids))})""", [account_id, *asset_ids])
    return {row[0]: json.loads(row[1]) for row in cur.fetchall()}


def server_url(conn, account_id: str, server_name: str) -> str | None:
    attributes = _current(conn, account_id, [models.asset_id(account_id, "MCP_SERVER", server_name)])
    return next(iter(attributes.values()), {}).get("url")


def delegated_tools(conn, ident: dict, server_name: str) -> list[dict]:
    """tools/list for the agent: delegated tools this server provides, as the inventory pins them."""
    grant = delegations.load(conn, ident["account_id"], ident["delegation_id"])
    prefix = f"{server_name}/"
    wanted = {models.asset_id(ident["account_id"], "TOOL", prefix + name): name
              for name in _tool_names(conn, ident["account_id"], server_name)}
    current = _current(conn, ident["account_id"], sorted(set(grant["tools"]) & wanted.keys()))
    return [{"name": wanted[aid], "description": attrs.get("description"), "inputSchema": attrs.get("input_schema")}
            for aid, attrs in sorted(current.items(), key=lambda item: wanted[item[0]])]


def _tool_names(conn, account_id: str, server_name: str) -> list[str]:
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.external_id FROM ai_assets a {inventory.CURRENT.format(t='a')}
        AND a.kind='TOOL'""", (account_id,))
    prefix = f"{server_name}/"
    return sorted({row[0][len(prefix):] for row in cur.fetchall() if row[0].startswith(prefix)})


def _provides(conn, account_id: str, server_id: str, tool_id: str) -> bool:
    cur = conn.cursor()
    db.execute(cur, f"""SELECT 1 FROM ai_asset_relationships r {inventory.CURRENT.format(t='r')}
        AND r.relation='PROVIDES_TOOL' AND r.from_asset_id=? AND r.to_asset_id=?""",
        (account_id, server_id, tool_id))
    return cur.fetchone() is not None


def _approve_or_request(cur, account_id, principal_id, request_id, server_id, tool_id, tool_name, action, arguments):
    """Use an approval of this exact action, or open (or reuse) a pending one; approval id None at the cap."""
    db.execute(cur, """UPDATE agent_action_approvals SET status='USED',used_by_request=?
        WHERE principal_id=? AND action_sha256=? AND status='APPROVED'""", (request_id, principal_id, action))
    used = cur.rowcount == 1
    if not used:
        db.execute(cur, """SELECT COUNT(*) FROM agent_action_approvals WHERE principal_id=? AND status='PENDING'
            AND action_sha256<>?""", (principal_id, action))
        if cur.fetchone()[0] >= MAX_PENDING_APPROVALS:
            return False, None
        db.execute(cur, """INSERT INTO agent_action_approvals
            (approval_id,account_id,principal_id,action_sha256,server_asset_id,tool_asset_id,tool_name,arguments,status,
             requested_by_request,requested_at) VALUES (?,?,?,?,?,?,?,?,'PENDING',?,?) ON CONFLICT DO NOTHING""",
            (str(uuid.uuid4()), account_id, principal_id, action, server_id, tool_id, tool_name,
             models.canonical_json(arguments), request_id, _now()))
    db.execute(cur, f"""SELECT approval_id FROM agent_action_approvals WHERE principal_id=? AND action_sha256=?
        AND {"used_by_request=?" if used else "status IN ('PENDING','APPROVED')"}""",
        (principal_id, action, request_id) if used else (principal_id, action))
    return used, cur.fetchone()[0]


def decide(conn, ident: dict, execution_id: str, rpc_id, server_name: str, tool_name: str, arguments) -> dict:
    """Decide and store one tool call. Raises ReplayedRequest if this request id was decided before."""
    account_id, principal_id = ident["account_id"], ident["principal_id"]
    request_id = f"{execution_id}:{rpc_id}"
    cur = conn.cursor()
    db.execute(cur, "SELECT 1 FROM agent_policy_decisions WHERE request_id=?", (request_id,))
    if cur.fetchone():
        raise ReplayedRequest("This request id was already decided")

    principal = agents.load(conn, account_id, principal_id)
    reasons = list(agents.check_effective(conn, account_id, principal_id)["problems"])
    grant = delegations.load(conn, account_id, ident["delegation_id"])
    if grant["status"] != "ACTIVE":
        reasons.append("Delegation is revoked")
    elif delegations.parse_time(grant["expires_at"]) <= delegations._now():
        reasons.append("Delegation has expired")
    if principal["owner_sub"] != grant["granted_by"]:
        reasons.append("Delegation was granted by a previous owner")
    published = blueprints.check_effective(conn, account_id, grant["blueprint_id"])
    if (published["version"], published.get("content_sha256")) != (grant["blueprint_version"], grant["blueprint_sha256"]):
        reasons.append("Delegated Blueprint version is no longer the published version")
    reasons += published["problems"]

    server_id = models.asset_id(account_id, "MCP_SERVER", server_name)
    tool_id = models.asset_id(account_id, "TOOL", f"{server_name}/{tool_name}")
    content = blueprints.load_version(conn, account_id, grant["blueprint_id"], grant["blueprint_version"])["content"]
    pin = next((tool for tool in content["tools"] if tool["asset_id"] == tool_id), None)
    if server_id not in {server["asset_id"] for server in content["mcp_servers"]}:
        reasons.append("MCP server is not in the Blueprint")
    if pin is None:
        reasons.append("Tool is not in the Blueprint")
    elif tool_id not in grant["tools"]:
        reasons.append("Tool is not delegated to this agent")
    elif not _provides(conn, account_id, server_id, tool_id):
        reasons.append("Tool is not provided by this MCP server in the current inventory")
    if not isinstance(arguments, dict) or len(models.canonical_json(arguments).encode()) > MAX_ARGUMENT_BYTES:
        reasons.append("Arguments must be an object of at most 64 KiB")
    elif pin is not None:
        reasons += blueprint_models.parameter_violations(pin, arguments)

    approval_id = None
    if reasons:
        decision = "DENY"
    elif pin["mode"] == "ALLOW":
        decision = "ALLOW"
    else:
        action = models.sha256({"delegation_id": grant["delegation_id"], "principal_id": principal_id,
                                "server_asset_id": server_id, "tool_asset_id": tool_id, "arguments": arguments})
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
              "server_asset_id": server_id, "tool_name": tool_name,
              "tool_asset_id": tool_id if pin else None, "tool_sha256": pin["content_sha256"] if pin else None,
              "arguments_sha256": models.sha256(arguments if isinstance(arguments, dict) else None),
              "decision": decision, "reasons": reasons, "approval_id": approval_id, "decided_at": _now()}
    evidence = models.sha256(record)
    db.execute(cur, f"""INSERT INTO agent_policy_decisions ({','.join(record)},evidence_sha256)
        VALUES ({','.join('?' * (len(record) + 1))}) ON CONFLICT(request_id) DO NOTHING""",
        [*(json.dumps(v) if k == "reasons" else v for k, v in record.items()), evidence])
    if cur.rowcount != 1:
        raise ReplayedRequest("This request id was already decided")
    return {**record, "evidence_sha256": evidence}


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
    rows = [dict(zip(_APPROVAL_FIELDS, row)) for row in cur.fetchall()]
    for row in rows:
        row["arguments"] = json.loads(row["arguments"])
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
        WHERE approval_id=? AND account_id=? AND principal_id=? AND status='PENDING'""",
        ("APPROVED" if approve else "DENIED", actor_sub, _now(), reason, approval_id, account_id, principal_id))
    if cur.rowcount != 1:
        raise ValueError("Approval is not pending")


# --- telemetry (M7) ---

def activity(conn, account_id: str, principal_id: str, limit: int = 200) -> list[dict]:
    """Recent decisions with their execution chain and, when forwarded, the call's outcome."""
    keys = ("request_id", "execution_id", "claimed_parent_execution_id", "owner_sub", "delegation_id", "credential_jti",
            "blueprint_id", "blueprint_version", "server_asset_id", "tool_name", "tool_asset_id", "tool_sha256",
            "arguments_sha256", "decision", "reasons", "approval_id", "decided_at", "evidence_sha256",
            "outcome", "error_code", "latency_ms", "response_sha256", "completed_at")
    cur = conn.cursor()
    db.execute(cur, """SELECT d.request_id,d.execution_id,e.claimed_parent_execution_id,d.owner_sub,d.delegation_id,
            d.credential_jti,d.blueprint_id,d.blueprint_version,d.server_asset_id,d.tool_name,d.tool_asset_id,
            d.tool_sha256,d.arguments_sha256,d.decision,d.reasons,d.approval_id,d.decided_at,d.evidence_sha256,
            i.outcome,i.error_code,i.latency_ms,i.response_sha256,i.completed_at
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
    return models.sha256({k: row[k] for k in fields}) == row["evidence_sha256"]
