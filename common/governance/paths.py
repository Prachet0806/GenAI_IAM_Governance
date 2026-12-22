"""E1: what an agent could reach if its MCP servers' declared identities are true.

E1 is declared exposure, never standing authority: the runtime identity hop is configuration
that nothing has verified (docs/unified-governance.md, 9.1-9.3).
"""

import heapq
from itertools import islice

from common import evidence
from common.agent_identity import registry as agents
from common.ai_assets.models import sha256
from common.blueprints import registry as blueprints
from common.governance import adapters, claims
from common.policy_assessment import SEVERITY_ORDER

MAX_PATHS = 200
STANDING_AUTHORITY = {"status": "NOT_AVAILABLE", "reason": "NO_VERIFIED_RUNTIME_IDENTITY_SOURCE"}
NOTICE = ("Results are limited to what your account scope lets you see. An empty or NOT_CURRENT result "
          "does not mean that access is absent.")
UNEVALUATED = ("RUNTIME_IDENTITY_NOT_VERIFIED", "PERMISSIONS_BOUNDARY_NOT_EVALUATED", "SCP_NOT_EVALUATED",
               "RCP_NOT_EVALUATED", "RESOURCE_POLICY_NOT_EVALUATED", "SESSION_POLICY_NOT_EVALUATED")


def _path(hops: list[dict], limitations: tuple, terminal: str | None) -> dict:
    broken = [{"index": index, **{key: item[key] for key in (
        "edge_type", "claim_status", "interpretation", "status_reason", "source")}}
        for index, item in enumerate(hops) if not claims.supports_current(item)]
    times = sorted(item["source"]["as_of"] for item in hops if item["source"])
    mode = next((item["evidence"].get("mode") for item in hops if item["edge_type"] == "DELEGATED"), None)
    return {
        "path_kind": "DECLARED_EXPOSURE", "status": "NOT_CURRENT" if broken else "CURRENT", "terminal": terminal,
        "conditions": ["EXACT_CALL_APPROVAL"] if mode == "REQUIRE_APPROVAL" else [],
        "limitations": list(limitations), "hops": hops, "non_current_hops": broken,
        "as_of_window": {"oldest": times[0], "newest": times[-1]} if times else None,
        # Content only: scan IDs and times are left out, so an unchanged rescan keeps the hash.
        "path_sha256": sha256([[item[key] for key in (
            "edge_type", "provenance", "claim_status", "status_reason", "interpretation", "evidence_sha256")]
            + [(item["from"] or {}).get("ref"), (item["to"] or {}).get("ref")] for item in hops]),
    }


def _rank(tail: list[dict]) -> int:
    """Worst first, and a gap or unknown severity counts as HIGH so a cap cannot hide it at the end."""
    severity = SEVERITY_ORDER.get(tail[-1]["evidence"].get("grant_severity"), 0)
    return severity or SEVERITY_ORDER["HIGH"]


def _in_scope(account_id: str, scopes: list[str]) -> bool:
    return "*" in scopes or account_id in scopes


def agent_exposure(reader: adapters.Reader, account_id: str, principal_id: str, scopes: list[str]) -> dict | None:
    """Every E1 path of one agent that the caller may see in full, or None if they may not see the agent."""
    principal = agents.load(reader.conn, account_id, principal_id) if _in_scope(account_id, scopes) else None
    if principal is None:
        return None
    owner = adapters.accountable_owner(reader, principal)
    grants = adapters.live_delegations(reader, principal)
    truncated = len(grants) > adapters.MAX_CANDIDATES
    streams = []

    def add(prefix, tails, limitations=(), terminal=None):
        order = len(streams)
        ranked = sorted(tails, key=_rank, reverse=True)
        streams.append(((-_rank(tail), position, order, prefix + tail, limitations, terminal)
                        for position, tail in enumerate(ranked)))

    for grant in grants[:adapters.MAX_CANDIDATES]:
        content = blueprints.load_version(
            reader.conn, account_id, grant["blueprint_id"], grant["blueprint_version"])["content"]
        modes = {tool["asset_id"]: tool["mode"] for tool in content["tools"]}
        status = adapters.delegation_status(reader, principal, grant)
        provided = adapters.providers(
            reader, account_id, [server["asset_id"] for server in content["mcp_servers"]], grant["tools"])
        for tool_id in grant["tools"]:
            edges = provided.get(tool_id, [])
            tool = edges[0]["to"] if edges else claims.node("TOOL", tool_id)
            start = [owner, adapters.delegated(reader, principal, grant, status, tool, modes.get(tool_id))]
            if not edges:
                add(start, [[{**claims.missing("PROVIDES_TOOL", None, "provider_not_in_inventory"), "to": tool}]])
            for edge in edges:
                configured = adapters.configured_identity(reader, account_id, edge["from"])
                identity = configured["to"]
                # A path is shown only if every hop may be seen; nothing hints that one was withheld.
                if identity and identity["type"] != "NON_AWS" and not _in_scope(
                        evidence.account_from_arn(identity["label"]), scopes):
                    continue
                if not identity or not identity["ref"]:
                    add([*start, edge], [[configured]])
                elif identity["type"] == "NON_AWS":
                    add([*start, edge], [[configured]], UNEVALUATED[:1], "NON_AWS")
                else:
                    exposure = adapters.iam_exposure(reader, identity)
                    truncated = truncated or exposure["truncated"]
                    limits = UNEVALUATED + (("ROLE_TRUST_NOT_EVALUATED",) if identity["type"] == "IAM_ROLE" else ()) \
                        + (("DENY_PRESENT_NOT_SUBTRACTED",) if exposure["deny"] else ())
                    add([*start, edge, configured], exposure["pairs"], limits)
    chosen = list(islice(heapq.merge(*streams, key=lambda item: item[:3]), MAX_PATHS + 1))
    truncated = truncated or len(chosen) > MAX_PATHS
    return {
        "template": "E1", "path_kind": "DECLARED_EXPOSURE", "subject": adapters.agent_node(reader, principal),
        "account_id": account_id, "evaluated_at": claims.iso(reader.now), "standing_authority": STANDING_AUTHORITY,
        "notice": NOTICE, "truncated": truncated, "complete": not truncated,
        "paths": [_path(hops, limitations, terminal) for *_, hops, limitations, terminal in chosen[:MAX_PATHS]],
    }
