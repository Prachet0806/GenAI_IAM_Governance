"""Path templates (docs/unified-governance.md, 9.1-9.3).

E1 and E1_TRUST: what an agent could reach if its MCP servers' declared identities are true. They
are declared exposure, never standing authority, because nothing has verified that identity.
T2: what a person holds. It is never joined to an agent's paths.
"""

import heapq
from itertools import islice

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


def _path(path_kind: str, hops: list[dict], limitations: tuple, terminal: str | None) -> dict:
    broken = [{"index": index, **{key: item[key] for key in (
        "edge_type", "claim_status", "interpretation", "status_reason", "source")}}
        for index, item in enumerate(hops) if not claims.supports_current(item)]
    times = sorted(item["source"]["as_of"] for item in hops if item["source"])
    mode = next((item["evidence"].get("mode") for item in hops if item["edge_type"] == "DELEGATED"), None)
    return {
        "path_kind": path_kind, "status": "NOT_CURRENT" if broken else "CURRENT", "terminal": terminal,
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


class _Paths:
    """Collects candidate paths and returns the worst MAX_PATHS of them."""

    def __init__(self, path_kind: str):
        self.path_kind, self.streams, self.truncated = path_kind, [], False

    def add(self, prefix, tails, limitations=(), terminal=None):
        order = len(self.streams)
        self.streams.append(((-_rank(tail), position, order, prefix + tail, limitations, terminal)
                             for position, tail in enumerate(sorted(tails, key=_rank, reverse=True))))

    def add_exposure(self, prefix, exposure, limitations):
        self.truncated = self.truncated or exposure["truncated"]
        self.add(prefix, exposure["pairs"],
                 limitations + (("DENY_PRESENT_NOT_SUBTRACTED",) if exposure["deny"] else ()))

    def result(self, reader, template: str, subject: dict, **fields) -> dict:
        chosen = list(islice(heapq.merge(*self.streams, key=lambda item: item[:3]), MAX_PATHS + 1))
        truncated = self.truncated or len(chosen) > MAX_PATHS
        return {
            "template": template, "path_kind": self.path_kind, "subject": subject, **fields,
            "evaluated_at": claims.iso(reader.now), "notice": NOTICE, "truncated": truncated,
            "complete": not truncated,
            "paths": [_path(self.path_kind, hops, limitations, terminal)
                      for *_, hops, limitations, terminal in chosen[:MAX_PATHS]],
        }


def agent_exposure(reader: adapters.Reader, account_id: str, principal_id: str, scopes: list[str],
                   trust: bool = False, delegation_id: str | None = None) -> dict | None:
    """Every E1 path of one agent that the caller may see in full, or None if they may not see the agent.

    With trust, each path takes one more step: into a role that trusts the configured identity.
    With a delegation, only the paths through that one.
    """
    principal = agents.load(reader.conn, account_id, principal_id) if adapters.in_scope(account_id, scopes) else None
    if principal is None:
        return None
    owner = adapters.accountable_owner(reader, principal)
    grants = [grant for grant in adapters.live_delegations(reader, principal)
              if delegation_id in (None, grant["delegation_id"])]
    found = _Paths("DECLARED_EXPOSURE")
    found.truncated = len(grants) > adapters.MAX_CANDIDATES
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
                found.add(start, [[{**claims.missing("PROVIDES_TOOL", None, "provider_not_in_inventory"), "to": tool}]])
            for edge in edges:
                configured = adapters.configured_identity(reader, account_id, edge["from"])
                identity = configured["to"]
                # A path is shown only if every hop may be seen; nothing hints that one was withheld.
                if adapters.hidden(identity, scopes):
                    continue
                if not identity or not identity["ref"]:
                    found.add([*start, edge], [[configured]])
                elif identity["type"] == "NON_AWS":
                    if not trust:
                        found.add([*start, edge], [[configured]], UNEVALUATED[:1], "NON_AWS")
                elif trust:
                    roles, capped = adapters.role_trusts(reader, identity, scopes)
                    found.truncated = found.truncated or capped
                    for trusted in roles:
                        found.add_exposure([*start, edge, configured, trusted],
                                           adapters.iam_exposure(reader, trusted["to"]),
                                           UNEVALUATED + ("FURTHER_ROLE_TRUST_NOT_EVALUATED",))
                else:
                    found.add_exposure([*start, edge, configured], adapters.iam_exposure(reader, identity), UNEVALUATED
                                       + (("ROLE_TRUST_NOT_EVALUATED",) if identity["type"] == "IAM_ROLE" else ()))
    return found.result(reader, "E1_TRUST" if trust else "E1", adapters.agent_node(reader, principal),
                        account_id=account_id, standing_authority=STANDING_AUTHORITY)


def owner_summary(reader: adapters.Reader, account_id: str, principal: dict, scopes: list[str]) -> list[dict]:
    """Two facts per MCP server this agent has delegated tools on (13.1), and nothing about how they were found."""
    exposure = agent_exposure(reader, account_id, principal["principal_id"], scopes)
    servers = {}
    for grant in adapters.live_delegations(reader, principal):
        content = blueprints.load_version(
            reader.conn, account_id, grant["blueprint_id"], grant["blueprint_version"])["content"]
        provided = adapters.providers(
            reader, account_id, [server["asset_id"] for server in content["mcp_servers"]], grant["tools"])
        servers.update({edge["from"]["ref"]: edge["from"] for edges in provided.values() for edge in edges})
    result = []
    for ref, server in sorted(servers.items(), key=lambda item: (item[1]["label"], item[0])):
        declared = adapters.configured_identity(reader, account_id, server)["to"]
        if adapters.hidden(declared, scopes):
            declared = None  # the same answer as an undeclared one
        found = [path for path in exposure["paths"] if any(
            hop["edge_type"] == "PROVIDES_TOOL" and (hop["from"] or {}).get("ref") == ref for hop in path["hops"])]
        ranks = [SEVERITY_ORDER.get(path["hops"][-1]["evidence"].get("grant_severity"), 0)
                 for path in found if path["status"] == "CURRENT"]
        worst = max(ranks, default=0)
        # Anything missing could hide something worse, so only HIGH and CRITICAL stand on partial evidence.
        partial = exposure["truncated"] or len(ranks) < len(found) or 0 in ranks
        if partial and worst < SEVERITY_ORDER["HIGH"]:
            worst = 0
        result.append({
            "server": server["label"],
            "declared_runtime_identity": declared and {"type": declared["type"], "declared": declared["label"]},
            "declared_identity_exposure": next(name for name, rank in SEVERITY_ORDER.items() if rank == worst)})
    return result


def human_authority(reader: adapters.Reader, issuer: str, sub: str, scopes: list[str]) -> dict:
    """T2: what one person holds through the IAM and Identity Center users confirmed as theirs.

    Reasons say "in scope", so an account the caller may not see looks the same as no access at all.
    """
    found = _Paths("STANDING_AUTHORITY")
    human = adapters.human_node(issuer, sub)
    limitations = UNEVALUATED[1:] + ("ROLE_TRUST_NOT_EVALUATED",)
    links = adapters.same_person(reader, issuer, sub, scopes)
    if not links:
        found.add([], [[claims.missing("SAME_PERSON", human, "no_link_in_scope")]])
    for link in links:
        user = link["to"]
        if user["type"] == "IAM_USER":
            found.add_exposure([link], adapters.iam_exposure(reader, user), limitations)
            continue
        ways = adapters.idc_exposure(reader, user, scopes)
        for prefix, exposure in ways:
            found.add_exposure([link, *prefix], exposure, limitations)
        if not any(exposure["pairs"] for _, exposure in ways):
            found.add([link], [[claims.missing("IDC_ASSIGNMENT", user, "no_assignment_in_scope")]])
    return found.result(reader, "T2", human)
