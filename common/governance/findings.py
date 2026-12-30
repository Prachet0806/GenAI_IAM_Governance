"""Findings (docs/unified-governance.md, section 10), computed on read from one database snapshot.

A finding's key names what it is about, never the evidence, so a rescan does not create a new one.
Its evidence hash covers the content, so an acknowledgement ends when the content changes. Severity
always carries its producer's scale; two scales are never compared or merged.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone

from common import config, evidence
from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.ai_assets.models import sha256
from common.blueprints import models as blueprint_models
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import adapters, certification, claims, paths
from common.governance.claims import node, source
from common.policy_assessment import SEVERITY_ORDER, severity_sql

PRODUCER_VERSION = "governance-findings-v1"
EXPIRING_DAYS = 7
PREVIEW = 5  # agents named in a finding about a server; the rest are paged
IAM_SCALE, TOOL_SCALE = "IAM_GRANT_SEVERITY", "AI_TOOL_RISK"
# Not built: configured and verified identities disagree (no verified source exists).
TYPES = {
    "HIGH_RISK_GRANT": ("IAM", "Grant assessed as high or critical risk"),
    "POSSIBLE_TRUST_PATH": ("IAM", "Role trust policy assessed as high or critical risk"),
    "GRANT_RISK_UNKNOWN": ("IAM", "Grant whose risk could not be assessed"),
    "EVIDENCE_NOT_CURRENT": ("IAM", "Published evidence is stale or invalidated"),
    "TOOL_NOT_ATTESTED": ("AI", "Tool has no valid human attestation of its current contract"),
    "TOOL_DISPUTED": ("AI", "Tool classification is disputed"),
    "BLUEPRINT_NOT_EFFECTIVE": ("AI", "Published Blueprint does not match the current inventory"),
    "DELEGATION_EXPIRING": ("AI", f"Delegation expires within {EXPIRING_DAYS} days"),
    "DELEGATION_INVALID": ("AI", "Delegation is active but the gateway would refuse it"),
    "OWNER_CHANGED": ("AI", "Agent owner no longer matches the inventory or the delegation"),
    "SERVER_HIGH_SEVERITY_IDENTITY": ("CROSS_DOMAIN", "MCP server is declared to use a high-severity AWS identity"),
    "SERVER_IDENTITY_UNKNOWN": ("CROSS_DOMAIN", "MCP server has no usable declared runtime identity"),
    "UPSTREAM_CREDENTIAL_SHARED": ("CROSS_DOMAIN", "One gateway credential is used for several MCP servers"),
    "ACCESS_NOT_CERTIFIED": ("CROSS_DOMAIN", "Agent has access that its approved certification did not include"),
    "OWNER_IDENTITY_NOT_LINKED": ("CROSS_DOMAIN", "Owner of a delegated agent has no confirmed identity link in scope"),
    "OWNER_IDENTITY_LINK_REVOKED": ("CROSS_DOMAIN", "Owner's identity link was revoked while delegations are live"),
    "OWNER_IDENTITY_DISABLED": ("CROSS_DOMAIN", "Owner's linked Identity Center account is disabled"),
}
PRODUCERS = ("IAM", "AI", "CROSS_DOMAIN")
_HOP_FIELDS = ("edge_type", "evidence_basis", "claim_status", "interpretation", "status_reason", "source")
_HIGH = SEVERITY_ORDER["HIGH"]


class _Findings:
    def __init__(self, account_id: str):
        self.account_id, self.found, self.unknown, self.truncated = account_id, [], [], False

    def add(self, kind: str, subject: dict, objects=(), *, pins, sources, status=("CURRENT", None), severity=None,
            confidence="DEFINITE", complete=True, hops=(), path_kind=None, path=None, **detail):
        producer, title = TYPES[kind]
        refs = [[item["type"], item["ref"]] for item in (subject, *objects)]
        self.truncated = self.truncated or not complete
        # Each source row counts once, and so does each step that nothing usable supports.
        known = claims.evidence_summary([*sources, *(item for item in hops if item["evidence_basis"] == "UNKNOWN")])
        self.found.append({
            "finding_key": evidence.stable_id(producer, kind, self.account_id, refs), "producer": producer,
            "producer_version": PRODUCER_VERSION, "type": kind, "title": title, "account_id": self.account_id,
            "subject": subject, "objects": list(objects),
            "severity": {"scale": severity[0], "value": severity[1]} if severity else None,
            "claim_status": status[0], "status_reason": status[1], "confidence": confidence,
            "completeness": "COMPLETE" if complete else "PARTIAL", "path_kind": path_kind, "path": path,
            "evidence_sha256": sha256([kind, severity, pins]), "sources": sources, **known,
            "non_current_hops": [{key: item[key] for key in _HOP_FIELDS}
                                 for item in hops if not claims.supports_current(item)],
            "detail": detail,
        })


# --- IAM ---

_KINDS = {"IAM_USER": "IAM_USER", "IAM_ROLE": "IAM_ROLE", "IDENTITY_CENTER_USER": "IDC_USER",
          "IDENTITY_CENTER_GROUP": "IDC_GROUP"}


def _iam(reader, found: _Findings, issuer, scopes):
    severity = severity_sql("gra")
    rank = f"CASE {severity} WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 ELSE 2 END"
    for scope in (*sorted(evidence.CAMPAIGN_SCOPES), evidence.IDENTITY_CENTER_DIRECTORY_SCOPE):
        published = adapters.publication(reader, found.account_id, scope)
        if published is None:
            continue
        status, snapshot_id = published["status"], published["snapshot_id"]
        if status[0] != "CURRENT":
            # The snapshot is part of this content: a later publication going stale is a new event.
            found.add("EVIDENCE_NOT_CURRENT", node("SOURCE", scope), pins=[snapshot_id, *status], status=status,
                      sources=[source("published_snapshots", snapshot_id, published["published_at"],
                                      provenance="COLLECTED", snapshot_id=snapshot_id)])
        rows = reader.rows(f"""SELECT gp.grant_id,gp.grant_type,gp.principal_id,u.principal_kind,go.principal_name,
                gp.policy_id,go.policy_name,go.policy_sha256,go.observation_id,go.observed_at,go.evidence_status,
                gra.assessment_id,gra.assessed_at,{severity}
            FROM grant_observations go JOIN grant_paths gp ON gp.grant_id=go.grant_id
            JOIN users u ON u.user_id=gp.principal_id
            LEFT JOIN grant_risk_assessments gra ON gra.observation_id=go.observation_id AND gra.rule_version=?
            WHERE go.snapshot_id=? AND {severity} IN ('HIGH','CRITICAL','UNKNOWN')
            ORDER BY {rank},gp.grant_id LIMIT ?""",
            (evidence.POLICY_RULE_VERSION, snapshot_id, adapters.MAX_CANDIDATES + 1))
        found.truncated = found.truncated or len(rows) > adapters.MAX_CANDIDATES
        for (grant_id, grant_type, principal_id, kind, name, policy_id, policy_name, digest, observation_id,
             observed_at, evidence_status, assessment_id, assessed_at, value) in rows[:adapters.MAX_CANDIDATES]:
            kind = _KINDS[kind]
            ref = principal_id if kind.startswith("IDC") else f"{found.account_id}:{principal_id}"
            sources = [source("grant_observations", observation_id, observed_at, provenance="COLLECTED",
                              snapshot_id=snapshot_id, observation_id=observation_id, content_sha256=digest)]
            if assessment_id:
                sources.append(source("grant_risk_assessments", assessment_id, assessed_at, provenance="ASSESSED",
                                      snapshot_id=snapshot_id, observation_id=observation_id, content_sha256=digest))
            found.add(
                "GRANT_RISK_UNKNOWN" if value == "UNKNOWN" else
                "POSSIBLE_TRUST_PATH" if grant_type == "ROLE_TRUST" else "HIGH_RISK_GRANT",
                node(kind, ref, name), [node("GRANT", grant_id, policy_name)], sources=sources, status=status,
                pins=[digest, evidence_status, evidence.POLICY_RULE_VERSION, bool(assessment_id)],
                severity=(IAM_SCALE, value), grant_type=grant_type, policy_id=policy_id,
                evidence_status=evidence_status)


# --- AI ---

def _assets(reader, account_id: str) -> list[dict]:
    """Newest current sighting of each tool and MCP server."""
    def load():
        rows = {}
        for asset_id, kind, external_id, attributes, digest, observation_id, observed_at, source_type in reader.rows(
                f"""SELECT a.asset_id,a.kind,a.external_id,a.attributes,a.content_sha256,a.observation_id,o.observed_at,
                    s.source_type
                FROM ai_assets a {inventory.CURRENT.format(t='a')} AND a.kind IN ('TOOL','MCP_SERVER')
                ORDER BY o.observed_at DESC,o.observation_id""", (account_id,)):
            fresh = claims.fresh(observed_at, reader.now, config.get_ai_inventory_max_age_hours())
            rows.setdefault(asset_id, {
                "node": node(kind, asset_id, external_id), "attributes": json.loads(attributes), "sha256": digest,
                "status": claims.derive_status(stale=None if fresh else "freshness_window_elapsed"),
                "source": source("ai_assets", asset_id, observed_at, observation_id=observation_id,
                                 content_sha256=digest, **adapters.inventory_provenance(source_type))})
        return list(rows.values())
    return reader.once(("assets", account_id), load)


def _principals(reader, account_id: str) -> list[tuple[dict, list[dict]]]:
    """Agents that are not decommissioned, with their live delegations."""
    def load():
        principals = [principal for principal in agents.list_principals(reader.conn, None, account_id=account_id)
                      if principal["status"] != "DECOMMISSIONED"]
        adapters.preload(reader, account_id, principals)
        return [(principal, adapters.live_delegations(reader, principal)) for principal in principals]
    return reader.once(("principals", account_id), load)


def _ai(reader, found: _Findings, issuer, scopes):
    account_id = found.account_id
    reviews = blueprints.latest_attestations(reader.conn, account_id)
    for asset in _assets(reader, account_id):
        if asset["node"]["type"] != "TOOL":
            continue
        attributes, review = asset["attributes"], reviews.get((asset["node"]["ref"], asset["sha256"]))
        disputed = bool(review) and review["disposition"] == "DISPUTED"
        attested = blueprints.attestation_valid(
            review, {(attributes.get("classification_version"), attributes.get("capability"))})
        # Riskier tools always need per-call approval, so no attestation is expected of them.
        if disputed or not attested and attributes.get("risk") in blueprint_models.ALLOWABLE_RISKS:
            attestation = [source("ai_tool_attestations", review["attestation_id"], review["attested_at"],
                                  provenance="RUNTIME", content_sha256=asset["sha256"])] if review else []
            found.add("TOOL_DISPUTED" if disputed else "TOOL_NOT_ATTESTED", asset["node"],
                      pins=[asset["sha256"], review and review["attestation_id"]], status=asset["status"],
                      sources=[asset["source"], *attestation],
                      severity=(TOOL_SCALE, attributes.get("risk") or "UNKNOWN"))

    adapters.preload_blueprints(reader, account_id)
    for blueprint in blueprints.list_blueprints(reader.conn, None, account_id=account_id):
        if blueprint["published_version"] is None:
            continue
        state = adapters.blueprint_state(reader, account_id, blueprint["blueprint_id"])
        if state["problems"]:
            found.add("BLUEPRINT_NOT_EFFECTIVE", node("BLUEPRINT", blueprint["blueprint_id"], blueprint["name"]),
                      pins=[state["content_sha256"], sorted(state["problems"])],
                      sources=[source("blueprint_versions", f"{blueprint['blueprint_id']}:{state['version']}",
                                      reader.now, provenance="RUNTIME", content_sha256=state["content_sha256"])],
                      version=state["version"], problems=state["problems"])

    soon = claims.iso(reader.now + timedelta(days=EXPIRING_DAYS))
    for principal, grants in _principals(reader, account_id):
        agent, path = adapters.agent_node(reader, principal), {"template": "E1", "subject": principal["principal_id"]}
        owner = adapters.accountable_owner(reader, principal)
        if owner["claim_status"] == "INVALIDATED":
            found.add("OWNER_CHANGED", agent, pins=[principal["owner_sub"], owner["status_reason"]],
                      sources=[owner["source"]], path=path, reason=owner["status_reason"])
        for grant in grants:
            delegation = node("DELEGATION", grant["delegation_id"])
            status = adapters.delegation_status(reader, principal, grant)
            common = {"sources": [source("agent_delegations", grant["delegation_id"], reader.now, provenance="RUNTIME",
                                         content_sha256=grant["blueprint_sha256"])],
                      "path": path, "expires_at": claims.iso(grant["expires_at"])}
            if status[0] != "CURRENT":
                found.add("OWNER_CHANGED" if status[1] == "owner_changed" else "DELEGATION_INVALID", agent,
                          [delegation], pins=[grant["delegation_id"], *status], reason=status[1], **common)
            if claims.iso(grant["expires_at"]) <= soon:
                found.add("DELEGATION_EXPIRING", agent, [delegation], pins=[grant["delegation_id"]], **common)


# --- cross-domain ---

def _cross_domain(reader, found: _Findings, issuer, scopes):
    adapters.preload_blueprints(reader, found.account_id)
    adapters.preload_delegated(reader, found.account_id)
    for asset in _assets(reader, found.account_id):
        if asset["node"]["type"] == "MCP_SERVER":
            _server(reader, found, scopes, asset)
    for group in adapters.shared_credentials(reader, scopes):
        if found.account_id not in {row["account_id"] for row in group}:
            continue
        refs = sorted({(row["account_id"], row["upstream_url"]) for row in group})
        upstreams = [node("GATEWAY_UPSTREAM", f"{account_id}|{url}", url) for account_id, url in refs]
        found.add("UPSTREAM_CREDENTIAL_SHARED", upstreams[0], upstreams[1:],
                  pins=sorted({(row["credential_ref_key_id"], row["credential_ref"]) for row in group}),
                  sources=[adapters.upstream_source(row, provenance="RUNTIME") for row in group])
    owned = [principal for principal, grants in _principals(reader, found.account_id)
             if principal["owner_sub"] and grants]
    for principal in owned:
        _certified(reader, found, scopes, principal)
    adapters.preload_links(reader, issuer, {principal["owner_sub"] for principal in owned})
    for principal in owned:
        _owner(reader, found, issuer, scopes, principal)


def _tool_holders(reader, account_id: str) -> dict[str, dict[str, tuple[dict, list]]]:
    """By MCP server and agent: the agent, and its live delegations of that server's tools as (grant, tool nodes)."""
    def load():
        holders: dict[str, dict[str, tuple[dict, list]]] = {}
        for principal, grants in _principals(reader, account_id):
            for grant in grants:
                servers = [server["asset_id"] for server in adapters.blueprint_content(reader, grant)["mcp_servers"]]
                tools: dict[str, list] = {}
                for edges in adapters.providers(reader, account_id, servers, grant["tools"]).values():
                    for edge in edges:
                        tools.setdefault(edge["from"]["ref"], []).append(edge["to"])
                for server_ref, held in tools.items():
                    holders.setdefault(server_ref, {}).setdefault(
                        principal["principal_id"], (principal, []))[1].append((grant, held))
        return holders
    return reader.once(("holders", account_id), load)


def server_agents(reader, account_id: str, scopes: list[str], server_ref: str) -> list[dict]:
    """Every agent with a live delegation of one of this server's tools: whether the gateway would let it call
    them, whether it has, and whether anyone certified that access. Three different things."""
    used = reader.once(("exercised", account_id), lambda: adapters.exercised(reader, account_id))
    result = []
    for principal, grants in _tool_holders(reader, account_id).get(server_ref, {}).values():
        held, calls = [], []
        for grant, tools in grants:
            status, reason = adapters.delegation_status(reader, principal, grant)
            held.append({"delegation_id": grant["delegation_id"], "claim_status": status, "status_reason": reason,
                         "expires_at": claims.iso(grant["expires_at"]), "tools": sorted(tool["label"] for tool in tools)})
            calls += [used[key] for tool in tools if (key := (grant["delegation_id"], server_ref, tool["ref"])) in used]
        result.append({
            "agent": adapters.agent_node(reader, principal), "owner_sub": principal["owner_sub"], "delegations": held,
            "gateway": "ALLOWED" if any(item["claim_status"] == "CURRENT" for item in held) else "REFUSED",
            "certification": certification.coverage(reader, principal, scopes, {item["delegation_id"] for item in held}),
            "successful_calls": sum(item["calls"] for item in calls),
            "last_success_at": max((item["last_at"] for item in calls), default=None)})
    return sorted(result, key=lambda item: (item["agent"]["label"] or "", item["agent"]["ref"]))


def _affected(reader, account_id: str, scopes: list[str], server_ref: str) -> dict:
    """Counts and a short preview, so that a finding stays small however many agents there are."""
    found = server_agents(reader, account_id, scopes, server_ref)
    return {"total": len(found), "gateway_allows": sum(item["gateway"] == "ALLOWED" for item in found),
            "certified": sum(item["certification"] == "CERTIFIED" for item in found),
            "called": sum(item["successful_calls"] > 0 for item in found),
            "preview": [item["agent"] for item in found[:PREVIEW]]}


def _server(reader, found: _Findings, scopes, asset: dict):
    # shortcut: four queries per server, batch them when an account has hundreds of servers.
    configured = adapters.configured_identity(reader, found.account_id, asset["node"])
    identity = configured["to"]
    if adapters.hidden(identity, scopes):
        return  # as with a path, nothing hints that something was withheld
    declared = [configured["source"]] if configured["source"] else []
    if configured["claim_status"] != "CURRENT":
        found.add("SERVER_IDENTITY_UNKNOWN", asset["node"], sources=[asset["source"], *declared],
                  pins=[configured["status_reason"], configured["evidence_sha256"]], hops=[configured],
                  reason=configured["status_reason"],
                  affected_agents=_affected(reader, found.account_id, scopes, asset["node"]["ref"]))
    elif identity["type"] != "NON_AWS":
        exposure = adapters.iam_exposure(reader, identity)
        high = [pair for pair in exposure["pairs"]
                if SEVERITY_ORDER.get(pair[-1]["evidence"].get("grant_severity"), 0) >= _HIGH]
        if high:
            worst = max(high, key=lambda pair: (SEVERITY_ORDER[pair[-1]["evidence"]["grant_severity"]],
                                                pair[-1]["interpretation"] == "DEFINITE"))
            found.add("SERVER_HIGH_SEVERITY_IDENTITY", asset["node"], [identity],
                      pins=[configured["evidence_sha256"], sorted(hop["evidence_sha256"] for pair in high for hop in pair)],
                      sources=[asset["source"], *declared, *(hop["source"] for hop in worst)],
                      severity=(IAM_SCALE, worst[-1]["evidence"]["grant_severity"]),
                      confidence=worst[-1]["interpretation"], complete=not exposure["truncated"],
                      hops=[configured, *worst], path_kind="DECLARED_EXPOSURE", statements=len(high),
                      affected_agents=_affected(reader, found.account_id, scopes, asset["node"]["ref"]))


def _certified(reader, found: _Findings, scopes, principal: dict):
    """One finding per agent, however many approvals and new paths there are."""
    new, approvals = certification.beyond_approval(reader, principal, scopes)
    if not new:
        return
    worst = max(new, key=lambda path: SEVERITY_ORDER.get(path["hops"][-1]["evidence"].get("grant_severity"), 0))
    found.add("ACCESS_NOT_CERTIFIED", adapters.agent_node(reader, principal),
              pins=sorted({paths.access_key(path) for path in new}), hops=worst["hops"], path_kind=worst["path_kind"],
              severity=(IAM_SCALE, worst["hops"][-1]["evidence"].get("grant_severity") or "UNKNOWN"),
              sources=[*(source("agent_certification_items", item_id, decided_at, provenance="RUNTIME")
                         for item_id, decided_at in approvals),
                       *(hop["source"] for hop in worst["hops"][3:] if hop["source"])],
              path={"template": "E1", "subject": principal["principal_id"]}, new_paths=len(new))


def _owner(reader, found: _Findings, issuer, scopes, principal: dict):
    sub = principal["owner_sub"]
    agent, person = adapters.agent_node(reader, principal), adapters.human_node(issuer, sub)
    path = {"template": "T2", "subject": sub}
    held = source("agent_principals", principal["principal_id"], reader.now, provenance="RUNTIME")
    links = adapters.same_person(reader, issuer, sub, scopes)
    if not links:
        revoked = [link for link in adapters.visible_links(reader, issuer, sub, scopes)
                   if link["state"] == "REVOKED" and any(event["event"] == "CONFIRMED" for event in link["events"])]
        found.add("OWNER_IDENTITY_LINK_REVOKED" if revoked else "OWNER_IDENTITY_NOT_LINKED", agent, [person], path=path,
                  pins=sorted(link["link_id"] for link in revoked),
                  sources=[held, *(source("governance_identity_links", link["link_id"], link["events"][-1]["created_at"],
                                          provenance="DECLARED", confirmation="TWO_PEOPLE")
                                   for link in revoked)])

    def unknown(reason):
        found.unknown.append({"type": "OWNER_IDENTITY_DISABLED", "subject": agent, "reason": reason})

    users = [link for link in links if link["to"]["type"] == "IDC_USER" and claims.supports_current(link)]
    if not users:
        return unknown("no_identity_center_link_in_scope")
    for link in users:
        seen = adapters.directory_user(reader, link["to"]["ref"], scopes)
        if seen is None:
            unknown("not_in_a_current_directory_in_scope")
        elif seen["user_status"] is None:
            unknown("status_not_reported")
        elif seen["user_status"] == "DISABLED":
            found.add("OWNER_IDENTITY_DISABLED", agent, [person, link["to"]], hops=[link], path=path,
                      pins=[link["evidence_sha256"], "DISABLED"],
                      sources=[held, link["source"], source(
                          "identity_center_directory_users", link["to"]["ref"], seen["published_at"],
                          provenance="COLLECTED", snapshot_id=seen["snapshot_id"])])


_RUN = {"IAM": _iam, "AI": _ai, "CROSS_DOMAIN": _cross_domain}


def compute(reader, issuer: str, account_id: str, scopes: list[str], producer: str | None = None) -> dict:
    """Every finding of one account that the caller may see in full, in a fixed order."""
    found = _Findings(account_id)
    for name in [producer] if producer else PRODUCERS:
        _RUN[name](reader, found, issuer, scopes)
    # Severity orders findings only inside one type, which has one scale.
    found.found.sort(key=lambda item: (
        PRODUCERS.index(item["producer"]), item["type"],
        -SEVERITY_ORDER.get((item["severity"] or {}).get("value"), 0), item["finding_key"]))
    return {"findings": found.found, "unknown": found.unknown, "truncated": found.truncated}


# --- acknowledgements ---

def with_acknowledgements(reader, findings: list[dict]) -> list[dict]:
    """Each finding with its latest acknowledgement of exactly this evidence, or None."""
    latest = {}
    if findings:
        keys = [item["finding_key"] for item in findings]
        for key, digest, actor_sub, note, at in reader.rows(f"""SELECT finding_key,evidence_sha256,actor_sub,note,
                acknowledged_at FROM governance_finding_acknowledgements WHERE finding_key IN ({','.join('?' * len(keys))})
                ORDER BY acknowledged_at,acknowledgement_id""", keys):
            latest[key, digest] = {"actor_sub": actor_sub, "note": note, "acknowledged_at": at}
    return [{**item, "acknowledgement": latest.get((item["finding_key"], item["evidence_sha256"]))} for item in findings]


def acknowledge(conn, finding: dict, actor_sub: str, note: str):
    if not actor_sub or not note.strip():
        raise ValueError("An acknowledgement needs an actor and a note")
    db.execute(conn.cursor(), """INSERT INTO governance_finding_acknowledgements
        (acknowledgement_id,finding_key,evidence_sha256,account_id,actor_sub,note,acknowledged_at)
        VALUES (?,?,?,?,?,?,?)""",
        (str(uuid.uuid4()), finding["finding_key"], finding["evidence_sha256"], finding["account_id"], actor_sub,
         note.strip(), datetime.now(timezone.utc).isoformat(timespec="microseconds")))


# --- freshness ---

def freshness(reader, account_id: str) -> list[dict]:
    """How current each source of one account is, including IAM sources that never published."""
    result = []
    heads = {scope: {"attempt_id": attempt, "status": status} for scope, attempt, status in reader.rows(
        """SELECT h.source_scope,h.attempt_id,d.status FROM source_attempt_heads h
        JOIN discovery_runs d ON d.run_id=h.attempt_id WHERE h.account_id=?""", (account_id,))}
    for scope in (*sorted(evidence.CAMPAIGN_SCOPES), evidence.IDENTITY_CENTER_DIRECTORY_SCOPE):
        published = adapters.publication(reader, account_id, scope)
        status, reason = published["status"] if published else ("UNKNOWN", "never_published")
        result.append({
            "domain": "IAM", "source": scope, "name": scope,
            "last_complete_at": claims.iso(published["published_at"]) if published else None,
            "current_publication": published["snapshot_id"] if published else None, "latest_attempt": heads.get(scope),
            "window_hours": config.get_max_discovery_age_hours(), "status": status, "status_reason": reason})
    window = config.get_ai_inventory_max_age_hours()
    for source_id, kind, name, observed_at, observation_id in reader.rows(
            """SELECT s.source_id,s.source_type,s.name,s.last_observed_at,o.observation_id FROM ai_asset_sources s
            LEFT JOIN ai_asset_observations o ON o.source_id=s.source_id AND o.observed_at=s.last_observed_at
            WHERE s.account_id=? ORDER BY s.source_type,s.name""", (account_id,)):
        status, reason = ("UNKNOWN", "never_published") if not observed_at else claims.derive_status(
            stale=None if claims.fresh(observed_at, reader.now, window) else "freshness_window_elapsed")
        result.append({
            "domain": "AI", "source": source_id, "name": f"{kind}: {name}",
            "last_complete_at": claims.iso(observed_at) if observed_at else None,
            # Failed AI discoveries are not recorded anywhere, so no later attempt can be reported.
            "current_publication": observation_id, "latest_attempt": None,
            "window_hours": window, "status": status, "status_reason": reason})
    return result
