"""Edges of the read model, computed from existing tables (docs/unified-governance.md, section 8).

Every function reads through one Reader: one database snapshot and one request time, so a scan
or revocation that commits during an evaluation cannot appear in half of it.
"""

import contextlib
import json
import os
import re
from datetime import datetime, timezone
from fnmatch import fnmatchcase

from common import config, evidence, repo
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import claims, gateway_config, identity_links, runtime_identity
from common.governance.claims import derive_status, hop, missing, node, source

MAX_CANDIDATES = 500
IAM_GRANT_TYPES = ("DIRECT_MANAGED", "DIRECT_INLINE", "GROUP_MANAGED", "GROUP_INLINE", "ROLE_MANAGED", "ROLE_INLINE")


class Reader:
    def __init__(self, conn, now: datetime):
        self.conn, self.now, self._cache = conn, now, {}

    def once(self, key, load):
        if key not in self._cache:
            self._cache[key] = load()
        return self._cache[key]

    def put(self, key, value):
        self._cache.setdefault(key, value)

    def rows(self, sql: str, params) -> list:
        cur = self.conn.cursor()
        db.execute(cur, sql, params)
        return cur.fetchall()


@contextlib.contextmanager
def read_snapshot():
    """Consistency boundary (9.4): everything read inside sees the same committed state."""
    with db.read_snapshot() as conn:
        yield Reader(conn, datetime.now(timezone.utc))


def _marks(values) -> str:
    return ",".join("?" * len(values))


def publication(reader: Reader, account_id: str, scope: str) -> dict | None:
    """The current publication and its status; CURRENT exactly when a campaign could use it."""
    def load():
        row = repo.published_snapshot(reader.conn, account_id, scope)
        if row is None:
            return None
        snapshot_id, published_at, run_status, _, coverage, _ = row
        invalid = reader.rows("SELECT 1 FROM evidence_invalidations WHERE snapshot_id=? LIMIT 1", (snapshot_id,))
        complete = run_status == "COMPLETE" and json.loads(coverage).get("complete_for_declared_scope")
        stale = ("newer_attempt_unpublished" if repo.source_attempt_head(reader.conn, account_id, scope) != snapshot_id
                 else "publication_incomplete" if not complete
                 else None if claims.fresh(published_at, reader.now, config.get_max_discovery_age_hours())
                 else "freshness_window_elapsed")
        return {"snapshot_id": snapshot_id, "published_at": published_at,
                "status": derive_status(invalidated="evidence_invalidated" if invalid else None, stale=stale)}
    return reader.once(("publication", account_id, scope), load)


# --- live authority (5.5) ---

def preload(reader: Reader, account_id: str, principals: list[dict]):
    """Read all these agents' rows at once. The functions below then find them loaded and apply the same rules."""
    names = dict(reader.rows(f"""SELECT a.asset_id,a.external_id FROM ai_assets a {inventory.CURRENT.format(t='a')}
        AND a.asset_id IN (SELECT agent_asset_id FROM agent_principals WHERE account_id=?)""", (account_id, account_id)))
    listed = agents.inventory_agents(reader.conn, account_id)
    acceptances = delegations.owner_acceptances(reader.conn, account_id)
    grants: dict[str, list] = {}
    for grant in delegations.live(reader.conn, account_id, claims.iso(reader.now)):
        grants.setdefault(grant["principal_id"], []).append(grant)
    for principal in principals:
        key, asset_id = principal["principal_id"], principal["agent_asset_id"]
        reader.put(("principal", key), principal)
        reader.put(("agent", key), [(names[asset_id],)] if asset_id in names else [])
        reader.put(("listed", key), listed.get(asset_id))
        reader.put(("acceptances", key), acceptances.get(key, []))
        reader.put(("delegations", key), grants.get(key, []))


def preload_blueprints(reader: Reader, account_id: str):
    for blueprint_id, state in reader.once(
            ("blueprints", account_id), lambda: blueprints.check_all_effective(reader.conn, account_id)).items():
        reader.put(("blueprint", blueprint_id), state)


def preload_delegated(reader: Reader, account_id: str):
    """What every live delegation needs: Blueprint contents, and the tools each server provides."""
    for blueprint_id, version, content in reader.rows("""SELECT blueprint_id,version,content FROM blueprint_versions
            WHERE account_id=? AND status='PUBLISHED'""", (account_id,)):
        reader.put(("content", blueprint_id, version), json.loads(content))
    provided: dict[str, list] = {}
    for row in _provided_rows(reader, account_id):
        provided.setdefault(row[1], []).append(row)
    disputes = {key for key, review in blueprints.latest_attestations(reader.conn, account_id).items()
                if review["disposition"] == "DISPUTED"}
    reader.put(("provided", account_id), (provided, disputes))


def preload_links(reader: Reader, issuer: str, subs: set[str]):
    for sub, links in identity_links.for_people(reader.conn, issuer, sorted(subs)).items():
        reader.put(("links", issuer, sub), links)


def principal_row(reader: Reader, account_id: str, principal_id: str) -> dict | None:
    return reader.once(("principal", principal_id), lambda: agents.load(reader.conn, account_id, principal_id))


def blueprint_content(reader: Reader, grant: dict) -> dict:
    """The Blueprint version a delegation names."""
    key = (grant["blueprint_id"], grant["blueprint_version"])
    return reader.once(("content", *key), lambda: blueprints.load_version(
        reader.conn, grant["account_id"], *key)["content"])


def _listed(reader: Reader, principal: dict) -> dict | None:
    return reader.once(("listed", principal["principal_id"]), lambda: agents.inventory_agent(
        reader.conn, principal["account_id"], principal["agent_asset_id"]))


def agent_node(reader: Reader, principal: dict) -> dict:
    names = reader.once(("agent", principal["principal_id"]), lambda: reader.rows(
        f"SELECT a.external_id FROM ai_assets a {inventory.CURRENT.format(t='a')} AND a.asset_id=? LIMIT 1",
        (principal["account_id"], principal["agent_asset_id"])))
    return node("AGENT_PRINCIPAL", principal["principal_id"], names[0][0] if names else None)


def accountable_owner(reader: Reader, principal: dict) -> dict:
    agent, owner = agent_node(reader, principal), principal["owner_sub"]
    decommissioned = "principal_decommissioned" if principal["status"] == "DECOMMISSIONED" else None
    if not owner:
        return {**missing("ACCOUNTABLE_OWNER", None, decommissioned or "owner_pending"), "to": agent}
    listed = _listed(reader, principal)
    status = derive_status(
        invalidated=None if listed and owner in listed["user_owners"] else "owner_not_in_inventory",
        historical=decommissioned)
    return hop("ACCOUNTABLE_OWNER", human_node(os.getenv("OIDC_ISSUER", "").strip(), owner), agent, status,
               source=source("agent_principals", principal["principal_id"], reader.now, provenance="RUNTIME"),
               pins=(principal["principal_id"], owner))


def live_delegations(reader: Reader, principal: dict) -> list[dict]:
    """Neither revoked nor expired. Ended ones cannot return, so like removed grants they leave the path."""
    return reader.once(("delegations", principal["principal_id"]), lambda: delegations.live(
        reader.conn, principal["account_id"], claims.iso(reader.now), principal["principal_id"]))


def blueprint_state(reader: Reader, account_id: str, blueprint_id: str) -> dict:
    return reader.once(("blueprint", blueprint_id), lambda: blueprints.check_effective(
        reader.conn, account_id, blueprint_id))


def delegation_status(reader: Reader, principal: dict, grant: dict) -> tuple[str, str | None]:
    """CURRENT exactly when the PDP would accept this delegation with a valid credential."""
    account_id = grant["account_id"]
    if grant["status"] != "ACTIVE":
        return derive_status(invalidated="delegation_revoked")
    key = principal["principal_id"]
    acceptances = reader.once(("acceptances", key), lambda: delegations.owner_acceptances(
        reader.conn, account_id, key).get(key, []))
    if not delegations.same_tenure(grant, principal, acceptances):
        return derive_status(invalidated="owner_changed")
    if agents.principal_problems(principal, _listed(reader, principal)):
        return derive_status(invalidated="principal_not_effective")
    published = blueprint_state(reader, account_id, grant["blueprint_id"])
    if (published["version"], published.get("content_sha256")) != (
            grant["blueprint_version"], grant["blueprint_sha256"]):
        return derive_status(invalidated="blueprint_version_replaced")
    if not published["effective"]:
        return derive_status(invalidated="blueprint_not_effective")
    return derive_status(historical="delegation_expired" if claims.parse_time(
        grant["expires_at"]) <= reader.now else None)


def delegated(reader: Reader, principal: dict, grant: dict, status, tool: dict, mode: str | None) -> dict:
    return hop("DELEGATED", agent_node(reader, principal), tool, status,
               source=source("agent_delegations", grant["delegation_id"], reader.now, provenance="RUNTIME",
                             content_sha256=grant["blueprint_sha256"]),
               pins=(grant["delegation_id"], grant["blueprint_sha256"], mode),
               evidence={"mode": mode, "expires_at": grant["expires_at"], "blueprint_id": grant["blueprint_id"],
                         "blueprint_version": grant["blueprint_version"]})


def exercised(reader: Reader, account_id: str, principal_id: str | None = None) -> dict[tuple[str, str, str], dict]:
    """Successful gateway calls (9.5) by the exact delegation that allowed them, server and tool.

    Without an agent, every agent's in the account. A call never counts for another delegation of the same tool.
    """
    where, params = (" AND principal_id=?", (account_id, principal_id)) if principal_id else ("", (account_id,))
    return {tuple(key): {"calls": calls, "last_at": claims.iso(last)} for *key, calls, last in reader.rows(
        f"""SELECT delegation_id,server_asset_id,tool_asset_id,successful_calls,last_success_at
            FROM agent_tool_exercise WHERE account_id=?{where}""", params)}


# --- AI inventory ---

def inventory_provenance(source_type: str) -> dict:
    """The inventory holds what people typed in beside what discovery found."""
    return {"provenance": "DECLARED", "confirmation": "ONE_PERSON"} if source_type == "MANUAL" else {
        "provenance": "COLLECTED"}


def _provided_rows(reader: Reader, account_id: str, where: str = "", params=()) -> list:
    """Sightings of tools at servers, newest first."""
    return reader.rows(f"""SELECT r.from_asset_id,r.to_asset_id,sv.external_id,sv.content_sha256,
            tl.external_id,tl.content_sha256,o.observation_id,o.observed_at,o.observation_sha256,s.source_type
        FROM ai_asset_relationships r
        JOIN ai_assets sv ON sv.observation_id=r.observation_id AND sv.asset_id=r.from_asset_id
        JOIN ai_assets tl ON tl.observation_id=r.observation_id AND tl.asset_id=r.to_asset_id
        {inventory.CURRENT.format(t='r')} AND r.relation='PROVIDES_TOOL' {where}
        ORDER BY o.observed_at DESC,o.observation_id""", [account_id, *params])


def providers(reader: Reader, account_id: str, server_ids: list[str], tool_ids: list[str]) -> dict[str, list[dict]]:
    """PROVIDES_TOOL hops by tool, only from servers the delegated Blueprint pins."""
    if not server_ids or not tool_ids:
        return {}
    loaded = reader.once(("provided", account_id), lambda: None)
    if loaded:
        by_tool, disputes = loaded
        rows = [row for tool_id in tool_ids for row in by_tool.get(tool_id, []) if row[0] in server_ids]
    else:
        rows = _provided_rows(
            reader, account_id, f"AND r.from_asset_id IN ({_marks(server_ids)}) AND r.to_asset_id IN ({_marks(tool_ids)})",
            [*server_ids, *tool_ids])
        disputes = _disputed_tools(reader, account_id, {(row[1], row[5]) for row in rows})
    result: dict[str, list[dict]] = {}
    seen = set()
    for server_id, tool_id, server, server_sha, tool, tool_sha, observation, observed_at, digest, source_type in rows:
        if (server_id, tool_id) in seen:  # newest sighting of the same edge wins
            continue
        seen.add((server_id, tool_id))
        fresh = claims.fresh(observed_at, reader.now, config.get_ai_inventory_max_age_hours())
        status = derive_status(disputed="tool_attestation_disputed" if (tool_id, tool_sha) in disputes else None,
                               stale=None if fresh else "freshness_window_elapsed")
        result.setdefault(tool_id, []).append(hop(
            "PROVIDES_TOOL", node("MCP_SERVER", server_id, server), node("TOOL", tool_id, tool), status,
            source=source("ai_asset_relationships", f"{server_id}:PROVIDES_TOOL:{tool_id}", observed_at,
                          observation_id=observation, content_sha256=digest, **inventory_provenance(source_type)),
            pins=(server_sha, tool_sha)))
    return result


def _disputed_tools(reader: Reader, account_id: str, contracts: set) -> set:
    """Tools whose latest attestation of exactly this contract is a dispute."""
    if not contracts:
        return set()
    ids = sorted({tool_id for tool_id, _ in contracts})
    latest = {}
    for tool_id, digest, disposition in reader.rows(f"""SELECT tool_asset_id,tool_content_sha256,disposition
            FROM ai_tool_attestations WHERE account_id=? AND tool_asset_id IN ({_marks(ids)})
            ORDER BY attested_at,attestation_id""", [account_id, *ids]):
        latest[(tool_id, digest)] = disposition
    return {contract for contract in contracts if latest.get(contract) == "DISPUTED"}


def configured_identity(reader: Reader, account_id: str, server: dict) -> dict:
    """The declared upstream identity, or why the declaration cannot be used (7.3)."""
    edge = "CONFIGURED_TO_AUTHENTICATE_AS"

    def load():
        claim = runtime_identity.active_claim(reader.conn, account_id, edge, server["ref"])
        if claim is None:
            return missing(edge, server, "not_declared")
        kind, arn = claim["target_type"], claim["target_ref"]
        reason = None
        if kind != "NON_AWS":
            pinned = claim["pinned_principal_id"]
            found = runtime_identity.resolve_arn(reader.conn, kind, arn) if pinned else None
            reason = ("not_resolved_at_declaration" if not pinned else "declared_arn_unresolved" if not found
                      else "declared_principal_replaced" if found != pinned else None)
        if not reason and runtime_identity.server_urls(
                reader.conn, account_id, server["ref"]) != {claim["pinned_server_url"]}:
            reason = "server_endpoint_changed"
        ref = None if reason else arn if kind == "NON_AWS" else (
            f"{evidence.account_from_arn(arn)}:{claim['pinned_principal_id']}")
        return hop(edge, server, node(kind, ref, arn), ("UNKNOWN", reason) if reason else ("CURRENT", None),
                   pins=(claim["claim_id"],),
                   source=source("governance_runtime_identity_claims", claim["claim_id"], claim["declared_at"],
                                 provenance="DECLARED", confirmation="ONE_PERSON"),
                   evidence={"declared_by": claim["declared_by"], "declared_at": claim["declared_at"]})
    return reader.once((edge, account_id, server["ref"]), load)


# --- IAM evidence ---

def _statement_interpretation(codes: set) -> str:
    """Section 8.2 for one Allow statement, from the codes the assessment stored."""
    if codes & {"UNSUPPORTED_NOTACTION"}:
        codes = codes - {"MALFORMED_OR_MISSING_ACTION"}
    if codes & {"UNSUPPORTED_NOTRESOURCE"}:
        codes = codes - {"MALFORMED_OR_MISSING_RESOURCE"}
    if any(code.startswith("MALFORMED") for code in codes) or codes & {
            "UNEXPECTED_PRINCIPAL", "UNSUPPORTED_NOTPRINCIPAL"}:
        return "UNANALYZABLE"
    if codes & {"CONDITION_PRESENT", "UNSUPPORTED_NOTACTION", "UNSUPPORTED_NOTRESOURCE"}:
        return "POSSIBLE"
    return "DEFINITE"


def _statements(row: dict, status, policy: dict, policy_ref: str) -> tuple[list[dict], bool]:
    """STATEMENT_MATCH hops of one grant, and whether its document contains a Deny."""
    if not row["assessment"]:
        return [missing("STATEMENT_MATCH", policy, "not_assessed")], False
    assessment = json.loads(row["assessment"])
    severity = assessment["risk_severity"]
    document = json.loads(row["policy_document"] or "null")
    texts = document.get("Statement") if isinstance(document, dict) else None
    texts = texts if isinstance(texts, list) else [texts]
    refs = [ref for ref in assessment["statement_refs"] if ref["effect"] == "Allow"]
    broken = [{"statement_index": item["statement_index"], "reason_codes": ["MALFORMED_STATEMENT"]}
              for item in assessment["evidence_completeness"]["unsupported_constructs"]
              if item["construct"] in ("Statement", "Effect")]
    if row["evidence_status"] != "COMPLETE" or not (assessment["statement_refs"] or broken):
        # The document itself is missing or unreadable, so no single statement can be named.
        broken.append({"statement_index": None, "reason_codes": ["MALFORMED_DOCUMENT", *assessment["reason_codes"]]})
    hops = []
    for ref in [*refs, *broken]:
        index = ref["statement_index"]
        hops.append(hop(
            "STATEMENT_MATCH", policy, node("STATEMENT", f"{policy_ref}#{'document' if index is None else index}",
                                            ref.get("sid")),
            status, interpretation=_statement_interpretation(set(ref["reason_codes"])),
            pins=(row["policy_sha256"], index, evidence.POLICY_RULE_VERSION, severity),
            source=source("grant_risk_assessments", row["assessment_id"], row["assessed_at"],
                          snapshot_id=row["snapshot_id"], observation_id=row["observation_id"],
                          content_sha256=row["policy_sha256"], provenance="ASSESSED"),
            # The stored severity is for the whole grant; no per-statement severity exists.
            evidence={"grant_severity": severity, "rule_version": evidence.POLICY_RULE_VERSION,
                      "matched_actions": ref.get("matched_actions", []), "reason_codes": ref["reason_codes"],
                      "statement": texts[index] if index is not None else None}))
    return hops, any(ref["effect"] == "Deny" for ref in assessment["statement_refs"])


def _exposure(reader: Reader, holder: dict, account_id: str, principal_id: str, scope: str,
              grant_types: tuple, edge_type: str) -> dict:
    """[grant, STATEMENT_MATCH] pairs one principal holds in one account's current publication."""
    def load():
        published = publication(reader, account_id, scope)
        status, snapshot_id = published["status"], published["snapshot_id"]
        keys = ("grant_id", "grant_type", "source_id", "source_name", "attachment_id", "policy_id", "policy_name",
                "policy_version", "policy_sha256", "policy_document", "observation_id", "observed_at",
                "evidence_status", "principal_name", "assessment_id", "assessment", "assessed_at")
        rows = [dict(zip(keys, row), snapshot_id=snapshot_id) for row in reader.rows(f"""SELECT
                gp.grant_id,gp.grant_type,gp.source_id,go.source_name,gp.attachment_id,gp.policy_id,go.policy_name,
                go.policy_version,go.policy_sha256,go.policy_document,go.observation_id,go.observed_at,
                go.evidence_status,go.principal_name,gra.assessment_id,gra.evidence,gra.assessed_at
            FROM grant_paths gp JOIN grant_observations go ON go.grant_id=gp.grant_id AND go.snapshot_id=?
            LEFT JOIN grant_risk_assessments gra ON gra.observation_id=go.observation_id AND gra.rule_version=?
            WHERE gp.account_id=? AND gp.principal_id=? AND gp.grant_type IN ({_marks(grant_types)})
            ORDER BY gp.grant_id LIMIT ?""",
            [snapshot_id, evidence.POLICY_RULE_VERSION, account_id, principal_id, *grant_types,
             MAX_CANDIDATES + 1])]
        pairs, deny = [], False
        for row in rows[:MAX_CANDIDATES]:
            policy_ref = f"{row['policy_id']}@{row['policy_sha256']}"
            granted = node("ACCOUNT_ASSIGNMENT", f"{row['source_id']}|{row['attachment_id']}", row["policy_name"]) \
                if edge_type == "IDC_ASSIGNMENT" else node("POLICY_VERSION", policy_ref, row["policy_name"])
            grant = hop(edge_type, holder, granted, status, pins=(row["grant_id"], row["policy_sha256"]),
                        source=source("grant_observations", row["observation_id"], row["observed_at"],
                                      snapshot_id=snapshot_id, observation_id=row["observation_id"],
                                      content_sha256=row["policy_sha256"], provenance="COLLECTED"),
                        evidence={"account_id": account_id, "grant_id": row["grant_id"],
                                  "grant_type": row["grant_type"], "source_id": row["source_id"],
                                  "source_name": row["source_name"], "policy_version": row["policy_version"]})
            statements, has_deny = _statements(row, status, granted, policy_ref)
            deny = deny or has_deny
            pairs += [[grant, statement] for statement in statements]
        return {"pairs": pairs, "deny": deny, "rows": len(rows), "truncated": len(rows) > MAX_CANDIDATES,
                "principal_name": rows[0]["principal_name"] if rows else None}
    return reader.once((edge_type, account_id, principal_id), load)


def iam_exposure(reader: Reader, identity: dict) -> dict:
    """What one resolved IAM identity holds, or an UNKNOWN grant if nothing usable was observed."""
    account_id, principal_id = identity["ref"].split(":", 1)
    # ROLE_TRUST rows carry the role itself as principal; they are not permissions of the role.
    found = _exposure(reader, identity, account_id, principal_id, runtime_identity.SCOPES[identity["type"]],
                      IAM_GRANT_TYPES, "IAM_GRANT")
    if found["pairs"]:
        return found
    reason = ("no_allow_statement_observed" if found["rows"] else "no_pinned_observation"
              if identity["type"] == "IAM_USER" else "no_identity_policy_observed")
    return {**found, "pairs": [[missing("IAM_GRANT", identity, reason)]]}


def _accounts(reader: Reader, scope: str, scopes: list[str]) -> list[str]:
    """Accounts that publish this source and that the caller may see."""
    return [row[0] for row in reader.rows(
        "SELECT account_id FROM source_publications WHERE source_scope=? ORDER BY account_id", (scope,))
        if in_scope(row[0], scopes)]


def in_scope(account_id: str, scopes: list[str]) -> bool:
    return "*" in scopes or account_id in scopes


def hidden(identity: dict | None, scopes: list[str]) -> bool:
    """Whether a declared identity lies in an account the caller may not see."""
    return bool(identity) and identity["type"] != "NON_AWS" and not in_scope(
        evidence.account_from_arn(identity["label"]), scopes)


# --- gateway credentials (7.4); never part of an agent or human path ---

def _upstreams(reader: Reader) -> list[dict]:
    # shortcut: a deployment ID that is retired keeps its last state, record its removal if that misleads.
    return reader.once("upstreams", lambda: [
        row for row in gateway_config.latest(reader.conn) if row["event"] == "CONFIGURED"])


def upstream_source(row: dict, **known) -> dict:
    """The same row holds an identity an operator typed in and a credential reference the gateway worked out itself."""
    return source("gateway_upstream_config_events", "|".join(
        str(row[key]) for key in ("deployment_id", "account_id", "upstream_url", "seq")), row["recorded_at"], **known)


def upstream_identities(reader: Reader, scopes: list[str]) -> list[dict]:
    """The service identity each gateway deployment is configured to present, per upstream the caller may see."""
    hops = []
    for row in _upstreams(reader):
        if not in_scope(row["account_id"], scopes):
            continue
        ref = f"{row['deployment_id']}|{row['account_id']}|{row['upstream_url']}"
        upstream, identity = node("GATEWAY_UPSTREAM", ref, row["upstream_url"]), row["declared_identity"]
        service = node("SERVICE_IDENTITY", identity, identity) if identity else None
        reason = ("identity_not_declared" if not identity
                  else "credential_ref_not_recorded" if not row["credential_ref"] else None)
        hops.append({**missing("UPSTREAM_IDENTITY", upstream, reason), "to": service} if reason else hop(
            "UPSTREAM_IDENTITY", upstream, service, derive_status(),
            source=upstream_source(row, provenance="DECLARED", confirmation="CONFIGURATION"),
            pins=(ref, identity, row["credential_ref_key_id"], row["credential_ref"]),
            evidence={"account_id": row["account_id"], "credential_ref_key_id": row["credential_ref_key_id"]}))
    return hops


def shared_credentials(reader: Reader, scopes: list[str]) -> list[list[dict]]:
    """Events of upstreams that use one credential, only where the caller may see every account in the group."""
    groups: dict[tuple, list] = {}
    for row in _upstreams(reader):
        if row["credential_ref"]:
            groups.setdefault((row["credential_ref_key_id"], row["credential_ref"]), []).append(row)
    return [group for group in groups.values() if len({(row["account_id"], row["upstream_url"]) for row in group}) > 1
            and all(in_scope(row["account_id"], scopes) for row in group)]


# --- role trust (8.3) ---

def _trust_principals(statement: dict) -> list[str]:
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    values = principal.get("AWS", []) if isinstance(principal, dict) else []
    return values if isinstance(values, list) else [values]


def _covers(patterns, value: str) -> bool:
    """IAM wildcards: * and ? only."""
    return any(isinstance(pattern, str) and fnmatchcase(value, pattern.replace("[", "[[]"))
               for pattern in (patterns if isinstance(patterns, list) else [patterns]))


def _assumes(statement: dict) -> bool:
    actions = statement.get("Action", [])
    actions = actions if isinstance(actions, list) else [actions]
    return "NotAction" in statement or _covers([str(action).lower() for action in actions], "sts:assumerole")


def trust_interpretation(document, caller: dict, target_account: str, may_assume: bool) -> str | None:
    """Whether this trust document lets the caller assume the role; None if it does not name the caller.

    may_assume: the caller holds an unconditional Allow for sts:AssumeRole covering this role.
    """
    account_id, unique_id = caller["ref"].split(":", 1)
    statements = document.get("Statement", []) if isinstance(document, dict) else []
    statements = [item for item in (statements if isinstance(statements, list) else [statements])
                  if isinstance(item, dict)]
    found = None
    for statement in statements:
        if statement.get("Effect") != "Allow" or not _assumes(statement):
            continue
        principals = _trust_principals(statement)
        exact = caller["label"] in principals or unique_id in principals
        whole_account = any(value == account_id or re.fullmatch(rf"arn:aws[a-z-]*:iam::{account_id}:root", str(value))
                            for value in principals)
        session = any(re.fullmatch(rf"arn:aws[a-z-]*:sts::{account_id}:assumed-role/"
                                   rf"{re.escape(caller['label'].rsplit('/', 1)[-1])}/.+", str(value))
                      for value in principals) and caller["type"] == "IAM_ROLE"
        if not (exact or whole_account or session or "*" in principals or "NotPrincipal" in statement):
            continue
        definite = (exact and account_id == target_account) or ((exact or whole_account) and may_assume)
        if definite and not statement.get("Condition") and "NotAction" not in statement:
            found = "DEFINITE"
        found = found or "POSSIBLE"
    if found and any(statement.get("Effect") == "Deny" for statement in statements):
        return "POSSIBLE"
    return found


def role_trusts(reader: Reader, caller: dict, scopes: list[str]) -> tuple[list[dict], bool]:
    """ROLE_TRUST hops from one IAM identity to roles in accounts the caller may see, and whether capped."""
    def load():
        account_id, unique_id = caller["ref"].split(":", 1)
        held = iam_exposure(reader, caller)["pairs"]
        allows = [pair[1]["evidence"]["statement"] for pair in held
                  if len(pair) == 2 and all(claims.supports_current(item) for item in pair)]
        hops, truncated = [], False
        for target_account in _accounts(reader, evidence.IAM_ROLE_POLICY_SCOPE, scopes):
            published = publication(reader, target_account, evidence.IAM_ROLE_POLICY_SCOPE)
            # Only documents that could name the caller: by account, by unique ID, by wildcard or by exclusion.
            rows = reader.rows("""SELECT gp.principal_id,go.principal_arn,go.observation_id,go.observed_at,
                    go.policy_sha256,go.policy_document,gp.grant_id
                FROM grant_observations go JOIN grant_paths gp ON gp.grant_id=go.grant_id
                WHERE go.snapshot_id=? AND gp.grant_type='ROLE_TRUST' AND (go.policy_document LIKE ?
                    OR go.policy_document LIKE ? OR go.policy_document LIKE ? OR go.policy_document LIKE ?)
                ORDER BY gp.grant_id LIMIT ?""",
                (published["snapshot_id"], f"%{account_id}%", f"%{unique_id}%", '%"*"%', '%"NotPrincipal"%',
                 MAX_CANDIDATES + 1))
            truncated = truncated or len(rows) > MAX_CANDIDATES
            for role_id, arn, observation_id, observed_at, digest, document, grant_id in rows[:MAX_CANDIDATES]:
                if (target_account, role_id) == (account_id, unique_id):
                    continue
                may_assume = any(_assumes(item) and _covers(item.get("Resource", []), arn) for item in allows)
                interpretation = trust_interpretation(json.loads(document), caller, target_account, may_assume)
                if interpretation:
                    hops.append(hop(
                        "ROLE_TRUST", caller, node("IAM_ROLE", f"{target_account}:{role_id}", arn), published["status"],
                        interpretation=interpretation, pins=(grant_id, digest),
                        source=source("grant_observations", observation_id, observed_at,
                                      snapshot_id=published["snapshot_id"], observation_id=observation_id,
                                      content_sha256=digest, provenance="ASSESSED"),
                        evidence={"caller_may_assume": may_assume}))
        return hops, truncated
    return reader.once(("trust", caller["ref"]), load)


# --- people (6.4) and Identity Center ---

def human_node(issuer: str, sub: str) -> dict:
    return node("HUMAN", f"{issuer}|{sub}", sub)


def visible_links(reader: Reader, issuer: str, sub: str, scopes: list[str]) -> list[dict]:
    """A person's links in any state. An IAM user belongs to one account; an Identity Center user does not."""
    return [link for link in reader.once(("links", issuer, sub), lambda: identity_links.for_person(reader.conn, issuer, sub))
            if link["target_type"] != "IAM_USER" or in_scope(link["account_id"], scopes)]


def same_person(reader: Reader, issuer: str, sub: str, scopes: list[str]) -> list[dict]:
    """Confirmed links of one person. Revoked and unconfirmed links produce no edge."""
    hops = []
    for link in visible_links(reader, issuer, sub, scopes):
        if link["state"] not in ("CONFIRMED", "DISPUTED"):
            continue
        confirmed = [event for event in link["events"] if event["event"] == "CONFIRMED"]
        if not confirmed:
            continue
        hops.append(hop(
            "SAME_PERSON", human_node(issuer, sub), node(link["target_type"], link["target_ref"], link["target_label"]),
            derive_status(disputed="link_disputed" if link["state"] == "DISPUTED" else None), pins=(link["link_id"],),
            source=source("governance_identity_links", link["link_id"], confirmed[0]["created_at"],
                          snapshot_id=link["snapshot_id"], provenance="DECLARED", confirmation="TWO_PEOPLE"),
            evidence={"proposed_by": link["events"][0]["actor_sub"], "confirmed_by": confirmed[0]["actor_sub"]}))
    return hops


def directory_user(reader: Reader, principal_id: str, scopes: list[str]) -> dict | None:
    """An Identity Center user in the newest current directory publication the caller may see."""
    found = []
    for account_id in _accounts(reader, evidence.IDENTITY_CENTER_DIRECTORY_SCOPE, scopes):
        published = publication(reader, account_id, evidence.IDENTITY_CENTER_DIRECTORY_SCOPE)
        if published["status"][0] == "CURRENT":
            snapshot_id = published["snapshot_id"]
            users = reader.once(("directory", snapshot_id), lambda: dict(reader.rows(
                "SELECT principal_id,user_status FROM identity_center_directory_users WHERE snapshot_id=?",
                (snapshot_id,))))
            if principal_id in users:
                found.append({"user_status": users[principal_id], "snapshot_id": snapshot_id,
                              "published_at": published["published_at"]})
    return max(found, key=lambda row: claims.parse_time(row["published_at"]), default=None)


def idc_exposure(reader: Reader, user: dict, scopes: list[str]) -> list[tuple[list[dict], dict]]:
    """(hops before the assignment, assignment exposure) for each way an Identity Center user holds access."""
    result = []

    def held(holder, account_id):
        return _exposure(reader, holder, account_id, holder["ref"], evidence.IDENTITY_CENTER_SCOPE,
                         ("IDENTITY_CENTER_ASSIGNMENT",), "IDC_ASSIGNMENT")

    for account_id in _accounts(reader, evidence.IDENTITY_CENTER_SCOPE, scopes):
        result.append(([], held(user, account_id)))
        directory = publication(reader, account_id, evidence.IDENTITY_CENTER_DIRECTORY_SCOPE)
        if directory is None:
            snapshot_id = publication(reader, account_id, evidence.IDENTITY_CENTER_SCOPE)["snapshot_id"]
            if reader.rows("""SELECT 1 FROM grant_observations go JOIN grant_paths gp ON gp.grant_id=go.grant_id
                    JOIN users u ON u.user_id=gp.principal_id
                    WHERE go.snapshot_id=? AND u.principal_kind='IDENTITY_CENTER_GROUP' LIMIT 1""", (snapshot_id,)):
                result.append(([], {"pairs": [[missing("MEMBER_OF", user, "no_directory_evidence")]],
                                    "deny": False, "truncated": False}))
            continue
        groups = reader.rows("""SELECT group_principal_id FROM identity_center_directory_memberships
            WHERE snapshot_id=? AND user_principal_id=? ORDER BY group_principal_id LIMIT ?""",
            (directory["snapshot_id"], user["ref"], MAX_CANDIDATES + 1))
        for (group_id,) in groups[:MAX_CANDIDATES]:
            group = node("IDC_GROUP", group_id)
            exposure = held(group, account_id)
            group["label"] = exposure["principal_name"]
            result.append(([hop(
                "MEMBER_OF", user, group, directory["status"], pins=(user["ref"], group_id),
                source=source("identity_center_directory_memberships", f"{user['ref']}:{group_id}",
                              directory["published_at"], provenance="COLLECTED",
                              snapshot_id=directory["snapshot_id"]))], exposure))
        if len(groups) > MAX_CANDIDATES:
            result.append(([], {"pairs": [], "deny": False, "truncated": True}))
    return result
