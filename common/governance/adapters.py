"""Edges of the read model, computed from existing tables (docs/unified-governance.md, section 8).

Every function reads through one Reader: one database snapshot and one request time, so a scan
or revocation that commits during an evaluation cannot appear in half of it.
"""

import contextlib
import json
import os
from datetime import datetime, timezone

from common import config, evidence, repo
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.ai_assets import registry as inventory
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import claims, runtime_identity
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

    def rows(self, sql: str, params) -> list:
        cur = self.conn.cursor()
        db.execute(cur, sql, params)
        return cur.fetchall()


@contextlib.contextmanager
def read_snapshot():
    """Consistency boundary (9.4): everything read inside sees the same committed state."""
    with db.get_connection() as conn:
        if db._is_sqlite_now():
            conn.execute("BEGIN")
        else:
            conn.set_session(isolation_level="REPEATABLE READ", readonly=True)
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
    listed = agents.inventory_agent(reader.conn, principal["account_id"], principal["agent_asset_id"])
    status = derive_status(
        invalidated=None if listed and owner in listed["user_owners"] else "owner_not_in_inventory",
        historical=decommissioned)
    issuer = os.getenv("OIDC_ISSUER", "").strip()
    return hop("ACCOUNTABLE_OWNER", node("HUMAN", f"{issuer}|{owner}", owner), agent, status, provenance="RUNTIME",
               source=source("agent_principals", principal["principal_id"], reader.now),
               pins=(principal["principal_id"], owner))


def live_delegations(reader: Reader, principal: dict) -> list[dict]:
    """Neither revoked nor expired. Ended ones cannot return, so like removed grants they leave the path."""
    rows = reader.rows("""SELECT delegation_id FROM agent_delegations
        WHERE account_id=? AND principal_id=? AND status='ACTIVE' AND expires_at>?
        ORDER BY granted_at DESC,delegation_id LIMIT ?""",
        (principal["account_id"], principal["principal_id"], claims.iso(reader.now), MAX_CANDIDATES + 1))
    return [delegations.load(reader.conn, principal["account_id"], row[0]) for row in rows]


def delegation_status(reader: Reader, principal: dict, grant: dict) -> tuple[str, str | None]:
    """CURRENT exactly when the PDP would accept this delegation with a valid credential."""
    account_id = grant["account_id"]
    if grant["status"] != "ACTIVE":
        return derive_status(invalidated="delegation_revoked")
    if not delegations.ownership_matches(reader.conn, grant, principal):
        return derive_status(invalidated="owner_changed")
    if not agents.check_effective(reader.conn, account_id, principal["principal_id"])["effective"]:
        return derive_status(invalidated="principal_not_effective")
    published = reader.once(("blueprint", grant["blueprint_id"]), lambda: blueprints.check_effective(
        reader.conn, account_id, grant["blueprint_id"]))
    if (published["version"], published.get("content_sha256")) != (
            grant["blueprint_version"], grant["blueprint_sha256"]):
        return derive_status(invalidated="blueprint_version_replaced")
    if not published["effective"]:
        return derive_status(invalidated="blueprint_not_effective")
    return derive_status(historical="delegation_expired" if claims.parse_time(
        grant["expires_at"]) <= reader.now else None)


def delegated(reader: Reader, principal: dict, grant: dict, status, tool: dict, mode: str | None) -> dict:
    return hop("DELEGATED", agent_node(reader, principal), tool, status, provenance="RUNTIME",
               source=source("agent_delegations", grant["delegation_id"], reader.now,
                             content_sha256=grant["blueprint_sha256"]),
               pins=(grant["delegation_id"], grant["blueprint_sha256"], mode),
               evidence={"mode": mode, "expires_at": grant["expires_at"], "blueprint_id": grant["blueprint_id"],
                         "blueprint_version": grant["blueprint_version"]})


# --- AI inventory ---

def providers(reader: Reader, account_id: str, server_ids: list[str], tool_ids: list[str]) -> dict[str, list[dict]]:
    """PROVIDES_TOOL hops by tool, only from servers the delegated Blueprint pins."""
    if not server_ids or not tool_ids:
        return {}
    current = inventory.CURRENT
    rows = reader.rows(f"""SELECT r.from_asset_id,r.to_asset_id,sv.external_id,sv.content_sha256,
            tl.external_id,tl.content_sha256,o.observation_id,o.observed_at,o.observation_sha256
        FROM ai_asset_relationships r
        JOIN ai_assets sv ON sv.observation_id=r.observation_id AND sv.asset_id=r.from_asset_id
        JOIN ai_assets tl ON tl.observation_id=r.observation_id AND tl.asset_id=r.to_asset_id
        {current.format(t='r')} AND r.relation='PROVIDES_TOOL'
        AND r.from_asset_id IN ({_marks(server_ids)}) AND r.to_asset_id IN ({_marks(tool_ids)})
        ORDER BY o.observed_at DESC,o.observation_id""", [account_id, *server_ids, *tool_ids])
    disputes = _disputed_tools(reader, account_id, {(row[1], row[5]) for row in rows})
    result: dict[str, list[dict]] = {}
    seen = set()
    for server_id, tool_id, server, server_sha, tool, tool_sha, observation, observed_at, digest in rows:
        if (server_id, tool_id) in seen:  # newest sighting of the same edge wins
            continue
        seen.add((server_id, tool_id))
        fresh = claims.fresh(observed_at, reader.now, config.get_ai_inventory_max_age_hours())
        status = derive_status(disputed="tool_attestation_disputed" if (tool_id, tool_sha) in disputes else None,
                               stale=None if fresh else "freshness_window_elapsed")
        result.setdefault(tool_id, []).append(hop(
            "PROVIDES_TOOL", node("MCP_SERVER", server_id, server), node("TOOL", tool_id, tool), status,
            provenance="COLLECTED", source=source("ai_asset_relationships", f"{server_id}:PROVIDES_TOOL:{tool_id}",
                                                  observed_at, observation_id=observation, content_sha256=digest),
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
                   provenance="DECLARED", pins=(claim["claim_id"],),
                   source=source("governance_runtime_identity_claims", claim["claim_id"], claim["declared_at"]),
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


def _statements(row: dict, status, policy: dict) -> tuple[list[dict], bool]:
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
            "STATEMENT_MATCH", policy, node("STATEMENT", f"{policy['ref']}#{'document' if index is None else index}",
                                            ref.get("sid")),
            status, provenance="ASSESSED", interpretation=_statement_interpretation(set(ref["reason_codes"])),
            pins=(row["policy_sha256"], index, evidence.POLICY_RULE_VERSION, severity),
            source=source("grant_risk_assessments", row["assessment_id"], row["assessed_at"],
                          snapshot_id=row["snapshot_id"], observation_id=row["observation_id"],
                          content_sha256=row["policy_sha256"]),
            # The stored severity is for the whole grant; no per-statement severity exists.
            evidence={"grant_severity": severity, "rule_version": evidence.POLICY_RULE_VERSION,
                      "matched_actions": ref.get("matched_actions", []), "reason_codes": ref["reason_codes"],
                      "statement": texts[index] if index is not None else None}))
    return hops, any(ref["effect"] == "Deny" for ref in assessment["statement_refs"])


def iam_exposure(reader: Reader, identity: dict) -> dict:
    """[IAM_GRANT, STATEMENT_MATCH] pairs held by one resolved IAM identity, worst severity first."""
    account_id, principal_id = identity["ref"].split(":", 1)

    def load():
        published = publication(reader, account_id, runtime_identity.SCOPES[identity["type"]])
        status, snapshot_id = published["status"], published["snapshot_id"]
        keys = ("grant_id", "grant_type", "source_id", "source_name", "policy_id", "policy_name", "policy_version",
                "policy_sha256", "policy_document", "observation_id", "observed_at", "evidence_status",
                "assessment_id", "assessment", "assessed_at")
        # ROLE_TRUST rows carry the role itself as principal; they are not permissions of the role.
        rows = [dict(zip(keys, row), snapshot_id=snapshot_id) for row in reader.rows(f"""SELECT
                gp.grant_id,gp.grant_type,gp.source_id,go.source_name,gp.policy_id,go.policy_name,go.policy_version,
                go.policy_sha256,go.policy_document,go.observation_id,go.observed_at,go.evidence_status,
                gra.assessment_id,gra.evidence,gra.assessed_at
            FROM grant_paths gp JOIN grant_observations go ON go.grant_id=gp.grant_id AND go.snapshot_id=?
            LEFT JOIN grant_risk_assessments gra ON gra.observation_id=go.observation_id AND gra.rule_version=?
            WHERE gp.account_id=? AND gp.principal_id=? AND gp.grant_type IN ({_marks(IAM_GRANT_TYPES)})
            ORDER BY gp.grant_id LIMIT ?""",
            [snapshot_id, evidence.POLICY_RULE_VERSION, account_id, principal_id, *IAM_GRANT_TYPES,
             MAX_CANDIDATES + 1])]
        pairs, deny = [], False
        for row in rows[:MAX_CANDIDATES]:
            policy = node("POLICY_VERSION", f"{row['policy_id']}@{row['policy_sha256']}", row["policy_name"])
            grant = hop("IAM_GRANT", identity, policy, status, provenance="COLLECTED",
                        pins=(row["grant_id"], row["policy_sha256"]),
                        source=source("grant_observations", row["observation_id"], row["observed_at"],
                                      snapshot_id=snapshot_id, observation_id=row["observation_id"],
                                      content_sha256=row["policy_sha256"]),
                        evidence={"grant_id": row["grant_id"], "grant_type": row["grant_type"],
                                  "source_id": row["source_id"], "source_name": row["source_name"],
                                  "policy_version": row["policy_version"]})
            statements, has_deny = _statements(row, status, policy)
            deny = deny or has_deny
            pairs += [[grant, statement] for statement in statements]
        if not pairs:
            pairs = [[missing("IAM_GRANT", identity,
                              "no_allow_statement_observed" if rows else "no_identity_policy_observed")]]
        return {"pairs": pairs, "deny": deny, "truncated": len(rows) > MAX_CANDIDATES}
    return reader.once(("iam", identity["ref"]), load)
