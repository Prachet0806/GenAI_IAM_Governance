"""Blueprint lifecycle: draft -> submit -> publish/reject -> deprecate/revoke.

Every read and write is account-scoped. A version's content is frozen once submitted
(enforced by database triggers); status changes are appended to blueprint_events.
A published version is only *effective* while every pin still matches the current
inventory, so a changed tool schema or description stops it matching without any write.
"""

import json
import uuid
from datetime import datetime, timedelta, timezone

from common.ai_assets import mcp
from common.ai_assets import registry as inventory
from common.blueprints import models
from common.db import db
from common.workspaces import _scope_filter
from common.evidence import canonical_json, stable_id


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _event(cur, account_id, blueprint_id, version, event, actor_sub, content_sha256, reason=None):
    db.execute(cur, """INSERT INTO blueprint_events
        (event_id,blueprint_id,seq,version,account_id,event,actor_sub,reason,content_sha256,recorded_at)
        VALUES (?,?,(SELECT COALESCE(MAX(seq),0)+1 FROM blueprint_events WHERE blueprint_id=?),
        ?,?,?,?,?,?,?)""",
        (str(uuid.uuid4()), blueprint_id, blueprint_id, version, account_id, event, actor_sub, reason,
         content_sha256, _now()))




def validate_against_inventory(conn, account_id: str, content: dict) -> list[str]:
    """Problems that stop this normalized content from being submitted, published or used."""
    return validated_inventory(conn, account_id, content)[0]


def validated_inventory(conn, account_id: str, content: dict) -> tuple[list[str], dict, set]:
    """Return validation problems and the exact observations inspected."""
    sightings, provided = _sightings(conn, account_id, sorted({pin["asset_id"] for _, pin in models.pins(content)}))
    return _problems(content, sightings, provided, lambda tool: attestation(
        conn, account_id, tool["asset_id"], tool["content_sha256"])), sightings, provided


def _sightings(conn, account_id: str, ids: list[str] | None = None) -> tuple[dict, set]:
    """Current sightings by asset and (server, tool) pairs, for these assets or the whole account."""
    marks, wanted = ",".join("?" * len(ids or ())), ids or []
    assets, ends = ("", "") if ids is None else (
        f"AND a.asset_id IN ({marks})", f"AND r.from_asset_id IN ({marks}) AND r.to_asset_id IN ({marks})")
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.asset_id,a.kind,a.content_sha256,a.attributes,a.external_id FROM ai_assets a
        {inventory.CURRENT.format(t='a')} {assets}
        UNION ALL
        SELECT r.from_asset_id,'PROVIDES_TOOL',r.to_asset_id,NULL,NULL FROM ai_asset_relationships r
        {inventory.CURRENT.format(t='r')} AND r.relation='PROVIDES_TOOL'
        {ends}""",
        [account_id, *wanted, account_id, *wanted, *wanted])
    sightings: dict[str, list] = {}
    provided = set()
    for aid, kind, digest, attributes, external_id in cur.fetchall():
        if kind == "PROVIDES_TOOL":
            provided.add((aid, digest))
        else:
            sightings.setdefault(aid, []).append((kind, digest, {**json.loads(attributes), "_external_id": external_id}))
    return sightings, provided


def _problems(content: dict, sightings: dict, provided: set, latest_review) -> list[str]:
    """Problems of one Blueprint; latest_review(tool pin) gives the newest attestation of that contract."""
    problems = []
    for kind, pin in models.pins(content):
        seen = sightings.get(pin["asset_id"])
        if not seen:
            problems.append(f"{pin['asset_id']} is not in the current inventory")
        elif any(k != kind for k, _, _ in seen):
            problems.append(f"{pin['asset_id']} is not a {kind}")
        elif any(d != pin["content_sha256"] for _, d, _ in seen):
            problems.append(f"{pin['asset_id']} changed since it was pinned")
    servers = {s["asset_id"] for s in content["mcp_servers"]}
    for tool in content["tools"]:
        if not any((server, tool["asset_id"]) in provided for server in servers):
            problems.append(f"Tool {tool['asset_id']} is not provided by an approved MCP server")
        seen = sightings.get(tool["asset_id"], [])
        inputs = [attrs.get("input_schema") for _, _, attrs in seen]
        for name in tool.get("parameters", {}):
            if any(not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict)
                   or name not in schema["properties"] for schema in inputs):
                problems.append(f"Tool {tool['asset_id']} has no input parameter {name!r}")
        if tool["resources"] and not any("resource" in rule for rule in tool["parameters"].values()):
            problems.append(f"Tool {tool['asset_id']} lists resources but no parameter is bound to them; set "
                            '{"resource": true} on the argument that names the resource, or remove the resources')
        for resource in tool["resources"]:
            if any(not isinstance(attrs.get("locator"), str) or not attrs["locator"]
                   for _, _, attrs in sightings.get(resource, [])):
                problems.append(f"Resource {resource} has no locator attribute in the inventory")
        risks = {attrs.get("risk") for _, _, attrs in seen}
        if tool["mode"] == "ALLOW" and not (risks and risks <= models.ALLOWABLE_RISKS):
            problems.append(f"Tool {tool['asset_id']} is not low/medium risk and must REQUIRE_APPROVAL")
        elif tool["mode"] == "ALLOW":
            review = latest_review(tool)
            classifications = {(attrs.get("classification_version"), attrs.get("capability")) for _, _, attrs in seen}
            if not attestation_valid(review, classifications):
                problems.append(f"Tool {tool['asset_id']} has no human attestation of its current contract "
                                "and classification policy and must REQUIRE_APPROVAL")
            elif ((review["disposition"] == "OVERRIDDEN" or "attestation_id" in tool)
                  and tool.get("attestation_id") != review["attestation_id"]):
                problems.append(f"Tool {tool['asset_id']} must pin its current attestation for ALLOW")
    return problems


# --- tool attestations ---

_ATTESTATION_FIELDS = ("attestation_id", "tool_asset_id", "tool_content_sha256", "capability",
                       "suggested_capability", "classification_version", "evidence", "attested_by", "attested_at",
                       "disposition", "override_reason")


def attestation(conn, account_id: str, tool_asset_id: str, content_sha256: str) -> dict | None:
    """Latest attestation of this exact tool contract, or None."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_ATTESTATION_FIELDS)} FROM ai_tool_attestations
        WHERE account_id=? AND tool_asset_id=? AND tool_content_sha256=? ORDER BY attested_at DESC, attestation_id DESC LIMIT 1""",
        (account_id, tool_asset_id, content_sha256))
    row = cur.fetchone()
    return _attestation(row) if row else None


def _attestation(row) -> dict:
    result = dict(zip(_ATTESTATION_FIELDS, row))
    if result["disposition"] is None:
        result["disposition"] = ("CONFIRMED" if result["capability"] == result["suggested_capability"]
                                 else "OVERRIDDEN")
    return result


def latest_attestations(conn, account_id: str) -> dict[tuple[str, str], dict]:
    """Latest attestation of every tool contract in the account, by (tool asset, content hash)."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT {','.join(_ATTESTATION_FIELDS)} FROM ai_tool_attestations
        WHERE account_id=? ORDER BY attested_at,attestation_id""", (account_id,))
    return {(row[1], row[2]): _attestation(row) for row in cur.fetchall()}


def override_attesters(conn, account_id: str) -> dict[tuple[str, str], set[str]]:
    """Everyone who ever overrode the suggested classification, by (tool asset, content hash)."""
    cur = conn.cursor()
    db.execute(cur, f"SELECT {','.join(_ATTESTATION_FIELDS)} FROM ai_tool_attestations WHERE account_id=?", (account_id,))
    found: dict[tuple[str, str], set[str]] = {}
    for review in map(_attestation, cur.fetchall()):
        if review["disposition"] == "OVERRIDDEN":
            found.setdefault((review["tool_asset_id"], review["tool_content_sha256"]), set()).add(review["attested_by"])
    return found


def attestation_valid(review: dict | None, classifications: set[tuple]) -> bool:
    return bool(review and classifications == {(mcp.CLASSIFICATION_VERSION, review["suggested_capability"])}
                and review["classification_version"] == mcp.CLASSIFICATION_VERSION
                and review["disposition"] != "DISPUTED"
                and (review["disposition"] != "OVERRIDDEN" or review["override_reason"]))


def attest_tool(conn, account_id: str, tool_asset_id: str, capability: str, evidence: str, actor_sub: str,
                *, override_reason: str | None = None, disputed: bool = False) -> str:
    """Record that a person checked what a current tool does; a contract change needs a new one."""
    if capability not in {"READ", "WRITE"}:
        raise ValueError("Capability must be READ or WRITE; other tools stay REQUIRE_APPROVAL")
    if not (evidence or "").strip():
        raise ValueError("Attestation needs evidence (what was checked)")
    cur = conn.cursor()
    if db._is_sqlite_now():
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
    else:
        db.execute(cur, "SELECT pg_advisory_xact_lock(hashtextextended(?,0))",
                   (f"tool-attestation:{account_id}:{tool_asset_id}",))
    db.execute(cur, f"""SELECT a.kind,a.content_sha256,a.attributes FROM ai_assets a
        {inventory.CURRENT.format(t='a')} AND a.asset_id=?""", (account_id, tool_asset_id))
    seen = cur.fetchall()
    if not seen or {row[0] for row in seen} != {"TOOL"} or len({row[1] for row in seen}) != 1:
        raise ValueError("Tool is not in the current inventory with one consistent contract")
    classifications = {(attrs.get("capability"), attrs.get("classification_version"))
                       for _, _, raw in seen for attrs in (json.loads(raw),)}
    if len(classifications) != 1:
        raise ValueError("Current tool classifications are inconsistent")
    suggested, version = classifications.pop()
    if version != mcp.CLASSIFICATION_VERSION:
        raise ValueError("Rediscover the tool under the current classification policy before attesting")
    reason = (override_reason or "").strip()
    disposition = "DISPUTED" if disputed else "CONFIRMED" if capability == suggested else "OVERRIDDEN"
    if disposition != "CONFIRMED" and not reason:
        raise ValueError("A classification override or dispute requires a reason")
    previous = attestation(conn, account_id, tool_asset_id, seen[0][1])
    recorded_at = _now()
    if previous and previous["attested_at"] >= recorded_at:
        prior_time = datetime.fromisoformat(previous["attested_at"])
        recorded_at = (prior_time + timedelta(microseconds=1)).isoformat(timespec="microseconds")
    attestation_id = str(uuid.uuid4())
    db.execute(cur, f"""INSERT INTO ai_tool_attestations (account_id,{','.join(_ATTESTATION_FIELDS)})
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (account_id, attestation_id, tool_asset_id, seen[0][1], capability, suggested,
         version, evidence.strip(), actor_sub, recorded_at, disposition, reason or None))
    return attestation_id


# --- drafts ---

def create_blueprint(conn, account_id: str, name: str, owner_sub: str, actor_sub: str, content: dict) -> str:
    if not name or not owner_sub or not actor_sub:
        raise ValueError("Blueprint name, owner and author are required")
    normalized = models.normalize_content(content)
    blueprint_id = stable_id("blueprint", account_id, name)
    now = _now()
    cur = conn.cursor()
    db.execute(cur, "SELECT 1 FROM blueprints WHERE blueprint_id=?", (blueprint_id,))
    if cur.fetchone():
        raise ValueError("A Blueprint with this name already exists in the account")
    db.execute(cur, """INSERT INTO blueprints
        (blueprint_id,account_id,name,owner_sub,created_by,created_at) VALUES (?,?,?,?,?,?)""",
        (blueprint_id, account_id, name, owner_sub, actor_sub, now))
    _insert_version(cur, account_id, blueprint_id, 1, actor_sub, normalized, "CREATED")
    return blueprint_id


def _insert_version(cur, account_id, blueprint_id, version, actor_sub, normalized, event):
    now = _now()
    db.execute(cur, """INSERT INTO blueprint_versions
        (blueprint_id,version,account_id,status,content,content_sha256,author_sub,created_at,updated_at)
        VALUES (?,?,?,'DRAFT',?,?,?,?,?)""",
        (blueprint_id, version, account_id, canonical_json(normalized["content"]),
         normalized["content_sha256"], actor_sub, now, now))
    _event(cur, account_id, blueprint_id, version, event, actor_sub, normalized["content_sha256"])


def create_version(conn, account_id: str, blueprint_id: str, actor_sub: str, content: dict) -> int:
    """Open the next draft version; only one draft or submitted version may be open."""
    normalized = models.normalize_content(content)
    cur = conn.cursor()
    db.execute(cur, """SELECT MAX(v.version) FROM blueprint_versions v JOIN blueprints b
        ON b.blueprint_id=v.blueprint_id WHERE b.blueprint_id=? AND b.account_id=?""",
        (blueprint_id, account_id))
    latest = cur.fetchone()[0]
    if latest is None:
        raise ValueError("Blueprint not found")
    db.execute(cur, """SELECT 1 FROM blueprint_versions WHERE blueprint_id=? AND status IN ('DRAFT','SUBMITTED')""",
               (blueprint_id,))
    if cur.fetchone():
        raise ValueError("Finish or reject the open version first")
    _insert_version(cur, account_id, blueprint_id, latest + 1, actor_sub, normalized, "CREATED")
    return latest + 1


def update_draft(conn, account_id: str, blueprint_id: str, version: int, actor_sub: str, content: dict):
    normalized = models.normalize_content(content)
    cur = conn.cursor()
    db.execute(cur, """UPDATE blueprint_versions SET content=?,content_sha256=?,author_sub=?,updated_at=?
        WHERE blueprint_id=? AND version=? AND account_id=? AND status='DRAFT'""",
        (canonical_json(normalized["content"]), normalized["content_sha256"], actor_sub, _now(),
         blueprint_id, version, account_id))
    if cur.rowcount != 1:
        raise ValueError("Draft not found")
    _event(cur, account_id, blueprint_id, version, "UPDATED", actor_sub, normalized["content_sha256"])


# --- lifecycle ---

def load_version(conn, account_id: str, blueprint_id: str, version: int) -> dict | None:
    cur = conn.cursor()
    db.execute(cur, """SELECT v.status,v.content,v.content_sha256,v.author_sub,b.name,b.owner_sub
        FROM blueprint_versions v JOIN blueprints b ON b.blueprint_id=v.blueprint_id
        WHERE v.blueprint_id=? AND v.version=? AND v.account_id=? AND b.account_id=?""",
        (blueprint_id, version, account_id, account_id))
    row = cur.fetchone()
    if not row:
        return None
    status, content, digest, author, name, owner = row
    return {"blueprint_id": blueprint_id, "version": version, "name": name, "owner_sub": owner,
            "status": status, "content": json.loads(content), "content_sha256": digest,
            "author_sub": author}


def _transition(conn, account_id, blueprint_id, version, from_statuses, to_status, event, actor_sub, reason):
    loaded = load_version(conn, account_id, blueprint_id, version)
    if loaded is None or loaded["status"] not in from_statuses:
        raise ValueError(f"Blueprint version is not {' or '.join(sorted(from_statuses))}")
    cur = conn.cursor()
    marks = ",".join("?" * len(from_statuses))
    db.execute(cur, f"""UPDATE blueprint_versions SET status=?,updated_at=?
        WHERE blueprint_id=? AND version=? AND account_id=? AND status IN ({marks})""",
        (to_status, _now(), blueprint_id, version, account_id, *sorted(from_statuses)))
    if cur.rowcount != 1:
        raise ValueError("Blueprint version changed concurrently")
    _event(cur, account_id, blueprint_id, version, event, actor_sub, loaded["content_sha256"], reason)
    return loaded


def _require_valid(conn, account_id, loaded):
    problems, sightings, _ = validated_inventory(conn, account_id, loaded["content"])
    if problems:
        raise ValueError("Blueprint does not match the current inventory: " + "; ".join(problems))
    for tool in loaded["content"]["tools"]:
        try:
            models.input_validator(sightings[tool["asset_id"]][0][2].get("input_schema"))
        except ValueError as exc:
            raise ValueError(f"Tool {tool['asset_id']}: {exc}") from None


def submit(conn, account_id: str, blueprint_id: str, version: int, actor_sub: str):
    loaded = load_version(conn, account_id, blueprint_id, version)
    if loaded is None:
        raise ValueError("Blueprint version not found")
    _require_valid(conn, account_id, loaded)
    _transition(conn, account_id, blueprint_id, version, {"DRAFT"}, "SUBMITTED", "SUBMITTED", actor_sub, None)


def reject(conn, account_id: str, blueprint_id: str, version: int, actor_sub: str, reason: str):
    if not reason:
        raise ValueError("Rejection needs a reason")
    _transition(conn, account_id, blueprint_id, version, {"SUBMITTED"}, "REJECTED", "REJECTED", actor_sub, reason)


def approve(conn, account_id: str, blueprint_id: str, version: int, approver_sub: str, reason: str | None = None):
    """Publish a submitted version; the previous published version is superseded."""
    loaded = load_version(conn, account_id, blueprint_id, version)
    if loaded is None:
        raise ValueError("Blueprint version not found")
    cur = conn.cursor()
    db.execute(cur, """SELECT DISTINCT actor_sub FROM blueprint_events WHERE blueprint_id=? AND version=?
        AND account_id=? AND event IN ('CREATED','UPDATED','SUBMITTED')""", (blueprint_id, version, account_id))
    if approver_sub in {row[0] for row in cur.fetchall()}:
        raise ValueError("Anyone who wrote or submitted this version cannot approve it")
    _require_valid(conn, account_id, loaded)
    for tool in loaded["content"]["tools"]:
        if tool["mode"] != "ALLOW" or "attestation_id" not in tool:
            continue
        db.execute(cur, """SELECT attested_by,disposition FROM ai_tool_attestations
            WHERE account_id=? AND tool_asset_id=? AND attestation_id=?""",
            (account_id, tool["asset_id"], tool["attestation_id"]))
        if cur.fetchone() == (approver_sub, "OVERRIDDEN"):
            raise ValueError("A different approver must review a classification override")
    current = published_version(conn, account_id, blueprint_id)
    if current is not None:
        _transition(conn, account_id, blueprint_id, current, {"PUBLISHED"}, "DEPRECATED",
                    "SUPERSEDED", approver_sub, f"Superseded by version {version}")
    _transition(conn, account_id, blueprint_id, version, {"SUBMITTED"}, "PUBLISHED", "PUBLISHED",
                approver_sub, reason)


def deprecate(conn, account_id: str, blueprint_id: str, version: int, actor_sub: str, reason: str):
    _transition(conn, account_id, blueprint_id, version, {"PUBLISHED"}, "DEPRECATED", "DEPRECATED", actor_sub, reason)


def revoke(conn, account_id: str, blueprint_id: str, version: int, actor_sub: str, reason: str):
    if not reason:
        raise ValueError("Revocation needs a reason")
    _transition(conn, account_id, blueprint_id, version, {"PUBLISHED", "DEPRECATED"}, "REVOKED", "REVOKED",
                actor_sub, reason)


# --- reads ---

def blueprint_account(conn, blueprint_id: str) -> str | None:
    cur = conn.cursor()
    db.execute(cur, "SELECT account_id FROM blueprints WHERE blueprint_id=?", (blueprint_id,))
    row = cur.fetchone()
    return row[0] if row else None


def list_blueprints(conn, scopes: list[str] | None, *, account_id: str | None = None) -> list[dict]:
    """Blueprints in the caller's account scopes with their latest and published versions."""
    values: list = []
    clauses = [_scope_filter("b.account_id", scopes, values) or "1=1"]
    if account_id:
        clauses.append("b.account_id=?")
        values.append(account_id)
    cur = conn.cursor()
    db.execute(cur, f"""SELECT b.blueprint_id,b.account_id,b.name,b.owner_sub,b.created_at,
        (SELECT MAX(version) FROM blueprint_versions v WHERE v.blueprint_id=b.blueprint_id),
        (SELECT version FROM blueprint_versions v WHERE v.blueprint_id=b.blueprint_id AND v.status='PUBLISHED')
        FROM blueprints b WHERE {' AND '.join(clauses)} ORDER BY b.account_id,b.name""", values)
    keys = ("blueprint_id", "account_id", "name", "owner_sub", "created_at", "latest_version", "published_version")
    return [dict(zip(keys, row)) for row in cur.fetchall()]


def list_versions(conn, account_id: str, blueprint_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, """SELECT version,status,content_sha256,author_sub,created_at,updated_at
        FROM blueprint_versions WHERE blueprint_id=? AND account_id=? ORDER BY version""",
        (blueprint_id, account_id))
    keys = ("version", "status", "content_sha256", "author_sub", "created_at", "updated_at")
    return [dict(zip(keys, row)) for row in cur.fetchall()]

def published_version(conn, account_id: str, blueprint_id: str) -> int | None:
    cur = conn.cursor()
    db.execute(cur, """SELECT version FROM blueprint_versions
        WHERE blueprint_id=? AND account_id=? AND status='PUBLISHED'""", (blueprint_id, account_id))
    row = cur.fetchone()
    return row[0] if row else None


def check_effective(conn, account_id: str, blueprint_id: str, *, include_inventory=False) -> dict:
    """Whether the published version still matches the inventory it was approved against."""
    version = published_version(conn, account_id, blueprint_id)
    if version is None:
        return {"version": None, "effective": False, "problems": ["No published version"]}
    loaded = load_version(conn, account_id, blueprint_id, version)
    problems, sightings, provided = validated_inventory(conn, account_id, loaded["content"])
    result = {"version": version, "content_sha256": loaded["content_sha256"],
              "effective": not problems, "problems": problems}
    if include_inventory:
        result.update(sightings=sightings, provided=provided)
    return result


def check_all_effective(conn, account_id: str) -> dict[str, dict]:
    """check_effective for every Blueprint of the account, in three queries."""
    sightings, provided = _sightings(conn, account_id)
    reviews = latest_attestations(conn, account_id)
    cur = conn.cursor()
    db.execute(cur, """SELECT b.blueprint_id,v.version,v.content,v.content_sha256 FROM blueprints b
        LEFT JOIN blueprint_versions v ON v.blueprint_id=b.blueprint_id AND v.account_id=b.account_id
            AND v.status='PUBLISHED'
        WHERE b.account_id=?""", (account_id,))
    result = {}
    for blueprint_id, version, content, digest in cur.fetchall():
        if version is None:
            result[blueprint_id] = {"version": None, "effective": False, "problems": ["No published version"]}
            continue
        problems = _problems(json.loads(content), sightings, provided,
                             lambda tool: reviews.get((tool["asset_id"], tool["content_sha256"])))
        result[blueprint_id] = {"version": version, "content_sha256": digest,
                                "effective": not problems, "problems": problems}
    return result


def compare_versions(conn, account_id: str, blueprint_id: str, before: int, after: int) -> dict:
    old = load_version(conn, account_id, blueprint_id, before)
    new = load_version(conn, account_id, blueprint_id, after)
    if old is None or new is None:
        raise ValueError("Blueprint version not found")
    return models.compare(old["content"], new["content"])


def history(conn, account_id: str, blueprint_id: str) -> list[dict]:
    cur = conn.cursor()
    db.execute(cur, """SELECT version,event,actor_sub,reason,content_sha256,recorded_at FROM blueprint_events
        WHERE blueprint_id=? AND account_id=? ORDER BY seq""", (blueprint_id, account_id))
    keys = ("version", "event", "actor_sub", "reason", "content_sha256", "recorded_at")
    return [dict(zip(keys, row)) for row in cur.fetchall()]
