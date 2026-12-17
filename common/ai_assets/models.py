"""Validation, identity and diffing for AI asset observations (no database access).

Asset names, versions and attributes come from discovery sources and are untrusted
metadata: they are stored and hashed, never interpreted as instructions.
"""

import hashlib
from datetime import datetime, timezone

from common.evidence import canonical_json, stable_id

ASSET_KINDS = {"AGENT", "MODEL", "MCP_SERVER", "TOOL", "RESOURCE"}
SOURCE_TYPES = {"MANUAL", "MCP", "CONFIG"}
OWNER_TYPES = {"USER", "TEAM"}
# relation -> (from kind, to kind)
RELATIONS = {
    "USES_MODEL": ("AGENT", "MODEL"),
    "USES_TOOL": ("AGENT", "TOOL"),
    "CONNECTS_TO": ("AGENT", "MCP_SERVER"),
    "PROVIDES_TOOL": ("MCP_SERVER", "TOOL"),
    "ACCESSES": ("TOOL", "RESOURCE"),
}


def sha256(value) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def normalize_time(value: str) -> str:
    """UTC, fixed-width ISO text so stored timestamps order lexicographically."""
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Observation time needs a timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="microseconds")


def source_id(account_id: str, source_type: str, name: str) -> str:
    return stable_id("ai-asset-source", account_id, source_type, name)


def asset_id(account_id: str, kind: str, external_id: str) -> str:
    return stable_id("ai-asset", account_id, kind, external_id)


def _text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Asset {field} must be a non-empty string")
    return value


def normalize_observation(account_id: str, assets: list[dict], relationships: list[dict]) -> dict:
    """Validate one complete source report and return its canonical form and digest."""
    if not isinstance(assets, list) or not isinstance(relationships, list):
        raise ValueError("Assets and relationships must be lists")
    normalized = {}
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError("Each asset must be an object")
        kind = item.get("kind")
        if kind not in ASSET_KINDS:
            raise ValueError(f"Unknown asset kind: {kind!r}")
        external_id = _text(item.get("external_id"), "external_id")
        key = (kind, external_id)
        if key in normalized:
            raise ValueError(f"Duplicate asset {kind}:{external_id}")
        version = item.get("version")
        if version is not None:
            _text(version, "version")
        attributes = item.get("attributes", {})
        if not isinstance(attributes, dict):
            raise ValueError("Asset attributes must be an object")
        owners = set()
        if not isinstance(item.get("owners", []), list):
            raise ValueError("Asset owners must be a list")
        for owner in item.get("owners", []):
            if not isinstance(owner, dict):
                raise ValueError("Each owner must be an object")
            if owner.get("type") not in OWNER_TYPES:
                raise ValueError(f"Unknown owner type: {owner.get('type')!r}")
            owners.add((owner["type"], _text(owner.get("ref"), "owner ref")))
        if kind == "AGENT" and not owners:
            raise ValueError(f"Agent {external_id} has no owner")
        content = {
            "kind": kind, "external_id": external_id,
            "name": _text(item.get("name"), "name"), "version": version,
            "attributes": attributes,
            "owners": [{"type": t, "ref": r} for t, r in sorted(owners)],
        }
        # Owners are part of an asset's content: an ownership change is a modification.
        content["content_sha256"] = sha256(content)
        content["asset_id"] = asset_id(account_id, kind, external_id)
        normalized[key] = content

    edges = set()
    for edge in relationships:
        if not isinstance(edge, dict):
            raise ValueError("Each relationship must be an object")
        relation = edge.get("relation")
        if relation not in RELATIONS:
            raise ValueError(f"Unknown relation: {relation!r}")
        ends = []
        for side, expected_kind in zip(("from", "to"), RELATIONS[relation]):
            end = edge.get(side)
            if not (isinstance(end, list) and len(end) == 2 and all(isinstance(v, str) for v in end)):
                raise ValueError(f"Relationship {side} must be [kind, external_id]")
            ref = tuple(end)
            if ref not in normalized:
                raise ValueError(f"Relationship {relation} references unknown asset {ref!r}")
            if ref[0] != expected_kind:
                raise ValueError(f"{relation} must link {RELATIONS[relation][0]} to {RELATIONS[relation][1]}")
            ends.append(normalized[ref]["asset_id"])
        edges.add((ends[0], relation, ends[1]))

    asset_list = sorted(normalized.values(), key=lambda a: a["asset_id"])
    edge_list = [
        {"from_asset_id": f, "relation": r, "to_asset_id": t} for f, r, t in sorted(edges)
    ]
    return {
        "assets": asset_list,
        "relationships": edge_list,
        "observation_sha256": sha256({"assets": asset_list, "relationships": edge_list}),
    }


def diff_observations(previous: dict | None, current: dict) -> dict:
    """Assets added/removed/modified and edges added/removed between two observations."""
    before = {a["asset_id"]: a for a in (previous or {}).get("assets", [])}
    after = {a["asset_id"]: a for a in current["assets"]}
    edge = lambda e: (e["from_asset_id"], e["relation"], e["to_asset_id"])  # noqa: E731
    old_edges = {edge(e) for e in (previous or {}).get("relationships", [])}
    new_edges = {edge(e) for e in current["relationships"]}
    return {
        "previous_observation_id": (previous or {}).get("observation_id"),
        "added": [after[i] for i in sorted(after.keys() - before.keys())],
        "removed": [before[i] for i in sorted(before.keys() - after.keys())],
        "modified": [
            {"before": before[i], "after": after[i]}
            for i in sorted(after.keys() & before.keys())
            if before[i]["content_sha256"] != after[i]["content_sha256"]
        ],
        "relationships_added": [
            {"from_asset_id": f, "relation": r, "to_asset_id": t} for f, r, t in sorted(new_edges - old_edges)
        ],
        "relationships_removed": [
            {"from_asset_id": f, "relation": r, "to_asset_id": t} for f, r, t in sorted(old_edges - new_edges)
        ],
    }
