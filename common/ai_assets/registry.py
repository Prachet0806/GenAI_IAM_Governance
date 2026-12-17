"""Persistence for the AI asset inventory. Every read and write is account-scoped."""

import json
from datetime import datetime, timezone

from common.ai_assets import models
from common.db import db
from common.evidence import canonical_json, stable_id


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def register_source(conn, account_id: str, source_type: str, name: str, actor_sub: str) -> str:
    """Idempotently register a discovery source for one account."""
    if source_type not in models.SOURCE_TYPES:
        raise ValueError(f"Unknown source type: {source_type!r}")
    if not name or not actor_sub:
        raise ValueError("Source name and registering actor are required")
    sid = models.source_id(account_id, source_type, name)
    db.execute(
        conn.cursor(),
        """INSERT INTO ai_asset_sources
        (source_id,account_id,source_type,name,registered_by,registered_at)
        VALUES (?,?,?,?,?,?) ON CONFLICT(source_id) DO NOTHING""",
        (sid, account_id, source_type, name, actor_sub, _now()),
    )
    return sid


def record_observation(
    conn, account_id: str, source_id: str, observed_at: str,
    assets: list[dict], relationships: list[dict],
) -> str:
    """Persist one complete, validated asset set reported by a source.

    Observations from a source must arrive in time order; re-sending an identical
    observation returns the existing id, a different one at the same time is refused.
    """
    report = models.normalize_observation(account_id, assets, relationships)
    observed = models.normalize_time(observed_at)
    observation_id = stable_id("ai-asset-observation", source_id, observed)
    cur = conn.cursor()
    db.execute(
        cur,
        "SELECT account_id,observation_sha256 FROM ai_asset_observations WHERE observation_id=?",
        (observation_id,),
    )
    existing = cur.fetchone()
    if existing:
        if tuple(existing) != (account_id, report["observation_sha256"]):
            raise ValueError("A different observation was already recorded for this source and time")
        return observation_id
    # Atomic ordering check that also write-locks the source row until commit.
    db.execute(
        cur,
        """UPDATE ai_asset_sources SET last_observed_at=?
        WHERE source_id=? AND account_id=? AND (last_observed_at IS NULL OR last_observed_at < ?)""",
        (observed, source_id, account_id, observed),
    )
    if cur.rowcount != 1:
        raise ValueError("Unknown source for this account, or observation is not newer than the last one")
    db.execute(
        cur,
        """INSERT INTO ai_asset_observations
        (observation_id,source_id,account_id,observed_at,recorded_at,
         asset_count,relationship_count,observation_sha256)
        VALUES (?,?,?,?,?,?,?,?)""",
        (observation_id, source_id, account_id, observed, _now(),
         len(report["assets"]), len(report["relationships"]), report["observation_sha256"]),
    )
    db.executemany(
        cur,
        """INSERT INTO ai_assets
        (observation_id,asset_id,kind,external_id,name,version,attributes,content_sha256)
        VALUES (?,?,?,?,?,?,?,?)""",
        [(observation_id, a["asset_id"], a["kind"], a["external_id"], a["name"], a["version"],
          canonical_json(a["attributes"]), a["content_sha256"]) for a in report["assets"]],
    )
    db.executemany(
        cur,
        "INSERT INTO ai_asset_owners (observation_id,asset_id,owner_type,owner_ref) VALUES (?,?,?,?)",
        [(observation_id, a["asset_id"], o["type"], o["ref"])
         for a in report["assets"] for o in a["owners"]],
    )
    db.executemany(
        cur,
        """INSERT INTO ai_asset_relationships (observation_id,from_asset_id,relation,to_asset_id)
        VALUES (?,?,?,?)""",
        [(observation_id, e["from_asset_id"], e["relation"], e["to_asset_id"])
         for e in report["relationships"]],
    )
    return observation_id


# Joins any table with an observation_id to the latest observation of each source.
CURRENT = """JOIN ai_asset_observations o ON o.observation_id = {t}.observation_id
    JOIN ai_asset_sources s ON s.source_id = o.source_id AND s.last_observed_at = o.observed_at
    WHERE o.account_id = ?"""


def current_assets(conn, account_id: str) -> list[dict]:
    """Every asset in the latest observation of each of the account's sources."""
    cur = conn.cursor()
    db.execute(cur, f"""SELECT a.asset_id,a.kind,a.external_id,a.name,a.version,a.attributes,
        a.content_sha256,s.source_type,s.name,o.observed_at FROM ai_assets a {CURRENT.format(t='a')}
        ORDER BY a.kind,a.external_id,s.name""", (account_id,))
    keys = ("asset_id", "kind", "external_id", "name", "version", "attributes", "content_sha256",
            "source_type", "source_name", "observed_at")
    rows = [dict(zip(keys, row)) for row in cur.fetchall()]
    for row in rows:
        row["attributes"] = json.loads(row["attributes"])
    return rows


_HEADER = """SELECT observation_id,source_id,observed_at,recorded_at,
    asset_count,relationship_count,observation_sha256 FROM ai_asset_observations"""


def _header(row) -> dict:
    keys = ("observation_id", "source_id", "observed_at", "recorded_at",
            "asset_count", "relationship_count", "observation_sha256")
    return dict(zip(keys, row))


def list_observations(conn, account_id: str, source_id: str) -> list[dict]:
    """Observation history for one source, oldest first."""
    cur = conn.cursor()
    db.execute(cur, f"{_HEADER} WHERE account_id=? AND source_id=? ORDER BY observed_at",
               (account_id, source_id))
    return [_header(row) for row in cur.fetchall()]


def load_observation(conn, account_id: str, observation_id: str) -> dict | None:
    """Full asset set of one observation, or None if it belongs to another account."""
    cur = conn.cursor()
    db.execute(cur, f"{_HEADER} WHERE account_id=? AND observation_id=?", (account_id, observation_id))
    row = cur.fetchone()
    if not row:
        return None
    result = _header(row)
    db.execute(cur, "SELECT asset_id,owner_type,owner_ref FROM ai_asset_owners WHERE observation_id=?",
               (observation_id,))
    owners: dict[str, list] = {}
    for aid, otype, ref in cur.fetchall():
        owners.setdefault(aid, []).append({"type": otype, "ref": ref})
    db.execute(cur, """SELECT asset_id,kind,external_id,name,version,attributes,content_sha256
        FROM ai_assets WHERE observation_id=? ORDER BY asset_id""", (observation_id,))
    result["assets"] = [
        {"asset_id": aid, "kind": kind, "external_id": ext, "name": name, "version": version,
         "attributes": json.loads(attrs), "content_sha256": digest,
         "owners": sorted(owners.get(aid, []), key=lambda o: (o["type"], o["ref"]))}
        for aid, kind, ext, name, version, attrs, digest in cur.fetchall()
    ]
    db.execute(cur, """SELECT from_asset_id,relation,to_asset_id FROM ai_asset_relationships
        WHERE observation_id=? ORDER BY from_asset_id,relation,to_asset_id""", (observation_id,))
    result["relationships"] = [
        {"from_asset_id": f, "relation": r, "to_asset_id": t} for f, r, t in cur.fetchall()
    ]
    return result


def diff_observation(conn, account_id: str, observation_id: str) -> dict | None:
    """Changes in one observation relative to the same source's previous observation."""
    current = load_observation(conn, account_id, observation_id)
    if current is None:
        return None
    cur = conn.cursor()
    db.execute(
        cur,
        """SELECT observation_id FROM ai_asset_observations
        WHERE account_id=? AND source_id=? AND observed_at<? ORDER BY observed_at DESC LIMIT 1""",
        (account_id, current["source_id"], current["observed_at"]),
    )
    row = cur.fetchone()
    previous = load_observation(conn, account_id, row[0]) if row else None
    return models.diff_observations(previous, current)
