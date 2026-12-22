"""Atomic publication for additional, explicitly scoped identity sources."""

import hashlib
import uuid
from datetime import datetime, timezone

from common import evidence, logger, repo
from common.db import db


def _directory_rows(identities: list[dict]) -> list[dict]:
    return sorted((identity["Directory"] for identity in identities), key=lambda row: row["principal_id"])


def _directory_sha256(rows: list[dict]) -> str:
    return hashlib.sha256(evidence.canonical_json(rows).encode("utf-8")).hexdigest()


def _store_directory(conn, snapshot_id: str, rows: list[dict]):
    cur = conn.cursor()
    db.executemany(cur, """INSERT INTO identity_center_directory_users
        (snapshot_id,principal_id,identity_store_id,user_id,user_name,user_status,external_ids)
        VALUES (?,?,?,?,?,?,?)""", [
        (snapshot_id, row["principal_id"], row["identity_store_id"], row["user_id"], row["user_name"],
         row["user_status"], evidence.canonical_json(row["external_ids"])) for row in rows])
    db.executemany(cur, """INSERT INTO identity_center_directory_memberships
        (snapshot_id,user_principal_id,group_principal_id) VALUES (?,?,?)""", [
        (snapshot_id, row["principal_id"], group) for row in rows for group in row["groups"]])


def publish_source(
    account_id: str, source_scope: str, principals,
    *, source: str = "AWS", covered: list[str], unassessed: list[str],
):
    run_id = str(uuid.uuid4())
    started = datetime.now(timezone.utc).isoformat()
    with db.get_connection() as conn:
        repo.lock_inventory_remediation(conn)
        repo.start_discovery_attempt(conn, run_id, started, source, account_id, source_scope)
    identities = []
    observations = []
    try:
        for principal in principals:
            if not principal.get("UserId") or not principal.get("Arn"):
                raise ValueError("Principal identity is incomplete")
            identities.append(principal)
            for policy in principal.get("Policies", []):
                observations.append(
                    evidence.grant_observation(account_id, principal, policy, run_id)
                )
        missing = sum(
            item["evidence_status"] == "MISSING" for item in observations
        )
        coverage = {
            "scope_version": source_scope,
            "source_kind": source,
            "pagination_complete": True,
            "complete_for_declared_scope": True,
            "coverage": covered,
            "unassessed_surfaces": unassessed,
            "missing_policy_evidence": missing,
            "principal_count": len(identities),
            "grant_count": len(observations),
        }
        directory = None
        if source_scope == evidence.IDENTITY_CENTER_DIRECTORY_SCOPE:
            directory = _directory_rows(identities)
            # The receipt digest covers grants only, so the receipt pins these rows through its coverage.
            coverage["directory_sha256"] = _directory_sha256(directory)
        collected_at = datetime.now(timezone.utc).isoformat()
        with db.get_connection() as conn:
            repo.record_collection_success(
                conn, run_id, account_id, source_scope, collected_at,
                identities, observations, coverage,
            )
        with db.get_connection() as conn:
            repo.lock_inventory_remediation(conn)
            published = repo.publish_discovery_snapshot(
                conn, run_id, account_id, source_scope,
                collected_at, identities, observations,
                coverage,
            )
            if published and directory is not None:
                _store_directory(conn, run_id, directory)
        return {
            "status": "COMPLETE" if published else "INCOMPLETE",
            "snapshot_id": run_id if published else None,
            "account_id": account_id,
            "source_scope": source_scope,
            "principals_seen": len(identities),
            "grants_seen": len(observations),
            "missing_policy_evidence": missing,
        }
    except Exception as exc:
        with db.get_connection() as conn:
            collection_complete = repo.collection_succeeded(conn, run_id)
            repo.finish_discovery_run(
                conn, run_id, datetime.now(timezone.utc).isoformat(),
                "INCOMPLETE" if collection_complete else "FAILED",
                len(identities), 1,
                {"error_type": type(exc).__name__, "source_scope": source_scope,
                 "reason": "publication_failed" if collection_complete else "collection_failed"},
            )
        logger.log(
            "publish_source", "failed", "Source scan did not publish",
            level="ERROR", details={"run_id": run_id, "error_type": type(exc).__name__},
        )
        return {
            "status": "FAILED", "account_id": account_id,
            "source_scope": source_scope, "reason": "source_scan_failed",
        }
