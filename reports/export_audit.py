# reports/export_audit.py
import csv
import hashlib
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import aws_clients, config, evidence_manifest, logger, repo
from common.db import db


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _spreadsheet_safe(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def export_audit_report(*, campaign_id: str | None = None,
                        account_scopes: list[str] | None = None,
                        requested_by: str | None = None,
                        max_rows: int | None = None,
                        agent_certifications: list[dict] | None = None):
    """agent_certifications go into the evidence artifact; the access review artifacts keep their format."""
    if max_rows is not None and len(agent_certifications or ()) > max_rows:
        raise ValueError(f"Export exceeds the {max_rows} record limit")
    ts = datetime.now(timezone.utc)
    date_part = ts.strftime("%Y-%m-%d")
    run_id = str(uuid.uuid4())
    report_dir = "reports"
    os.makedirs(report_dir, exist_ok=True)
    filename_csv = f"{report_dir}/access_certification_{date_part}_{run_id}.csv"
    filename_json = f"{report_dir}/access_certification_{date_part}_{run_id}.json"
    filename_evidence = f"{report_dir}/access_certification_{date_part}_{run_id}.evidence.json"
    filename_manifest = (
        f"{report_dir}/access_certification_{date_part}_{run_id}.manifest.json"
    )

    logger.log(
        "export_audit",
        "start",
        f"Generating Audit Artifacts ({filename_csv}, {filename_json})",
        details={"db": config.redact_db_url()},
    )

    try:
        with db.read_snapshot() as conn:  # a decision saved meanwhile appears whole or not at all
            rows = repo.fetch_reviews_for_export(
                conn, campaign_id=campaign_id, account_scopes=account_scopes,
                max_rows=max_rows,
            )
            annotations = {}
            source_manifests = {}
            review_manifests = {}
            eligibility = {}
            invalidations = {}
            source_cache = {}
            bindings = repo.review_evidence_bindings(conn, [row[0] for row in rows])
            assessments = repo.review_assessment_payloads(conn, bindings)
            for row in rows:
                binding = bindings.get(row[0])
                pinned = evidence_manifest.review_manifest(
                    conn, row[0], source_cache=source_cache, binding=binding) if binding else None
                if row[15] and row[15] not in source_manifests:
                    cached = source_cache.get(row[15])
                    source_manifests[row[15]] = cached[0] if cached else evidence_manifest.source_manifest(conn, row[15])
                if pinned:
                    review_manifests[row[0]] = pinned
                if row[15] and row[15] not in invalidations:
                    invalidations[row[15]] = repo.list_evidence_invalidations(conn, row[15])
                eligible = None
                if pinned:
                    body = pinned["manifest"]
                    key = (body["account_id"], body["source_scope"], body["snapshot_id"])
                    if key not in eligibility:
                        current = repo.eligible_published_snapshot(conn, *key[:2])
                        eligibility[key] = bool(current and current["snapshot_id"] == key[2])
                    eligible = eligibility[key]
                annotations[row[0]] = {
                    "assessment": assessments.get(row[0]),
                    "source_manifest_sha256": (
                        pinned["manifest"]["source_manifest_sha256"] if pinned else None
                    ),
                    "review_manifest_sha256": pinned["sha256"] if pinned else None,
                    "evidence_invalidations": invalidations.get(row[15], []),
                    "current_snapshot_eligible_at_export": eligible,
                    "eligibility_checked_at": ts.isoformat() if pinned else None,
                }

        if not rows and not agent_certifications:
            raise LookupError(
                "No access review records to export (blocking empty artifact)."
            )

        # Integrity: counts by status (index 5 per fetch_reviews_for_export contract)
        status_counts = {}
        for row in rows:
            if len(row) != 48:
                raise RuntimeError(
                    f"Unexpected export row width {len(row)}; expected 48."
                )
            status = row[5]
            status_counts[status] = status_counts.get(status, 0) + 1

        # Write CSV
        with open(filename_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(
                [
                    "Review ID",
                    "Campaign ID",
                    "User",
                    "Role",
                    "Risk Level",
                    "Decision Status",
                    "Reviewer Comment",
                    "AI Summary",
                    "Created At",
                    "Reviewed At",
                    "Remediated At",
                    "AI Source",
                    "AI Model",
                    "AI Prompt Version",
                    "AI Generated At",
                    "Snapshot ID",
                    "Grant ID",
                    "Observation ID",
                    "Risk Assessment ID",
                    "Grant Type",
                    "Grant Source",
                    "Policy Version",
                    "Policy SHA256",
                    "Risk Reason",
                    "Risk Evidence",
                    "Risk Rule Version",
                    "Policy Document",
                    "Evidence State",
                    "Policy Evidence Status",
                    "Missing Policy Reason",
                    "Source Coverage",
                    "AI Authority",
                    "AI Artifact ID",
                    "AI Output SHA256",
                    "AI Citations",
                    "AI Validated Artifact",
                    "Decision Events",
                    "Workflow Events",
                    "Remediation Approval Events",
                    "Remediation Action Events",
                    "Observed Principal ARN",
                    "Remediation Reconciliation Events",
                    "AI Provider Provenance State",
                    "AI Approval Version",
                    "AI Provider Region",
                    "AI Prompt SHA256",
                    "AI Provider Input SHA256",
                    "AI Input Classes",
                    "Assessment",
                    "Source Manifest SHA256",
                    "Review Manifest SHA256",
                    "Evidence Invalidations",
                    "Current Snapshot Eligible At Export",
                    "Eligibility Checked At",
                    "Effective Access Evaluated",
                ]
            )
            for row in rows:
                note = annotations[row[0]]
                extra = (
                    json.dumps(note["assessment"], sort_keys=True)
                    if note["assessment"] is not None else None,
                    note["source_manifest_sha256"],
                    note["review_manifest_sha256"],
                    json.dumps(note["evidence_invalidations"], sort_keys=True),
                    note["current_snapshot_eligible_at_export"],
                    note["eligibility_checked_at"],
                    False,
                )
                writer.writerow(tuple(_spreadsheet_safe(value) for value in (*row, *extra)))

        # Write JSON canonical
        json_records = [
            {
                "review_id": r[0],
                "campaign_id": r[1],
                "user": r[2],
                "role": r[3],
                "risk_level": r[4],
                "effective_access_evaluated": False,
                "status": r[5],
                "reviewer_comment": r[6],
                "ai_summary": r[7],
                "created_at": str(r[8]) if r[8] else None,
                "reviewed_at": str(r[9]) if r[9] else None,
                "remediated_at": str(r[10]) if r[10] else None,
                "ai_source": r[11],
                "ai_model": r[12],
                "ai_prompt_version": r[13],
                "ai_generated_at": str(r[14]) if r[14] else None,
                "snapshot_id": r[15],
                "grant_id": r[16],
                "observation_id": r[17],
                "risk_assessment_id": r[18],
                "grant_type": r[19],
                "grant_source": r[20],
                "policy_version": r[21],
                "policy_sha256": r[22],
                "risk_reason": r[23],
                "risk_evidence": json.loads(r[24]) if r[24] else None,
                "risk_rule_version": r[25],
                "policy_document": json.loads(r[26]) if r[26] else None,
                "evidence_state": r[27],
                "review_scope": "GRANT_PATH" if r[16] else "LEGACY_UNKNOWN_PATH",
                "principal_access_status": "not_evaluated" if r[16] else "unknown",
                "policy_evidence_status": r[28],
                "missing_policy_reason": r[29],
                "source_coverage": json.loads(r[30]) if r[30] else None,
                "ai_authority": r[31],
                "ai_artifact_id": r[32],
                "ai_output_sha256": r[33],
                "ai_citations": json.loads(r[34]) if r[34] else None,
                "ai_validated_artifact": r[35],
                "decision_events": json.loads(r[36]),
                "workflow_events": json.loads(r[37]),
                "remediation_approval_events": json.loads(r[38]),
                "remediation_action_events": json.loads(r[39]),
                "observed_principal_arn": r[40],
                "remediation_reconciliation_events": json.loads(r[41]),
                "ai_provider_provenance_state": r[42],
                "ai_approval_version": r[43],
                "ai_provider_region": r[44],
                "ai_prompt_sha256": r[45],
                "ai_provider_input_sha256": r[46],
                "ai_input_classes": json.loads(r[47]) if r[47] else None,
                **annotations[r[0]],
            }
            for r in rows
        ]
        with open(filename_json, "w", encoding="utf-8") as jf:
            json.dump(json_records, jf, ensure_ascii=False, indent=2)

        evidence_bundle = {
            "schema_version": "audit-evidence-v1",
            "generated_at": ts.isoformat(),
            "source_manifests": {
                snapshot_id: item for snapshot_id, item in source_manifests.items()
                if item is not None
            },
            "review_manifests": review_manifests,
            **({} if agent_certifications is None else {"agent_certifications": agent_certifications}),
        }
        with open(filename_evidence, "w", encoding="utf-8") as ef:
            json.dump(evidence_bundle, ef, ensure_ascii=False, indent=2, sort_keys=True)

        # Hashes
        with open(filename_csv, "rb") as f:
            csv_hash = _sha256_bytes(f.read())
        with open(filename_json, "rb") as f:
            json_hash = _sha256_bytes(f.read())
        with open(filename_evidence, "rb") as f:
            evidence_hash = _sha256_bytes(f.read())

        manifest = {
            "export_run_id": run_id,
            "generated_at": ts.isoformat(),
            "record_count": len(rows),
            **({} if agent_certifications is None else {"agent_certification_count": len(agent_certifications)}),
            "effective_access_evaluated": False,
            "schema_version": config.SCHEMA_VERSION,
            "scope": {"campaign_id": campaign_id,
                      "account_scopes": account_scopes,
                      "requested_by": requested_by},
            "artifacts": {
                "csv": {"path": os.path.basename(filename_csv), "sha256": csv_hash},
                "json": {"path": os.path.basename(filename_json), "sha256": json_hash},
                "evidence": {"path": os.path.basename(filename_evidence), "sha256": evidence_hash},
            },
        }
        with open(filename_manifest, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, ensure_ascii=False, indent=2, sort_keys=True)
        with open(filename_manifest, "rb") as mf:
            manifest_hash = _sha256_bytes(mf.read())

        # Optional S3 upload
        audit_bucket = os.getenv("AUDIT_S3_BUCKET")
        local_only = config.is_local_only()
        if audit_bucket and not local_only:
            from botocore.config import Config as BotoConfig

            s3 = aws_clients.client(
                "s3",
                client_config=BotoConfig(
                    connect_timeout=10, read_timeout=30, retries={"max_attempts": 3}
                ),
            )
            prefix = (os.getenv("AUDIT_S3_PREFIX", "") or "").strip().strip("/")
            # Guard against path traversal in prefix
            if ".." in prefix.split("/"):
                raise ValueError("Invalid AUDIT_S3_PREFIX: must not contain '..'")
            base_path = (
                f"{prefix}/access_reviews/{date_part}"
                if prefix
                else f"access_reviews/{date_part}"
            )
            export_path = f"{base_path}/{run_id}"
            s3_csv_key = f"{export_path}/access_certification.csv"
            s3_json_key = f"{export_path}/access_certification.json"

            common_meta = {
                "generated_at": ts.isoformat(),
                "record_count": str(len(rows)),
                "csv_sha256": csv_hash,
                "json_sha256": json_hash,
            }

            encryption = {"ServerSideEncryption": "AES256"}
            kms_key = os.getenv("AUDIT_S3_KMS_KEY_ID", "").strip()
            if kms_key:
                encryption = {"ServerSideEncryption": "aws:kms",
                              "SSEKMSKeyId": kms_key}
            s3.upload_file(
                filename_csv,
                audit_bucket,
                s3_csv_key,
                ExtraArgs={
                    "Metadata": common_meta,
                    "ContentType": "text/csv",
                    **encryption,
                },
            )
            s3.upload_file(
                filename_json,
                audit_bucket,
                s3_json_key,
                ExtraArgs={
                    "Metadata": common_meta,
                    "ContentType": "application/json",
                    **encryption,
                },
            )
            s3.upload_file(
                filename_evidence,
                audit_bucket,
                f"{export_path}/evidence.json",
                ExtraArgs={
                    "Metadata": common_meta,
                    "ContentType": "application/json",
                    **encryption,
                },
            )
            s3.upload_file(
                filename_manifest,
                audit_bucket,
                f"{export_path}/manifest.json",
                ExtraArgs={
                    "Metadata": {"manifest_sha256": manifest_hash},
                    "ContentType": "application/json",
                    **encryption,
                },
            )
            s3_location = f"s3://{audit_bucket}/{export_path}"
        else:
            s3_location = None

        with db.get_connection() as _audit_conn:
            repo.insert_audit_log(
                _audit_conn,
                str(uuid.uuid4()),
                datetime.now(timezone.utc),
                "INFO",
                "export_audit",
                "success",
                "Audit artifacts generated.",
                details={
                    "records": len(rows),
                    "status_counts": status_counts,
                    "csv_sha256": csv_hash,
                    "json_sha256": json_hash,
                    "evidence_sha256": evidence_hash,
                    "manifest_sha256": manifest_hash,
                    "export_run_id": run_id,
                    "s3_location": s3_location,
                    "campaign_id": campaign_id,
                    "account_scopes": account_scopes,
                    "requested_by": requested_by,
                    "record_count": len(rows),
                    "generated_at": ts.isoformat(),
                },
            )
        logger.log(
            "export_audit",
            "success",
            "Audit artifacts generated.",
            details={
                "records": len(rows),
                "status_counts": status_counts,
                "csv_path": os.path.abspath(filename_csv),
                "json_path": os.path.abspath(filename_json),
                "evidence_path": os.path.abspath(filename_evidence),
                "manifest_path": os.path.abspath(filename_manifest),
                "csv_sha256": csv_hash,
                "json_sha256": json_hash,
                "evidence_sha256": evidence_hash,
                "manifest_sha256": manifest_hash,
                "s3_location": s3_location,
            },
        )

    except Exception as e:
        logger.log(
            "export_audit",
            "error",
            f"Error generating audit report: {e}",
            level="ERROR",
        )
        raise

    return {
        "export_run_id": run_id,
        "csv": filename_csv,
        "json": filename_json,
        "evidence": filename_evidence,
        "manifest": filename_manifest,
        "s3_location": s3_location,
        "record_count": len(rows),
        "csv_sha256": csv_hash,
        "json_sha256": json_hash,
        "evidence_sha256": evidence_hash,
        "manifest_sha256": manifest_hash,
        "generated_at": ts.isoformat(),
    }


if __name__ == "__main__":
    export_audit_report()
