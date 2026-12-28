"""Read models for the campaign, remediation, audit, and operations workspaces."""

import json
from datetime import datetime, timezone

from common import config, evidence, evidence_manifest, repo, snapshot_history, workflow
from common import policy_assessment
from common.db import db


def _scope_filter(column: str, scopes: list[str] | None, values: list):
    if scopes is None or "*" in scopes:
        return None
    if not scopes:
        return "1=0"
    values.extend(scopes)
    return f"{column} IN ({','.join('?' for _ in scopes)})"


def campaigns(conn, scopes: list[str] | None, *, limit=50, offset=0, state=None):
    cur = conn.cursor()
    values: list = []
    clauses = []
    scope_sql = _scope_filter("c.account_id", scopes, values)
    if scope_sql:
        clauses.append(scope_sql)
    if state:
        clauses.append("c.state=?")
        values.append(state)
    where = " AND ".join(clauses) if clauses else "1=1"
    db.execute(cur, f"""SELECT c.campaign_id,c.name,c.created_at,c.account_id,
        c.source_scope,c.snapshot_id,c.owner_sub,c.due_at,c.state,c.closed_at,
        COUNT(r.review_id),
        SUM(CASE WHEN r.status='PENDING' THEN 1 ELSE 0 END),
        SUM(CASE WHEN r.status='APPROVED' THEN 1 ELSE 0 END),
        SUM(CASE WHEN r.status='REVOKED' THEN 1 ELSE 0 END),
        SUM(CASE WHEN r.status='PENDING' AND r.exception_state='OPEN' THEN 1 ELSE 0 END),
        SUM(CASE WHEN r.status='PENDING' AND r.due_at IS NOT NULL
                      AND r.due_at<? THEN 1 ELSE 0 END)
        FROM campaigns c LEFT JOIN access_reviews r ON r.campaign_id=c.campaign_id
        WHERE {where} GROUP BY c.campaign_id
        ORDER BY c.created_at DESC,c.campaign_id LIMIT ? OFFSET ?""",
        [datetime.now(timezone.utc).isoformat(), *values, limit, offset])
    rows = cur.fetchall()
    items = [{
        "campaign_id": row[0], "name": row[1], "created_at": str(row[2]),
        "account_id": row[3], "source_scope": row[4], "snapshot_id": row[5],
        "owner_sub": row[6], "due_at": str(row[7]) if row[7] else None,
        "state": row[8], "closed_at": str(row[9]) if row[9] else None,
        "total_reviews": int(row[10] or 0), "pending": int(row[11] or 0),
        "approved": int(row[12] or 0), "revoked": int(row[13] or 0),
        "open_exceptions": int(row[14] or 0), "overdue": int(row[15] or 0),
    } for row in rows]
    db.execute(cur, f"SELECT COUNT(*) FROM campaigns c WHERE {where}", values)
    total = int(cur.fetchone()[0])
    return {"campaigns": items, "limit": limit, "offset": offset,
            "total": total, "has_more": offset + len(items) < total}


def campaign_reviewers(conn, campaign_id: str):
    cur = conn.cursor()
    db.execute(cur, """SELECT cr.reviewer_sub,cr.assigned_at,cr.assigned_by,
        COUNT(r.review_id),
        SUM(CASE WHEN r.status='PENDING' THEN 1 ELSE 0 END),
        SUM(CASE WHEN r.status IN ('APPROVED','REVOKED') THEN 1 ELSE 0 END)
        FROM campaign_reviewers cr LEFT JOIN access_reviews r
          ON r.campaign_id=cr.campaign_id
         AND r.assigned_reviewer_sub=cr.reviewer_sub
        WHERE cr.campaign_id=? GROUP BY cr.reviewer_sub,cr.assigned_at,cr.assigned_by
        ORDER BY cr.assigned_at,cr.reviewer_sub""", (campaign_id,))
    return [{"reviewer_sub": row[0], "assigned_at": str(row[1]),
             "assigned_by": row[2], "assigned": int(row[3] or 0),
             "pending": int(row[4] or 0), "completed": int(row[5] or 0)}
            for row in cur.fetchall()]


def campaign_progress(conn, campaign_id: str):
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    db.execute(cur, f"""SELECT status, severity, COUNT(*) AS total,
        COUNT(CASE WHEN status='PENDING' AND due_at<? THEN 1 END) AS overdue,
        COUNT(CASE WHEN status='PENDING' AND exception_state='OPEN' THEN 1 END) AS exceptions
        FROM (SELECT r.status,
            CASE WHEN r.observation_id IS NULL THEN rol.risk_level ELSE {policy_assessment.severity_sql()} END AS severity,
            r.due_at,r.exception_state FROM access_reviews r
            JOIN roles rol ON rol.role_id=r.role_id
            LEFT JOIN grant_risk_assessments gra ON gra.assessment_id=r.risk_assessment_id
            WHERE r.campaign_id=?) AS scoped GROUP BY status,severity""", (now, campaign_id))
    result = {"total": 0, "pending": 0, "approved": 0, "revoked": 0, "cancelled": 0,
              "critical_risk": 0, "high_risk": 0, "medium_risk": 0, "low_risk": 0,
              "unknown_risk": 0, "overdue": 0, "open_exceptions": 0}
    for status, risk, total, overdue, exceptions in cur.fetchall():
        result["total"] += total
        result[status.lower()] += total
        result[f"{(risk or 'UNKNOWN').lower()}_risk"] += total
        result["overdue"] += overdue
        result["open_exceptions"] += exceptions
    result["completed"] = result["approved"] + result["revoked"]
    result["completion_percent"] = round(100 * result["completed"] / result["total"], 1) if result["total"] else 0
    result["reviewers"] = campaign_reviewers(conn, campaign_id)
    return result


def campaign_reviews(conn, campaign_id: str, *, limit=100, offset=0, status=None):
    cur = conn.cursor()
    clauses = ["r.campaign_id=?"]
    values: list = [campaign_id]
    if status:
        clauses.append("r.status=?")
        values.append(status)
    where = " AND ".join(clauses)
    query = f"""SELECT r.review_id,r.status,r.assigned_reviewer_sub,r.due_at,
        r.exception_state,r.user_id,r.role_id,
        COALESCE(go.principal_name,u.user_name),COALESCE(go.policy_name,rol.role_name),
        CASE WHEN r.observation_id IS NULL THEN rol.risk_level ELSE {policy_assessment.severity_sql()} END,
        r.snapshot_id,ps.account_id
        FROM access_reviews r JOIN users u ON u.user_id=r.user_id
        JOIN roles rol ON rol.role_id=r.role_id
        LEFT JOIN grant_observations go ON go.observation_id=r.observation_id
        LEFT JOIN grant_risk_assessments gra ON gra.assessment_id=r.risk_assessment_id
        LEFT JOIN published_snapshots ps ON ps.snapshot_id=r.snapshot_id
        WHERE {where} ORDER BY CASE WHEN r.due_at IS NULL THEN 1 ELSE 0 END,
        r.due_at,r.created_at,r.review_id LIMIT ? OFFSET ?"""
    db.execute(cur, query, [*values, limit, offset])
    rows = cur.fetchall()
    db.execute(cur, f"SELECT COUNT(*) FROM access_reviews r WHERE {where}", values)
    total = int(cur.fetchone()[0])
    items = [{
        "review_id": row[0], "status": row[1], "assigned_reviewer_sub": row[2],
        "due_at": str(row[3]) if row[3] else None, "exception_state": row[4],
        "user_id": row[5], "role_id": row[6], "principal": row[7],
        "grant_name": row[8], "risk_level": row[9], "snapshot_id": row[10],
        "account_id": row[11],
    } for row in rows]
    return {"reviews": items, "limit": limit, "offset": offset,
            "total": total, "has_more": offset + len(items) < total}


def snapshot_candidates(conn, scopes: list[str] | None, *, account_id=None, limit=100, offset=0):
    cur = conn.cursor()
    values: list = []
    clauses = []
    scope_sql = _scope_filter("s.account_id", scopes, values)
    if scope_sql:
        clauses.append(scope_sql)
    if account_id:
        clauses.append("s.account_id=?")
        values.append(account_id)
    where = " AND ".join(clauses) if clauses else "1=1"
    db.execute(cur, f"""SELECT s.snapshot_id,s.account_id,s.source_scope,s.published_at,
        s.users_seen,s.coverage,d.status,d.source,d.started_at,d.completed_at,
        d.errors,h.attempt_id,p.snapshot_id,hd.status
        FROM published_snapshots s JOIN discovery_runs d ON d.run_id=s.snapshot_id
        LEFT JOIN source_attempt_heads h ON h.account_id=s.account_id AND h.source_scope=s.source_scope
        LEFT JOIN discovery_runs hd ON hd.run_id=h.attempt_id
        LEFT JOIN source_publications p ON p.account_id=s.account_id AND p.source_scope=s.source_scope
        WHERE {where} ORDER BY s.published_at DESC,s.snapshot_id LIMIT ? OFFSET ?""",
        [*values, limit, offset])
    rows = cur.fetchall()
    items = []
    for row in rows:
        coverage = json.loads(row[5]) if row[5] else {}
        current = row[0] == row[12]
        eligible = repo.eligible_published_snapshot(conn, row[1], row[2])
        items.append({
            "snapshot_id": row[0], "account_id": row[1], "source_scope": row[2],
            "published_at": str(row[3]), "users_seen": row[4], "coverage": coverage,
            "discovery_status": row[6], "discovery_source": row[7],
            "started_at": str(row[8]) if row[8] else None,
            "completed_at": str(row[9]) if row[9] else None, "errors": row[10],
            "latest_attempt_id": row[11], "latest_attempt_status": row[13],
            "is_current_publication": current,
            "eligible_for_campaign": bool(
                row[2] in evidence.CAMPAIGN_SCOPES and eligible and eligible["snapshot_id"] == row[0]),
        })
    db.execute(cur, f"SELECT COUNT(*) FROM published_snapshots s WHERE {where}", values)
    total = int(cur.fetchone()[0])
    return {"snapshots": items, "limit": limit, "offset": offset, "total": total,
            "has_more": offset + len(items) < total}


def snapshot_readiness(conn, snapshot_id: str, scopes: list[str] | None):
    cur = conn.cursor()
    values: list = [snapshot_id]
    clauses = ["s.snapshot_id=?"]
    scope_sql = _scope_filter("s.account_id", scopes, values)
    if scope_sql:
        clauses.append(scope_sql)
    db.execute(cur, f"""SELECT s.snapshot_id,s.account_id,s.source_scope,s.published_at,
        s.users_seen,s.coverage,d.status,d.source,d.errors,h.attempt_id,p.snapshot_id,hd.status
        FROM published_snapshots s JOIN discovery_runs d ON d.run_id=s.snapshot_id
        LEFT JOIN source_attempt_heads h ON h.account_id=s.account_id AND h.source_scope=s.source_scope
        LEFT JOIN discovery_runs hd ON hd.run_id=h.attempt_id
        LEFT JOIN source_publications p ON p.account_id=s.account_id AND p.source_scope=s.source_scope
        WHERE {' AND '.join(clauses)}""", values)
    row = cur.fetchone()
    if not row:
        return None
    coverage = json.loads(row[5]) if row[5] else {}
    blockers = []
    if row[6] != "COMPLETE":
        blockers.append({"code": "DISCOVERY_INCOMPLETE", "message": "The published discovery run is not complete."})
    if row[10] != snapshot_id:
        blockers.append({"code": "NOT_CURRENT_PUBLICATION", "message": "A different snapshot is currently published for this account and source."})
    if row[9] != snapshot_id or row[11] != "COMPLETE":
        blockers.append({"code": "NEWER_DISCOVERY_ATTEMPT", "message": "A newer discovery attempt must complete before this snapshot can be used."})
    if not coverage.get("complete_for_declared_scope"):
        blockers.append({"code": "COVERAGE_INCOMPLETE", "message": "The snapshot does not declare complete coverage for its source scope."})
    eligible = repo.eligible_published_snapshot(conn, row[1], row[2])
    if not eligible or eligible["snapshot_id"] != snapshot_id:
        if not any(blocker["code"] == "NEWER_DISCOVERY_ATTEMPT" for blocker in blockers):
            blockers.append({"code": "SNAPSHOT_NOT_ELIGIBLE", "message": "The snapshot fails freshness or publication eligibility checks."})
    metadata = snapshot_history.snapshot_metadata(conn, snapshot_id, scopes)
    if metadata["invalidations"]:
        blockers.append({"code": "EVIDENCE_INVALIDATED", "message": "This published evidence was invalidated and must not start a new campaign."})
    risk_complete = repo.snapshot_risk_complete(conn, snapshot_id, evidence.POLICY_RULE_VERSION)
    if not risk_complete:
        blockers.append({"code": "RISK_ASSESSMENT_INCOMPLETE", "message": "Risk assessment is not complete for every grant in this snapshot."})
    grant_count = len(repo.list_assessed_grants(conn, snapshot_id, evidence.POLICY_RULE_VERSION)) if risk_complete else 0
    if risk_complete and grant_count == 0:
        blockers.append({"code": "NO_REVIEWABLE_GRANTS", "message": "No assessed grant paths are available for certification."})
    active = repo.active_campaign_for_snapshot(conn, snapshot_id)
    if active:
        blockers.append({"code": "ACTIVE_CAMPAIGN_EXISTS", "message": "An open or paused campaign already uses this snapshot or still has pending reviews of its grants. Finish that campaign first, or cancel it if its scan was invalidated."})
    return {
        "snapshot_id": row[0], "account_id": row[1], "source_scope": row[2],
        "published_at": str(row[3]), "users_seen": row[4], "coverage": coverage,
        "discovery_status": row[6], "discovery_source": row[7], "errors": row[8],
        "latest_attempt_id": row[9], "published_snapshot_id": row[10],
        "latest_attempt_status": row[11],
        "latest_attempt_outcome": (
            repo.discovery_attempt_outcome(conn, row[9]) if row[9] else None
        ),
        "source_manifest_sha256": metadata["manifest_sha256"],
        "observation_window": metadata["observation_window"],
        "evidence_invalidations": metadata["invalidations"],
        "risk_assessment_complete": risk_complete, "reviewable_grants": grant_count,
        "existing_campaign_id": active, "eligible_for_campaign": not blockers,
        "blockers": blockers,
    }


def audit_review_evidence(
    conn, review_id: str, scopes: list[str] | None,
) -> dict | None:
    """Reconstruct one authorized historical review from its frozen evidence."""
    values: list = [review_id]
    scope_sql = _scope_filter("c.account_id", scopes, values)
    where = "r.review_id=?" + (f" AND {scope_sql}" if scope_sql else "")
    cur = conn.cursor()
    db.execute(
        cur,
        f"""SELECT r.review_id,r.campaign_id,c.name,c.account_id,c.source_scope,
                   r.status,r.reviewer_sub,r.reviewer_comment,r.created_at,
                   r.reviewed_at,r.snapshot_id,r.grant_id,r.observation_id,
                   r.risk_assessment_id,COALESCE(go.principal_name,u.user_name),
                   COALESCE(go.policy_name,rol.role_name),
                   COALESCE(go.policy_document,rol.policy_document),
                   go.observed_at,go.evidence_status,go.missing_reason,
                   go.policy_version,go.policy_sha256,ps.published_at,ps.coverage,
                   CASE WHEN r.observation_id IS NULL THEN rol.risk_level
                        ELSE {policy_assessment.severity_sql()} END,
                   CASE WHEN r.observation_id IS NULL THEN ra.rule_version
                        ELSE pra.rule_version END
            FROM access_reviews r JOIN campaigns c ON c.campaign_id=r.campaign_id
            JOIN users u ON u.user_id=r.user_id JOIN roles rol ON rol.role_id=r.role_id
            LEFT JOIN grant_observations go ON go.observation_id=r.observation_id
              AND go.snapshot_id=r.snapshot_id AND go.grant_id=r.grant_id
            LEFT JOIN published_snapshots ps ON ps.snapshot_id=r.snapshot_id
            LEFT JOIN grant_risk_assessments gra ON gra.assessment_id=r.risk_assessment_id
            LEFT JOIN policy_risk_assessments pra ON pra.assessment_id=gra.policy_assessment_id
            LEFT JOIN risk_assessments ra ON ra.role_id=r.role_id
            WHERE {where}""",
        values,
    )
    row = cur.fetchone()
    if row is None:
        return None
    source = evidence_manifest.source_summary(conn, row[10]) if row[10] else None
    bindings = repo.review_evidence_bindings(conn, [review_id])
    binding = bindings.get(review_id)
    review = evidence_manifest.review_manifest(conn, review_id, binding=binding) if binding else None
    assessment = repo.review_assessment_payloads(conn, bindings).get(review_id)
    current = (
        repo.eligible_published_snapshot(conn, row[3], row[4])
        if source and row[3] and row[4] else None
    )
    return {
        "review_id": row[0], "campaign_id": row[1], "campaign_name": row[2],
        "account_id": row[3], "source_scope": row[4],
        "status": row[5], "reviewer_sub": row[6], "reviewer_comment": row[7],
        "review_created_at": str(row[8]),
        "decision_recorded_at": str(row[9]) if row[9] else None,
        "snapshot_id": row[10], "grant_id": row[11],
        "observation_id": row[12], "risk_assessment_id": row[13],
        "principal_name": row[14], "policy_name": row[15],
        "policy_document": json.loads(row[16]) if row[16] else None,
        "observed_at": str(row[17]) if row[17] else None,
        "policy_evidence_status": row[18] or "UNKNOWN_LEGACY",
        "missing_policy_reason": row[19], "policy_version": row[20],
        "policy_sha256": row[21],
        "snapshot_published_at": str(row[22]) if row[22] else None,
        "source_coverage": json.loads(row[23]) if row[23] else None,
        "risk_level": row[24], "risk_rule_version": row[25],
        "review_scope": "GRANT_PATH" if row[11] else "LEGACY_UNKNOWN_PATH",
        "principal_access_status": "not_evaluated" if row[11] else "unknown",
        "observed_path": binding,
        "assessment": assessment,
        "source_manifest_sha256": source["sha256"] if source else None,
        "review_manifest": review,
        "evidence_invalidations": (
            repo.list_evidence_invalidations(conn, row[10]) if row[10] else []
        ),
        "current_snapshot_eligible": (
            bool(current and current["snapshot_id"] == row[10])
            if source else None
        ),
        "decision_history": workflow.review_history(conn, review_id),
        "remediation_history": repo.remediation_history(conn, review_id),
    }


def remediation_eligibility(conn, review_id: str, approver_sub: str):
    cur = conn.cursor()
    db.execute(cur, f"""SELECT r.status,r.reviewer_sub,r.snapshot_id,r.grant_id,
        r.observation_id,r.risk_assessment_id,r.campaign_id,
        CASE WHEN r.observation_id IS NULL THEN u.user_name ELSE go.principal_name END,
        CASE WHEN r.observation_id IS NULL THEN rol.role_name ELSE go.policy_name END,
        CASE WHEN r.observation_id IS NULL THEN rol.risk_level ELSE {policy_assessment.severity_sql()} END,
        c.account_id,c.source_scope,c.name,r.reviewer_comment
        FROM access_reviews r JOIN campaigns c ON c.campaign_id=r.campaign_id
        JOIN users u ON u.user_id=r.user_id JOIN roles rol ON rol.role_id=r.role_id
        LEFT JOIN grant_observations go ON go.observation_id=r.observation_id
        LEFT JOIN grant_risk_assessments gra ON gra.assessment_id=r.risk_assessment_id
        WHERE r.review_id=?""", (review_id,))
    row = cur.fetchone()
    if not row:
        return None
    blockers = []
    if row[0] != "REVOKED":
        blockers.append({"code": "REVIEW_NOT_REVOKED", "message": "Only a recorded revoke decision can enter remediation approval."})
    if not row[1]:
        blockers.append({"code": "REVIEWER_IDENTITY_MISSING", "message": "The original reviewer identity is not verified."})
    elif row[1] == approver_sub:
        blockers.append({"code": "SELF_APPROVAL", "message": "The reviewer cannot approve or decline their own remediation."})
    decision_event = repo.authenticated_revocation_event(conn, review_id)
    if not decision_event:
        blockers.append({"code": "AUTHENTICATED_REVOCATION_REQUIRED", "message": "A snapshot-bound decision from the authenticated review workflow is required."})
    binding = repo.review_evidence_binding(conn, review_id)
    if not binding:
        blockers.append({"code": "EVIDENCE_NOT_PINNED", "message": "Complete snapshot-pinned grant evidence is required."})
    else:
        if binding["grant_type"] not in repo.REMEDIATION_ACTIONS:
            blockers.append({"code": "UNSUPPORTED_GRANT_TYPE", "message": "This grant type is not supported by the remediation worker."})
        if binding["evidence_status"] != "COMPLETE" or not binding["principal_arn"]:
            blockers.append({"code": "INCOMPLETE_EVIDENCE", "message": "Complete principal and grant evidence is required."})
        current = repo.eligible_published_snapshot(
            conn, binding["account_id"], binding["source_scope"],
            required_source=config.remediation_source_mode(),
        )
        if not current or current["snapshot_id"] != binding["snapshot_id"]:
            blockers.append({"code": "SNAPSHOT_NOT_CURRENT", "message": "The bound AWS snapshot is no longer eligible."})
        if not repo.is_current_grant_for_review(conn, review_id):
            blockers.append({"code": "GRANT_NOT_CURRENT", "message": "The exact observed grant is no longer current or cannot be verified."})
    approval = repo.get_remediation_approval(conn, review_id)
    if approval:
        blockers.append({"code": "ALREADY_APPROVED", "message": "An independent approval already exists for this discovery run."})
    decline = repo.remediation_decline(conn, review_id)
    if decline:
        blockers.append({"code": "ALREADY_DECLINED", "message": "This remediation request has already been declined."})
    history = repo.remediation_history(conn, review_id)
    existing_action = bool(history["action_events"])
    return {
        "review_id": review_id, "campaign_id": row[6], "campaign_name": row[12],
        "account_id": row[10], "source_scope": row[11], "principal": row[7],
        "grant_name": row[8], "risk_level": row[9], "status": row[0],
        "reviewer_sub": row[1], "reviewer_comment": row[13],
        "snapshot_id": binding["snapshot_id"] if binding else row[2],
        "grant_id": binding["grant_id"] if binding else row[3],
        "observation_id": binding["observation_id"] if binding else row[4],
        "risk_assessment_id": binding["risk_assessment_id"] if binding else row[5],
        "grant_type": binding["grant_type"] if binding else None,
        "action_type": repo.REMEDIATION_ACTIONS.get(binding["grant_type"]) if binding else None,
        "principal_arn": binding["principal_arn"] if binding else None,
        "eligible": not blockers, "blockers": blockers,
        "approval": {"approver_sub": approval[0], "approved_at": str(approval[1]),
                     "discovery_run_id": approval[2]} if approval else None,
        "execution_state": (history["action_events"][-1]["event_type"] if existing_action else "NOT_STARTED"),
        "history": history,
    }


def remediation_queue(conn, scopes: list[str] | None, approver_sub: str,
                      *, limit=50, offset=0):
    cur = conn.cursor()
    values: list = []
    scope_sql = _scope_filter("c.account_id", scopes, values)
    clauses = ["r.status='REVOKED'"]
    if scope_sql:
        clauses.append(scope_sql)
    where = " AND ".join(clauses)
    db.execute(cur, f"""SELECT COUNT(*) FROM access_reviews r
        JOIN campaigns c ON c.campaign_id=r.campaign_id
        WHERE {where}""", values)
    total = int(cur.fetchone()[0])
    db.execute(cur, f"""SELECT r.review_id FROM access_reviews r
        JOIN campaigns c ON c.campaign_id=r.campaign_id
        WHERE {where} ORDER BY r.reviewed_at DESC,r.review_id LIMIT ? OFFSET ?""",
        [*values, limit, offset])
    ids = [row[0] for row in cur.fetchall()]
    items = []
    for review_id in ids:
        item = remediation_eligibility(conn, review_id, approver_sub)
        if not item:
            continue
        if item["approval"]:
            state = item["execution_state"] if item["execution_state"] != "NOT_STARTED" else "APPROVED"
        elif repo.remediation_decline(conn, review_id):
            state = "DECLINED"
        else:
            state = "AWAITING_APPROVAL"
        item["workflow_state"] = state
        item.pop("history", None)
        items.append(item)
    return {"items": items, "limit": limit, "offset": offset,
            "total": total, "has_more": offset + len(items) < total}


def _audit_event_details(conn, kind: str, event_id: str) -> dict:
    queries = {
        "WORKFLOW": ("review_workflow_events", "previous_value,new_value,details"),
        "REVIEWER": ("campaign_reviewer_events", "reviewer_sub"),
        "DECISION": ("review_decision_events",
                     "reviewer_comment AS comment,snapshot_id,grant_id,observation_id,"
                     "risk_assessment_id,decision_origin"),
        "APPROVAL": ("remediation_approval_events",
                     "approval_id,decision_event_id,approval_reason AS reason,"
                     "snapshot_id,grant_id,observation_id,risk_assessment_id,"
                     "grant_type,action_type"),
        "DECLINE": ("remediation_approval_declines",
                    "decision_event_id,reason,snapshot_id,grant_id,"
                    "observation_id,risk_assessment_id"),
        "ACTION": ("remediation_action_events",
                   "attempt_id,approval_event_id,action_type,snapshot_id,"
                   "grant_id,fencing_token,evidence_json"),
        "RECONCILIATION": ("remediation_reconciliation_events",
                           "request_id,hold_event_id,event_sequence,snapshot_id,"
                           "grant_id,fencing_token,evidence_json"),
    }
    table, columns = queries[kind]
    key = "decline_id" if kind == "DECLINE" else "event_id"
    cur = conn.cursor()
    db.execute(cur, f"SELECT {columns} FROM {table} WHERE {key}=?", (event_id,))
    row = cur.fetchone()
    if row is None:
        return {}
    result = dict(zip((column[0] for column in cur.description), row))
    for field in ("details", "evidence_json"):
        if field in result:
            parsed = json.loads(result.pop(field))
            result["evidence" if field == "evidence_json" else field] = parsed
    return result


def audit_events(conn, scopes: list[str] | None, *, limit=100, offset=0,
                 campaign_id=None, account_id=None, review_id=None,
                 principal=None, actor_sub=None, decision=None, event_type=None,
                 remediation_status=None, since=None, until=None):
    campaign_values: list = []
    campaign_clauses = []
    scope_sql = _scope_filter("c.account_id", scopes, campaign_values)
    if scope_sql:
        campaign_clauses.append(scope_sql)
    if account_id:
        campaign_clauses.append("c.account_id=?")
        campaign_values.append(account_id)
    if campaign_id:
        campaign_clauses.append("c.campaign_id=?")
        campaign_values.append(campaign_id)
    campaign_where = " AND ".join(campaign_clauses) if campaign_clauses else "1=1"

    review_values: list = []
    review_clauses = []
    if review_id:
        review_clauses.append("r.review_id=?")
        review_values.append(review_id)
    if principal:
        review_clauses.append("LOWER(COALESCE(go.principal_name,u.user_name)) LIKE ?")
        review_values.append(f"%{principal.lower()}%")
    review_where = " AND ".join(review_clauses) if review_clauses else "1=1"
    include_campaign = not principal and not review_id
    campaign_only = "1=1" if include_campaign else "1=0"

    query = f"""WITH scoped_campaigns AS (
        SELECT c.campaign_id FROM campaigns c WHERE {campaign_where}
    ), scoped_reviews AS (
        SELECT r.review_id,r.campaign_id FROM access_reviews r
        JOIN scoped_campaigns c ON c.campaign_id=r.campaign_id
        JOIN users u ON u.user_id=r.user_id
        LEFT JOIN grant_observations go ON go.observation_id=r.observation_id
        WHERE {review_where}
    ), audit_rows AS (
        SELECT w.event_id,w.campaign_id,w.review_id,w.event_type,
            w.actor_sub,w.created_at,NULL AS decision,'WORKFLOW' AS kind
        FROM review_workflow_events w
        JOIN scoped_campaigns c ON c.campaign_id=w.campaign_id
        LEFT JOIN scoped_reviews r ON r.review_id=w.review_id
        WHERE (w.review_id IS NULL AND {campaign_only}) OR r.review_id IS NOT NULL
        UNION ALL
        SELECT e.event_id,e.campaign_id,NULL,'CAMPAIGN_REVIEWER_' || e.event_type,
            e.actor_sub,e.created_at,NULL,'REVIEWER'
        FROM campaign_reviewer_events e
        JOIN scoped_campaigns c ON c.campaign_id=e.campaign_id
        WHERE {campaign_only}
        UNION ALL
        SELECT e.event_id,r.campaign_id,r.review_id,'REVIEW_DECISION',
            e.reviewer_sub,e.decided_at,e.decision,'DECISION'
        FROM review_decision_events e
        JOIN scoped_reviews r ON r.review_id=e.review_id
        UNION ALL
        SELECT e.event_id,r.campaign_id,r.review_id,
            'REMEDIATION_APPROVAL_' || e.event_type,
            e.approver_sub,e.approved_at,NULL,'APPROVAL'
        FROM remediation_approval_events e
        JOIN scoped_reviews r ON r.review_id=e.review_id
        UNION ALL
        SELECT e.decline_id,r.campaign_id,r.review_id,
            'REMEDIATION_APPROVAL_DECLINED',
            e.approver_sub,e.declined_at,NULL,'DECLINE'
        FROM remediation_approval_declines e
        JOIN scoped_reviews r ON r.review_id=e.review_id
        UNION ALL
        SELECT e.event_id,r.campaign_id,r.review_id,
            'REMEDIATION_ACTION_' || e.event_type,
            e.actor_id,e.created_at,NULL,'ACTION'
        FROM remediation_action_events e
        JOIN scoped_reviews r ON r.review_id=e.review_id
        UNION ALL
        SELECT e.event_id,r.campaign_id,r.review_id,
            'REMEDIATION_RECONCILIATION_' || e.event_type,
            e.actor_id,e.created_at,NULL,'RECONCILIATION'
        FROM remediation_reconciliation_events e
        JOIN scoped_reviews r ON r.review_id=e.review_id
    )"""
    filters = []
    filter_values: list = []
    if actor_sub:
        filters.append("actor_sub=?")
        filter_values.append(actor_sub)
    if decision:
        filters.append("decision=?")
        filter_values.append(decision)
    if event_type:
        filters.append("LOWER(event_type)=?")
        filter_values.append(event_type.casefold())
    if remediation_status:
        filters.append("event_type LIKE ?")
        filter_values.append(f"%{remediation_status}%")
    if since:
        filters.append("created_at>=?")
        filter_values.append(since)
    if until:
        filters.append("created_at<=?")
        filter_values.append(until)
    where = "WHERE " + " AND ".join(filters) if filters else ""
    values = [*campaign_values, *review_values, *filter_values]
    cur = conn.cursor()
    db.execute(cur, query + f" SELECT COUNT(*) FROM audit_rows {where}", values)
    total = int(cur.fetchone()[0])
    db.execute(cur, query + f""" SELECT event_id,campaign_id,review_id,
        event_type,actor_sub,created_at,decision,kind FROM audit_rows {where}
        ORDER BY created_at DESC,event_id DESC LIMIT ? OFFSET ?""",
        [*values, limit, offset])
    events = []
    for event_id, campaign, review, kind_name, actor, created_at, outcome, kind in cur.fetchall():
        events.append({
            "event_id": event_id, "campaign_id": campaign,
            "review_id": review, "event_type": kind_name,
            "actor_sub": actor, "created_at": str(created_at),
            "decision": outcome,
            "summary": outcome or kind_name.replace("_", " ").title(),
            "details": _audit_event_details(conn, kind, event_id),
        })
    return {"events": events, "limit": limit, "offset": offset,
            "total": total, "has_more": offset + len(events) < total}

