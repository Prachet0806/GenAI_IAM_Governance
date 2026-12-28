"""Minimal OIDC-protected API for campaign reviewer assignment and decisions.

Run behind a TLS-terminating gateway with restricted network access:
    uvicorn api.review_service:app --host 127.0.0.1 --port 8080
"""

import json
import hashlib
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlparse

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field

from api import governance
from api.security import bearer, current_reviewer, require_account_scope
from common import ai_artifacts, auth, config, evidence_manifest, repo, snapshot_history, workflow, workspaces
from common.ai import provider_controls, retrieval, review_qa, telemetry
from common.ai_assets import mcp
from common.ai_assets import registry as ai_inventory
from common.agent_identity import delegation as delegations
from common.agent_identity import registry as agents
from common.agent_runtime import gateway
from common.agent_runtime import policy as agent_policy
from common.blueprints import registry as blueprints
from common.db import db
from common.governance import certification, gateway_config

@asynccontextmanager
async def lifespan(_app):
    auth.validate_account_scope_configuration()
    config.mcp_loopback_enabled()
    config.separation_of_duties_bypassed()
    config.iam_source_mode()
    config.require_shared_audit_storage()
    gateway.upstream_tokens()
    if config.unified_governance_enabled():
        gateway_config.start_recorder()
    yield


MAX_EXPORT_RECORDS = 25_000  # above the 20,000 grants an account is tested with

app = FastAPI(
    title="IAM Access Review API", docs_url=None, redoc_url=None,
    openapi_url="/openapi.json", lifespan=lifespan,
)
app.include_router(governance.router)
app.include_router(governance.owner_router)


class DecisionRequest(BaseModel):
    decision: Literal["APPROVED", "REVOKED"]
    comment: str = Field(default="", max_length=4000)


class ReviewQuestionRequest(BaseModel):
    intent: str = Field(min_length=1, max_length=40)


class ReviewerAssignmentRequest(BaseModel):
    reviewer_sub: str = Field(min_length=1, max_length=256)


class BulkReviewerAssignmentRequest(ReviewerAssignmentRequest):
    review_ids: list[str] = Field(min_length=1, max_length=100)


class CampaignStateRequest(BaseModel):
    state: Literal["OPEN", "PAUSED", "CLOSED", "CANCELLED"]


class CampaignOwnerRequest(BaseModel):
    owner_sub: str = Field(min_length=1, max_length=256)


class DeadlineRequest(BaseModel):
    due_at: datetime


class ExceptionRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=4000)


class CampaignCreateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    snapshot_id: str = Field(min_length=1, max_length=128)
    due_at: datetime | None = None


class RemediationApprovalRequest(BaseModel):
    decision: Literal["APPROVED", "DECLINED"]
    reason: str = Field(min_length=1, max_length=4000)


class ExportRequest(BaseModel):
    campaign_id: str | None = Field(default=None, max_length=128)
    account_id: str | None = Field(default=None, min_length=12, max_length=12)


class BlueprintCreateRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    name: str = Field(min_length=3, max_length=160)
    owner_sub: str = Field(min_length=1, max_length=256)
    content: dict


class BlueprintContentRequest(BaseModel):
    content: dict


class ToolAttestationRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    capability: Literal["READ", "WRITE"]
    evidence: str = Field(min_length=1, max_length=4000)
    override_reason: str | None = Field(default=None, max_length=4000)
    disputed: bool = False


class BlueprintActionRequest(BaseModel):
    reason: str = Field(default="", max_length=4000)


class AgentRegisterRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    agent_asset_id: str = Field(min_length=1, max_length=128)
    owner_sub: str = Field(min_length=1, max_length=256)
    reason: str = Field(default="", max_length=4000)


class AgentOwnerRequest(BaseModel):
    owner_sub: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=4000)


class DelegationRequest(BaseModel):
    blueprint_id: str = Field(min_length=1, max_length=128)
    tools: list[str] = Field(min_length=1, max_length=200)
    expires_at: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="", max_length=4000)


class CredentialRequest(BaseModel):
    ttl_seconds: int = Field(default=900, ge=60, le=3600)


class EvidenceInvalidationRequest(BaseModel):
    reason_code: Literal[
        "EVIDENCE_DEFECT", "SOURCE_CORRECTION", "POLICY_DOCUMENT_ERROR"
    ]
    detail: str = Field(min_length=1, max_length=4000)


GATEWAY_MAX_BODY = 1024 * 1024


@app.middleware("http")
async def limit_gateway_body(request: Request, call_next):
    # Agents reach the gateway directly; refuse large bodies before anything reads or parses them.
    if request.url.path.startswith("/agent-gateway/") and request.method == "POST":
        length = request.headers.get("content-length")
        if not (length and length.isdigit()):
            return JSONResponse(status_code=411, content={"error": {
                "code": "LENGTH_REQUIRED", "message": "Content-Length is required"}})
        if int(length) > GATEWAY_MAX_BODY:
            return JSONResponse(status_code=413, content={"error": {
                "code": "PAYLOAD_TOO_LARGE", "message": "Gateway requests are limited to 1 MiB"}})
    return await call_next(request)


@app.middleware("http")
async def hide_disabled_governance(request: Request, call_next):
    # Before routing, parsing and authentication, so a disabled route looks like an unknown path.
    path = request.url.path
    if (path.startswith("/governance/") or path.endswith("/runtime-summary")) and not config.unified_governance_enabled():
        return JSONResponse(status_code=404, content={"detail": "Not Found"})
    return await call_next(request)


@app.middleware("http")
async def attach_request_id(request: Request, call_next):
    request.state.request_id = uuid.uuid4().hex
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    return response


def _http_error_code(status_code: int, detail) -> str:
    explicit = detail.get("code") if isinstance(detail, dict) else None
    if explicit and re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", str(explicit)):
        return str(explicit)
    stable = {
        401: "AUTHENTICATION_REQUIRED",
        403: "PERMISSION_DENIED",
        404: "RESOURCE_NOT_FOUND",
        409: "STATE_CONFLICT",
        422: "INVALID_REQUEST",
    }
    if isinstance(detail, str):
        if "already decided" in detail.lower():
            return "REVIEW_ALREADY_DECIDED"
        if "snapshot" in detail.lower():
            return "SNAPSHOT_NOT_ELIGIBLE"
        if "decision raced" in detail.lower():
            return "REVIEW_DECISION_CONFLICT"
    return stable.get(status_code, "REQUEST_FAILED")


@app.exception_handler(HTTPException)
async def http_error_response(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    message = detail.get("message") if detail else exc.detail
    if not isinstance(message, str):
        message = "Request failed"
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content={"error": {
            "code": _http_error_code(exc.status_code, exc.detail),
            "message": message,
            "request_id": getattr(request.state, "request_id", None),
            **({"details": detail["details"]} if "details" in detail else {}),
        }},
    )


@app.exception_handler(RequestValidationError)
async def validation_error_response(request: Request, exc: RequestValidationError):
    errors = [
        {"field": ".".join(str(part) for part in error.get("loc", ())),
         "reason": error.get("type", "invalid")}
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={"error": {
            "code": "INVALID_REQUEST",
            "message": "Request validation failed",
            "request_id": getattr(request.state, "request_id", None),
            "details": errors,
        }},
    )


def require_reviewer_group(claims: dict):
    try:
        auth.require_group(claims, os.getenv("REVIEWER_GROUP", ""))
    except auth.AuthorizationError:
        raise HTTPException(
            status_code=403, detail="Reviewer group membership required"
        )


def require_campaign_assignment(conn, campaign_id: str, reviewer_sub: str):
    if not repo.is_campaign_reviewer(conn, campaign_id, reviewer_sub):
        raise HTTPException(
            status_code=403, detail="Reviewer is not assigned to this campaign"
        )


def require_campaign_admin(claims: dict):
    try:
        auth.require_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", ""))
    except auth.AuthorizationError:
        raise HTTPException(
            status_code=403, detail="Campaign administrator group membership required"
        )


def require_campaign_scope(conn, claims: dict, campaign_id: str, *, lock: bool = False):
    campaign = workflow.campaign(conn, campaign_id, lock=lock)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found")
    require_account_scope(claims, campaign["account_id"])
    return campaign


def require_review_scope(conn, claims: dict, review_id: str):
    item = workflow.review_workflow(conn, review_id)
    if not item:
        raise HTTPException(status_code=404, detail="Review not found")
    require_account_scope(claims, item["account_id"])
    return item


def require_remediation_operator(claims: dict):
    try:
        auth.require_group(claims, os.getenv("REMEDIATION_OPERATOR_GROUP", ""))
    except auth.AuthorizationError:
        raise HTTPException(
            status_code=403, detail="Remediation operator group membership required"
        )


def require_remediation_approver(claims: dict):
    try:
        auth.require_group(claims, os.getenv("REMEDIATION_APPROVER_GROUP", ""))
    except auth.AuthorizationError:
        raise HTTPException(status_code=403, detail="Remediation approver group membership required")


def require_auditor_or_campaign_admin(claims: dict):
    if auth.has_group(claims, os.getenv("AUDITOR_GROUP", "")):
        return "auditor"
    if auth.has_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", "")):
        return "campaign_admin"
    raise HTTPException(status_code=403, detail="Auditor or campaign administrator role required")


def require_review_assignment(
    conn, review_id: str, campaign_id: str, reviewer_sub: str,
    claims: dict | None = None,
):
    require_campaign_assignment(conn, campaign_id, reviewer_sub)
    item = workflow.review_workflow(conn, review_id)
    if item and item["assigned_reviewer_sub"] not in (None, reviewer_sub):
        raise HTTPException(status_code=403, detail="Review is assigned to another reviewer")
    if item and claims is not None:
        require_account_scope(claims, item["account_id"])
    return item


def _future_deadline(value: datetime) -> str:
    if value.tzinfo is None or value.utcoffset() is None:
        raise HTTPException(status_code=422, detail="Deadline must include a timezone")
    if value <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="Deadline must be in the future")
    return value.astimezone(timezone.utc).isoformat()


def _nonblank(value: str, field: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise HTTPException(status_code=422, detail=f"{field} cannot be blank")
    return cleaned


def _workflow_result(result: str):
    if result == "not_found":
        raise HTTPException(status_code=404, detail="Resource not found")
    if result == "not_in_pool":
        raise HTTPException(status_code=422, detail="Reviewer is not in the campaign pool")
    if result in {"not_open", "invalid_transition", "incomplete", "conflict", "evidence_not_invalidated"}:
        raise HTTPException(status_code=409, detail=result)
    return result


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/me")
def get_me(claims: dict = Depends(current_reviewer)):
    identity = auth.identity_summary(claims)
    # Lets the UI route people with no role but an agent to own or accept.
    with db.get_connection() as conn:
        identity["agent_ownerships"] = len(agents.list_principals(
            conn, identity["account_scopes"], person_sub=claims["sub"]))
    return identity


@app.get("/reviews/summary")
def reviewer_summary(claims: dict = Depends(current_reviewer)):
    require_reviewer_group(claims)
    account_scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        return workflow.queue_summary(conn, claims["sub"], account_scopes=account_scopes)


@app.get("/reviews/queue")
def reviewer_queue(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    status: Literal["ALL", "PENDING", "APPROVED", "REVOKED", "CANCELLED"] = "PENDING",
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] | None = None,
    sort_by: Literal["due_date", "risk", "principal"] = "due_date",
    campaign_id: str | None = Query(default=None, max_length=128),
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    principal: str | None = Query(default=None, max_length=256),
    search: str | None = Query(default=None, max_length=256),
    due_before: datetime | None = None,
    claims: dict = Depends(current_reviewer),
):
    require_reviewer_group(claims)
    account_scopes = auth.identity_summary(claims)["account_scopes"]
    if account_id:
        require_account_scope(claims, account_id)
    if due_before and (due_before.tzinfo is None or due_before.utcoffset() is None):
        raise HTTPException(status_code=422, detail="due_before must include a timezone")
    with db.get_connection() as conn:
        selected_status = None if status == "ALL" else status
        filters = {
            "status": selected_status, "risk_level": risk_level,
            "campaign_id": campaign_id, "account_id": account_id,
            "principal": principal, "search": search,
            "due_before": due_before.astimezone(timezone.utc).isoformat() if due_before else None,
            "account_scopes": account_scopes,
        }
        reviews = workflow.queue(
            conn, claims["sub"], limit=limit, offset=offset,
            sort_by=sort_by, **filters
        )
        total = workflow.queue_total(conn, claims["sub"], **filters)
        return {
            "reviews": reviews, "limit": limit, "offset": offset, "total": total,
            "has_more": offset + len(reviews) < total,
        }


@app.get("/campaigns")
def list_campaigns(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    state: Literal["OPEN", "PAUSED", "CLOSED", "CANCELLED"] | None = None,
    claims: dict = Depends(current_reviewer),
):
    require_auditor_or_campaign_admin(claims)
    scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        return workspaces.campaigns(conn, scopes, limit=limit, offset=offset, state=state)


@app.get("/snapshots")
def list_snapshots(
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    if account_id:
        require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        return workspaces.snapshot_candidates(
            conn, auth.identity_summary(claims)["account_scopes"],
            account_id=account_id, limit=limit, offset=offset,
        )


@app.get("/discovery-attempts")
def list_discovery_attempts(
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    source_scope: str | None = Query(default=None, min_length=1, max_length=160),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    if account_id:
        require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        return snapshot_history.list_attempts(
            conn, auth.identity_summary(claims)["account_scopes"],
            account_id=account_id, source_scope=source_scope,
            limit=limit, offset=offset,
        )


@app.get("/snapshots/{snapshot_id}/compare/{other_snapshot_id}")
def compare_snapshots(
    snapshot_id: str, other_snapshot_id: str,
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        try:
            result = snapshot_history.compare_snapshots(
                conn, snapshot_id, other_snapshot_id,
                auth.identity_summary(claims)["account_scopes"],
                limit=limit, offset=offset,
            )
        except snapshot_history.ComparisonTooLarge as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Snapshot pair not found")
        return result


@app.get("/snapshots/{snapshot_id}/readiness")
def get_snapshot_readiness(snapshot_id: str, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        readiness = workspaces.snapshot_readiness(
            conn, snapshot_id, auth.identity_summary(claims)["account_scopes"]
        )
        if not readiness:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        return readiness


@app.post("/snapshots/{snapshot_id}/invalidate", status_code=201)
def invalidate_snapshot(
    snapshot_id: str, request: EvidenceInvalidationRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        cur = conn.cursor()
        db.execute(
            cur, "SELECT account_id FROM published_snapshots WHERE snapshot_id=?",
            (snapshot_id,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        require_account_scope(claims, row[0])
        repo.lock_inventory_remediation(conn)
        return repo.record_evidence_invalidation(
            conn, snapshot_id, request.reason_code, request.detail, claims["sub"],
        )


@app.post("/campaigns", status_code=201)
def create_campaign(request: CampaignCreateRequest, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        readiness = workspaces.snapshot_readiness(
            conn, request.snapshot_id, auth.identity_summary(claims)["account_scopes"]
        )
    if not readiness:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    if not readiness["eligible_for_campaign"]:
        raise HTTPException(status_code=409, detail={
            "code": "SNAPSHOT_NOT_ELIGIBLE",
            "message": "This snapshot cannot be used to create a campaign.",
            "details": {"blockers": readiness["blockers"]},
        })
    event = {
        "account_id": readiness["account_id"],
        "source_scope": readiness["source_scope"],
        "snapshot_id": request.snapshot_id,
        "name": request.name.strip(),
        "owner_sub": claims["sub"],
    }
    if request.due_at:
        event["due_at"] = _future_deadline(request.due_at)
    from lambdas.generate_reviews.handler import generate_campaign
    created = generate_campaign(event, None)
    if created.get("status") != "success":
        codes = {
            "no_eligible_published_snapshot": "SNAPSHOT_NOT_ELIGIBLE",
            "snapshot_changed": "SNAPSHOT_NOT_ELIGIBLE",
            "snapshot_risk_incomplete": "RISK_ASSESSMENT_INCOMPLETE",
            "active_campaign_exists": "ACTIVE_CAMPAIGN_EXISTS",
            "no_reviewable_grants": "NO_REVIEWABLE_GRANTS",
        }
        raise HTTPException(status_code=409, detail={
            "code": codes.get(created.get("reason"), "CAMPAIGN_CREATION_BLOCKED"),
            "message": "Campaign creation was blocked by current evidence readiness.",
            "details": created,
        })
    return {**created, "name": request.name.strip(), "state": "OPEN"}


def _is_own_access(conn, claims: dict, account_id: str, principal_id: str) -> bool:
    return config.unified_governance_enabled() and repo.is_own_access(
        conn, os.getenv("OIDC_ISSUER", "").strip(), claims["sub"], account_id, principal_id)


def _review_detail_payload(conn, review_id: str, review_state: dict, claims: dict):
    row = repo.fetch_review_ai_context(conn, review_id)
    if not row:
        raise HTTPException(status_code=404, detail="Review not found")
    bindings = repo.review_evidence_bindings(conn, [review_id])  # one slow lookup for the whole page
    binding = bindings.get(review_id)
    assessment = repo.review_assessment_payloads(conn, bindings).get(review_id)
    pinned_manifest = evidence_manifest.review_manifest(conn, review_id, binding=binding) if binding else None
    if not auth.has_group(claims, os.getenv("REVIEWER_GROUP", "")):
        decision_reason = "REVIEWER_GROUP_REQUIRED"
    elif not repo.is_campaign_reviewer(
        conn, review_state["campaign_id"], claims["sub"]
    ):
        decision_reason = "CAMPAIGN_MEMBERSHIP_REQUIRED"
    elif review_state["assigned_reviewer_sub"] not in (None, claims["sub"]):
        decision_reason = "ASSIGNED_TO_ANOTHER_REVIEWER"
    elif _is_own_access(conn, claims, review_state["account_id"], row[2]):
        decision_reason = "OWN_ACCESS"
    else:
        decision_reason = None
    return {
            "review_id": row[0],
            "status": row[1],
            "user": row[4],
            "entitlement": row[5],
            "risk_level": row[6],
            "policy_document": json.loads(row[7]) if row[7] else None,
            "risk_reason": row[8],
            "risk_evidence": json.loads(row[9]) if row[9] else None,
            "assessment": assessment,
            "observed_path": ({
                key: binding[key] for key in (
                    "principal_id", "principal_name", "principal_arn",
                    "grant_type", "source_id", "source_name",
                    "attachment_id", "policy_id", "policy_name",
                    "policy_version", "policy_sha256", "observed_at",
                    "collected_at", "observation_id",
                )
            } if binding else None),
            "source_manifest_sha256": (
                pinned_manifest["manifest"]["source_manifest_sha256"]
                if pinned_manifest else None
            ),
            "review_manifest_sha256": pinned_manifest["sha256"] if pinned_manifest else None,
            "evidence_invalidations": (
                repo.list_evidence_invalidations(conn, row[11]) if row[11] else []
            ),
            "risk_rule_version": row[10],
            "snapshot_id": row[11],
            "grant_id": row[12],
            "observation_id": row[13],
            "risk_assessment_id": row[14],
            "grant_type": row[15],
            "grant_source": row[16],
            "policy_version": row[17],
            "policy_sha256": row[18],
            "evidence_state": row[19],
            "policy_evidence_status": row[20],
            "missing_policy_reason": row[21],
            "source_coverage": json.loads(row[22]) if row[22] else None,
            "source_account_id": row[23],
            "source_scope": row[24],
            "snapshot_published_at": str(row[25]) if row[25] else None,
            "snapshot_current_eligible": (
                bool(row[23] and row[24] and
                     (eligible := repo.eligible_published_snapshot(conn, row[23], row[24]))
                     and eligible["snapshot_id"] == row[11])
            ),
            "review_scope": "GRANT_PATH" if row[12] else "LEGACY_UNKNOWN_PATH",
            "principal_access_status": "not_evaluated",
            "ai_explanation": ai_artifacts.projections(conn, [review_id], bindings)[review_id],
            "review_qa_enabled": config.is_review_qa_enabled(),
            "assigned_reviewer_sub": review_state["assigned_reviewer_sub"],
            "can_decide": decision_reason is None,
            "can_decide_reason": decision_reason,
            "due_at": review_state["due_at"],
            "exception_state": review_state["exception_state"],
        "campaign_state": review_state["campaign_state"],
    }


@app.get("/reviews/{review_id}")
def get_review(review_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        if auth.has_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", "")):
            review_state = require_review_scope(conn, claims, review_id)
            require_campaign_scope(conn, claims, review[1])
        else:
            require_reviewer_group(claims)
            review_state = require_review_assignment(
                conn, review_id, review[1], claims["sub"], claims=claims
            )
        return _review_detail_payload(conn, review_id, review_state, claims)


@app.get("/reviews/{review_id}/history")
def get_review_history(
    review_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        if auth.has_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", "")):
            require_review_scope(conn, claims, review_id)
            require_campaign_scope(conn, claims, review[1])
        else:
            require_reviewer_group(claims)
            require_review_assignment(conn, review_id, review[1], claims["sub"], claims=claims)
        events = workflow.review_history(conn, review_id)
        return {
            "review_id": review_id, "events": events[offset:offset + limit],
            "limit": limit, "offset": offset, "total": len(events),
        }


@app.post("/reviews/{review_id}/decision")
def decide_review(
    review_id: str, request: DecisionRequest, claims: dict = Depends(current_reviewer)
):
    require_reviewer_group(claims)
    if request.decision == "REVOKED" and not request.comment.strip():
        raise HTTPException(status_code=422, detail="A revocation requires a comment")
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        state = require_review_assignment(
            conn, review_id, review[1], claims["sub"], claims=claims
        )
        campaign_row = workflow.campaign(conn, review[1], lock=True)
        if campaign_row["state"] != "OPEN" or state["exception_state"] == "OPEN":
            raise HTTPException(status_code=409, detail="Review is not decision-ready")
        if review[2] != "PENDING":
            raise HTTPException(
                status_code=409, detail="Review has already been decided"
            )
        if _is_own_access(conn, claims, campaign_row["account_id"], review[3]):
            raise HTTPException(status_code=403, detail="You cannot decide a review of your own access")
        binding = repo.review_evidence_binding(conn, review_id)
        # A newer scan does not block the decision, or an open campaign could never finish.
        # Removal still requires the grant to be in the current snapshot.
        if binding and repo.list_evidence_invalidations(conn, binding["snapshot_id"]):
            raise HTTPException(
                status_code=409,
                detail="The review evidence snapshot was invalidated and cannot support a decision",
            )
        now = datetime.now(timezone.utc)
        cur = conn.cursor()
        db.execute(
            cur,
            """UPDATE access_reviews SET status=?, reviewer_comment=?, reviewed_at=?, reviewer_sub=?
            WHERE review_id=? AND status='PENDING' AND exception_state<>'OPEN'
              AND (assigned_reviewer_sub IS NULL OR assigned_reviewer_sub=?)""",
            (
                request.decision,
                request.comment.strip(),
                now.isoformat(),
                claims["sub"],
                review_id,
                claims["sub"],
            ),
        )
        if cur.rowcount != 1:
            raise HTTPException(
                status_code=409, detail="Review decision raced with another update"
            )
        ai_projection = ai_artifacts.projection(conn, review_id)
        repo.record_review_decision_event(
            conn, str(uuid.uuid4()), review_id, request.decision,
            claims["sub"], request.comment.strip(), now.isoformat(),
            ai_projection.get("artifact_id") if ai_projection.get("validated_artifact") else None,
            decision_origin="OIDC_API",
        )
        repo.insert_audit_log(
            conn,
            str(uuid.uuid4()),
            now,
            "INFO",
            "review_decision",
            request.decision,
            "Authenticated campaign reviewer recorded a decision",
            entity_type="access_review",
            entity_id=review_id,
            details={
                "reviewer_sub": claims["sub"],
                "campaign_id": review[1],
                "decision": request.decision,
                "comment": request.comment.strip(),
            },
        )
    return {"review_id": review_id, "status": request.decision}


@app.post("/reviews/{review_id}/ai/questions")
def answer_review_question(
    review_id: str, request: ReviewQuestionRequest,
    http_request: Request,
    claims: dict = Depends(current_reviewer),
):
    require_reviewer_group(claims)
    if not config.is_review_qa_enabled():
        raise HTTPException(status_code=409, detail="Review Q&A is disabled")
    key = telemetry.telemetry_key()
    if key is None:
        raise HTTPException(status_code=409, detail="Review Q&A telemetry is not configured")
    started = time.monotonic()
    with db.get_connection() as conn:
        item = workflow.review_workflow(conn, review_id)
        if not item:
            raise HTTPException(status_code=404, detail="Review not found")
        require_review_assignment(
            conn, review_id, item["campaign_id"], claims["sub"], claims=claims,
        )
        if item["status"] != "PENDING" or item["campaign_state"] != "OPEN":
            raise HTTPException(status_code=409, detail="Review is not open for questions")
        bundle = retrieval.pinned_review(conn, review_id)
        if bundle is None:
            raise HTTPException(status_code=409, detail="Pinned review evidence unavailable")
        intent = request.intent.strip().upper()
        answer = (
            review_qa.answer(bundle, intent) if intent in review_qa.INTENTS
            else review_qa.abstain(bundle)
        )
        current = repo.eligible_published_snapshot(
            conn, bundle["binding"]["account_id"], bundle["binding"]["source_scope"],
        )
        result = {**answer, "current_snapshot_eligible": bool(
            current and current["snapshot_id"] == bundle["binding"]["snapshot_id"]
        )}
        telemetry.log_review_qa_turn(
            request_id=http_request.state.request_id, intent=intent, result=result,
            latency_ms=int((time.monotonic() - started) * 1000), key=key,
        )
        return result


@app.post("/reviews/{review_id}/ai/explanation", status_code=202)
def enqueue_review_explanation(review_id: str, claims: dict = Depends(current_reviewer)):
    require_reviewer_group(claims)
    if (
        not config.is_genai_enabled()
        or os.getenv("AI_PROVIDER_DATA_APPROVED", "").lower() != "true"
        or not os.getenv("AI_PSEUDONYM_KEY")
        or not os.getenv("GOOGLE_API_KEY")
    ):
        raise HTTPException(status_code=409, detail="AI explanation is disabled")
    try:
        provider_controls.current_approval(
            model=config.get_genai_model(), prompt=provider_controls.PROMPT_PREFIX,
        )
    except provider_controls.ApprovalRejected:
        raise HTTPException(status_code=409, detail="AI provider approval is unavailable") from None
    with db.get_connection() as conn:
        item = workflow.review_workflow(conn, review_id)
        if not item:
            raise HTTPException(status_code=404, detail="Review not found")
        require_review_assignment(
            conn, review_id, item["campaign_id"], claims["sub"], claims=claims
        )
        try:
            provider_controls.current_approval(
                model=config.get_genai_model(), prompt=provider_controls.PROMPT_PREFIX,
                account_id=item["account_id"],
            )
        except provider_controls.ApprovalRejected:
            raise HTTPException(status_code=409, detail="AI provider approval is unavailable for this account") from None
        job = ai_artifacts.enqueue_review(
            conn, review_id, pseudonym_key=os.getenv("AI_PSEUDONYM_KEY")
        )
        if not job:
            raise HTTPException(status_code=409, detail="Review is not eligible for AI explanation")
    return job


@app.get("/ai/jobs/{job_id}")
def get_ai_job(job_id: str, claims: dict = Depends(current_reviewer)):
    require_reviewer_group(claims)
    with db.get_connection() as conn:
        job = ai_artifacts.job_status(conn, job_id)
        if not job:
            raise HTTPException(status_code=404, detail="AI job not found")
        item = workflow.review_workflow(conn, job["review_id"])
        require_review_assignment(
            conn, job["review_id"], item["campaign_id"], claims["sub"], claims=claims
        )
        return job


@app.post("/ai/jobs/{job_id}/retry", status_code=202)
def retry_ai_job(job_id: str, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    if (
        not config.is_genai_enabled()
        or os.getenv("AI_PROVIDER_DATA_APPROVED", "").lower() != "true"
        or not os.getenv("AI_PSEUDONYM_KEY")
        or not os.getenv("GOOGLE_API_KEY")
    ):
        raise HTTPException(status_code=409, detail="AI explanation is disabled")
    try:
        provider_controls.current_approval(
            model=config.get_genai_model(), prompt=provider_controls.PROMPT_PREFIX,
        )
    except provider_controls.ApprovalRejected:
        raise HTTPException(status_code=409, detail="AI provider approval is unavailable") from None
    with db.get_connection() as conn:
        try:
            job = ai_artifacts.retry_failed_job(
                conn, job_id, actor_sub=claims["sub"],
                pseudonym_key=os.environ["AI_PSEUDONYM_KEY"],
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        if not job:
            raise HTTPException(status_code=404, detail="AI job not found")
        item = require_review_scope(conn, claims, job["review_id"])
        require_campaign_scope(conn, claims, item["campaign_id"])
        try:
            provider_controls.current_approval(
                model=config.get_genai_model(), prompt=provider_controls.PROMPT_PREFIX,
                account_id=item["account_id"],
            )
        except provider_controls.ApprovalRejected:
            raise HTTPException(status_code=409, detail="AI provider approval is unavailable for this account") from None
    return job


@app.get("/sources/{account_id}/coverage")
def source_coverage(account_id: str, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        return {"sources": repo.list_source_coverage(conn, account_id)}


def _verify_assignment(reviewer_sub: str, account_id: str):
    try:
        auth.require_verified_reviewer_assignment(reviewer_sub, account_id)
    except auth.ReviewerDirectoryUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    except auth.AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


@app.post("/campaigns/{campaign_id}/reviewers", status_code=201)
def assign_reviewer(
    campaign_id: str,
    request: ReviewerAssignmentRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    if not auth.reviewer_assignment_available():
        raise HTTPException(status_code=503, detail="Reviewer assignment requires identity-provider directory verification")
    reviewer_sub = _nonblank(request.reviewer_sub, "reviewer_sub")
    with db.get_connection() as conn:
        campaign_row = workflow.campaign(conn, campaign_id, lock=True)
        if not campaign_row:
            raise HTTPException(status_code=404, detail="Campaign not found")
        require_account_scope(claims, campaign_row["account_id"])
        if campaign_row["state"] not in workflow.ACTIVE_STATES:
            raise HTTPException(status_code=409, detail="Campaign is closed")
        _verify_assignment(reviewer_sub, campaign_row["account_id"])
        created = repo.assign_campaign_reviewer(
            conn, campaign_id, reviewer_sub, claims["sub"]
        )
        if created:
            workflow.record_event(
                conn, campaign_id, "CAMPAIGN_REVIEWER_ADDED", claims["sub"],
                new=reviewer_sub,
            )
            repo.insert_audit_log(
                conn,
                str(uuid.uuid4()),
                datetime.now(timezone.utc),
                "INFO",
                "campaign_reviewer_assignment",
                "success",
                "Campaign reviewer assigned",
                entity_type="campaign",
                entity_id=campaign_id,
                details={
                    "reviewer_sub": reviewer_sub,
                    "assigned_by": claims["sub"],
                },
            )
    return {
        "campaign_id": campaign_id,
        "reviewer_sub": reviewer_sub,
        "status": "assigned" if created else "already_assigned",
    }


@app.get("/campaigns/{campaign_id}/reviewers")
def get_campaign_reviewers(campaign_id: str, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id)
        return {"campaign_id": campaign_id,
                "reviewers": workspaces.campaign_reviewers(conn, campaign_id)}


@app.delete("/campaigns/{campaign_id}/reviewers")
def delete_campaign_reviewer(
    campaign_id: str,
    reviewer_sub: str = Query(min_length=1, max_length=256),
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id, lock=True)
        result = repo.remove_campaign_reviewer(conn, campaign_id, reviewer_sub)
        if result == "has_pending_reviews":
            raise HTTPException(status_code=409, detail={
                "code": "REVIEWER_HAS_PENDING_WORK",
                "message": "Reassign this reviewer's pending work before removing them from the campaign.",
            })
        if result == "not_found":
            raise HTTPException(status_code=404, detail="Campaign reviewer not found")
        repo.record_campaign_reviewer_event(
            conn, campaign_id=campaign_id, reviewer_sub=reviewer_sub,
            event_type="REMOVED", actor_sub=claims["sub"],
        )
    return {"campaign_id": campaign_id, "reviewer_sub": reviewer_sub, "result": "removed"}


@app.get("/campaigns/{campaign_id}/reviews")
def get_campaign_reviews(
    campaign_id: str,
    status: Literal["PENDING", "APPROVED", "REVOKED", "CANCELLED"] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id)
        return {"campaign_id": campaign_id,
                **workspaces.campaign_reviews(conn, campaign_id, status=status,
                                              limit=limit, offset=offset)}


@app.get("/campaigns/{campaign_id}/progress")
def get_campaign_progress(campaign_id: str, claims: dict = Depends(current_reviewer)):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id)
        return {"campaign_id": campaign_id, **workspaces.campaign_progress(conn, campaign_id)}


@app.get("/campaigns/{campaign_id}")
def get_campaign(campaign_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        item = workflow.campaign(conn, campaign_id)
        if not item:
            raise HTTPException(status_code=404, detail="Campaign not found")
        if auth.has_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", "")):
            require_account_scope(claims, item["account_id"])
        else:
            require_reviewer_group(claims)
            require_campaign_assignment(conn, campaign_id, claims["sub"])
            require_account_scope(claims, item["account_id"])
        item["evidence_invalidated"] = bool(repo.list_evidence_invalidations(conn, item["snapshot_id"]))
        return item


@app.get("/campaigns/{campaign_id}/events")
def get_campaign_events(
    campaign_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    with db.get_connection() as conn:
        item = workflow.campaign(conn, campaign_id)
        if not item:
            raise HTTPException(status_code=404, detail="Campaign not found")
        if auth.has_group(claims, os.getenv("CAMPAIGN_ADMIN_GROUP", "")):
            require_account_scope(claims, item["account_id"])
        else:
            require_reviewer_group(claims)
            require_campaign_assignment(conn, campaign_id, claims["sub"])
            require_account_scope(claims, item["account_id"])
        cur = conn.cursor()
        db.execute(cur, "SELECT COUNT(*) FROM review_workflow_events WHERE campaign_id=?", (campaign_id,))
        workflow_total = int(cur.fetchone()[0])
        db.execute(cur, "SELECT COUNT(*) FROM campaign_reviewer_events WHERE campaign_id=?", (campaign_id,))
        reviewer_total = int(cur.fetchone()[0])
        events = workflow.events(conn, campaign_id, limit=limit, offset=offset)
        total = workflow_total + reviewer_total
        return {"events": events, "limit": limit, "offset": offset,
                "total": total, "has_more": offset + len(events) < total}


@app.post("/campaigns/{campaign_id}/state")
def set_campaign_state(
    campaign_id: str, request: CampaignStateRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id, lock=True)
        result = _workflow_result(
            workflow.change_campaign_state(conn, campaign_id, request.state, claims["sub"])
        )
    return {"campaign_id": campaign_id, "state": request.state, "result": result}


@app.post("/campaigns/{campaign_id}/owner")
def set_campaign_owner(
    campaign_id: str, request: CampaignOwnerRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    owner_sub = _nonblank(request.owner_sub, "owner_sub")
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id, lock=True)
        result = _workflow_result(
            workflow.change_campaign_field(conn, campaign_id, "owner_sub", owner_sub, claims["sub"])
        )
    return {"campaign_id": campaign_id, "owner_sub": owner_sub, "result": result}


@app.post("/campaigns/{campaign_id}/deadline")
def set_campaign_deadline(
    campaign_id: str, request: DeadlineRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    due_at = _future_deadline(request.due_at)
    with db.get_connection() as conn:
        require_campaign_scope(conn, claims, campaign_id, lock=True)
        result = _workflow_result(
            workflow.change_campaign_field(conn, campaign_id, "due_at", due_at, claims["sub"])
        )
    return {"campaign_id": campaign_id, "due_at": due_at, "result": result}


@app.post("/reviews/{review_id}/assignment")
def set_review_assignment(
    review_id: str, request: ReviewerAssignmentRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    if not auth.reviewer_assignment_available():
        raise HTTPException(status_code=503, detail="Reviewer assignment requires identity-provider directory verification")
    reviewer_sub = _nonblank(request.reviewer_sub, "reviewer_sub")
    with db.get_connection() as conn:
        item = require_review_scope(conn, claims, review_id)
        require_campaign_scope(conn, claims, item["campaign_id"], lock=True)
        _verify_assignment(reviewer_sub, item["account_id"])
        result = _workflow_result(
            workflow.assign_review(conn, review_id, reviewer_sub, claims["sub"])
        )
    return {"review_id": review_id, "reviewer_sub": reviewer_sub, "result": result}


@app.post("/campaigns/{campaign_id}/assignments")
def set_bulk_review_assignment(
    campaign_id: str, request: BulkReviewerAssignmentRequest, claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    if not auth.reviewer_assignment_available():
        raise HTTPException(status_code=503, detail="Reviewer assignment requires identity-provider directory verification")
    reviewer_sub = _nonblank(request.reviewer_sub, "reviewer_sub")
    ids = request.review_ids
    if len(set(ids)) != len(ids) or any(not rid.strip() or len(rid) > 128 for rid in ids):
        raise HTTPException(status_code=422, detail="Review IDs must be unique and contain 1–128 characters")
    with db.get_connection() as conn:
        if db._is_sqlite_now():
            conn.execute("BEGIN IMMEDIATE")
        campaign_row = require_campaign_scope(conn, claims, campaign_id, lock=True)
        cur = conn.cursor()
        suffix = "" if db._is_sqlite_now() else " FOR UPDATE"
        db.execute(cur, f"""SELECT review_id FROM access_reviews WHERE campaign_id=?
            AND review_id IN ({','.join('?' * len(ids))}) ORDER BY review_id{suffix}""", [campaign_id, *ids])
        if {row[0] for row in cur.fetchall()} != set(ids):
            raise HTTPException(status_code=404, detail="One or more reviews are outside this campaign")
        _verify_assignment(reviewer_sub, campaign_row["account_id"])
        operation_id = str(uuid.uuid4())
        results = []
        for review_id in sorted(ids):
            result = _workflow_result(workflow.assign_review(
                conn, review_id, reviewer_sub, claims["sub"], operation_id=operation_id,
            ))
            results.append({"review_id": review_id, "result": result})
        repo.insert_audit_log(
            conn, operation_id, datetime.now(timezone.utc), "INFO", "campaign_bulk_assignment", "success",
            "Campaign review assignments recorded", entity_type="campaign", entity_id=campaign_id,
            details={"operation_id": operation_id, "account_id": campaign_row["account_id"],
                     "assigned_by": claims["sub"], "reviewer_sub": reviewer_sub, "outcomes": results},
        )
    return {"campaign_id": campaign_id, "reviewer_sub": reviewer_sub, "operation_id": operation_id,
            "outcomes": results}


@app.post("/reviews/{review_id}/deadline")
def set_review_deadline(
    review_id: str, request: DeadlineRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    due_at = _future_deadline(request.due_at)
    with db.get_connection() as conn:
        item = require_review_scope(conn, claims, review_id)
        require_campaign_scope(conn, claims, item["campaign_id"], lock=True)
        result = _workflow_result(
            workflow.change_review_deadline(conn, review_id, due_at, claims["sub"])
        )
    return {"review_id": review_id, "due_at": due_at, "result": result}


@app.post("/reviews/{review_id}/exception")
def open_review_exception(
    review_id: str, request: ExceptionRequest,
    claims: dict = Depends(current_reviewer),
):
    require_reviewer_group(claims)
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        item = workflow.review_workflow(conn, review_id)
        if not item:
            raise HTTPException(status_code=404, detail="Review not found")
        require_review_assignment(
            conn, review_id, item["campaign_id"], claims["sub"], claims=claims
        )
        result = _workflow_result(
            workflow.set_exception(conn, review_id, "OPEN", claims["sub"], reason)
        )
    return {"review_id": review_id, "exception_state": "OPEN", "result": result}


@app.post("/reviews/{review_id}/exception/resolve")
def resolve_review_exception(
    review_id: str, request: ExceptionRequest,
    claims: dict = Depends(current_reviewer),
):
    require_campaign_admin(claims)
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        item = require_review_scope(conn, claims, review_id)
        require_campaign_scope(conn, claims, item["campaign_id"], lock=True)
        result = _workflow_result(
            workflow.set_exception(conn, review_id, "RESOLVED", claims["sub"], reason)
        )
    return {"review_id": review_id, "exception_state": "RESOLVED", "result": result}


@app.post("/reviews/{review_id}/remediation-approval")
def approve_remediation(
    review_id: str, response: Response, claims: dict = Depends(current_reviewer),
    approval_request: RemediationApprovalRequest = Body(...),
):
    require_remediation_approver(claims)
    _nonblank(approval_request.reason, "reason")
    if approval_request.decision != "APPROVED":
        raise HTTPException(status_code=422, detail="Approval endpoint accepts APPROVED only")
    with db.get_connection() as conn:
        # Serialize approval and decline decisions before reading either state.
        repo.lock_inventory_remediation(conn)
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        campaign_row = workflow.campaign(conn, review[1])
        if not campaign_row:
            raise HTTPException(status_code=404, detail="Review not found")
        require_account_scope(claims, campaign_row["account_id"])
        if review[2] != "REVOKED":
            raise HTTPException(
                status_code=409,
                detail="Only revoked reviews can be approved for remediation",
            )
        if not review[5]:
            raise HTTPException(
                status_code=409,
                detail="Review does not have a verified reviewer subject",
            )
        if review[5] == claims["sub"]:
            raise HTTPException(
                status_code=403,
                detail="The reviewer cannot approve their own remediation",
            )
        decision_event_id = repo.authenticated_revocation_event(conn, review_id)
        if not decision_event_id:
            raise HTTPException(
                status_code=409,
                detail="An authenticated, snapshot-bound revocation decision is required",
            )
        if repo.remediation_decline(conn, review_id):
            raise HTTPException(status_code=409, detail="This remediation request was already declined")
        binding = repo.review_evidence_binding(conn, review_id)
        if (not binding or binding["grant_type"] not in repo.REMEDIATION_ACTIONS
                or binding["evidence_status"] != "COMPLETE"
                or not binding["principal_arn"]):
            raise HTTPException(
                status_code=409,
                detail="Only complete, snapshot-pinned direct user policy paths support remediation",
            )
        require_account_scope(claims, binding["account_id"])
        snapshot = repo.eligible_published_snapshot(
            conn, binding["account_id"], binding["source_scope"],
            required_source=config.remediation_source_mode(),
        )
        if (
            not snapshot
            or snapshot["snapshot_id"] != binding["snapshot_id"]
            or not repo.is_current_grant_for_review(conn, review_id)
        ):
            raise HTTPException(
                status_code=409,
                detail="Review grant path requires a current eligible AWS snapshot",
            )
        previous = repo.get_remediation_approval(conn, review_id)
        now = datetime.now(timezone.utc)
        approval_id = str(uuid.uuid4())
        created = repo.record_remediation_approval(
            conn,
            approval_id,
            review_id,
            claims["sub"],
            now.isoformat(),
            binding["snapshot_id"],
        )
        if not created:
            raise HTTPException(
                status_code=409,
                detail="A remediation approval already exists for this discovery run",
            )
        renewed = previous is not None
        response.status_code = 200 if renewed else 201
        status = "renewed" if renewed else "approved"
        approval_event_id = repo.record_remediation_approval_event(
            conn, approval_id, review_id, decision_event_id, claims["sub"],
            now.isoformat(), "RENEWED" if renewed else "APPROVED", binding,
            approval_request.reason.strip(),
        )
        repo.insert_audit_log(
            conn,
            str(uuid.uuid4()),
            now,
            "INFO",
            "remediation_approval",
            status,
            "Independent authenticated approver authorized or renewed remediation",
            entity_type="access_review",
            entity_id=review_id,
            details={
                "approver_sub": claims["sub"],
                "reviewer_sub": review[5],
                "snapshot_id": binding["snapshot_id"],
                "grant_id": binding["grant_id"],
                "approval_event_id": approval_event_id,
                "renewed": renewed,
            },
        )
    return {"review_id": review_id, "status": status,
            "snapshot_id": binding["snapshot_id"],
            "discovery_run_id": binding["snapshot_id"],
            "approval_event_id": approval_event_id,
            "action_type": repo.REMEDIATION_ACTIONS[binding["grant_type"]]}


@app.get("/approvals")
def list_remediation_approvals(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_remediation_approver(claims)
    scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        return workspaces.remediation_queue(conn, scopes, claims["sub"],
                                            limit=limit, offset=offset)


@app.get("/approvals/{review_id}")
def get_remediation_approval_detail(review_id: str, claims: dict = Depends(current_reviewer)):
    require_remediation_approver(claims)
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Remediation request not found")
        state = workflow.review_workflow(conn, review_id)
        if not state:
            raise HTTPException(status_code=404, detail="Remediation request not found")
        require_account_scope(claims, state["account_id"])
        eligibility = workspaces.remediation_eligibility(conn, review_id, claims["sub"])
        return {
            "review": _review_detail_payload(conn, review_id, state, claims),
            "remediation": eligibility,
            "execution_mode": "LIVE_ENABLED" if config.is_live_remediation_explicitly_allowed() else "DRY_RUN_OR_DISABLED",
            "reconciliation_required": repo.remediation_reconciliation_required(conn, review_id),
        }


@app.post("/approvals/{review_id}/decision")
def decide_remediation_approval(
    review_id: str, request: RemediationApprovalRequest, response: Response,
    claims: dict = Depends(current_reviewer),
):
    require_remediation_approver(claims)
    reason = _nonblank(request.reason, "reason")
    if request.decision == "APPROVED":
        result = approve_remediation(
            review_id, response, claims,
            RemediationApprovalRequest(decision="APPROVED", reason=reason),
        )
        return result

    with db.get_connection() as conn:
        # Use the same transaction lock as approval so only one terminal
        # decision can be committed for this remediation request.
        repo.lock_inventory_remediation(conn)
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Remediation request not found")
        state = workflow.review_workflow(conn, review_id)
        if not state:
            raise HTTPException(status_code=404, detail="Remediation request not found")
        require_account_scope(claims, state["account_id"])
        if review[2] != "REVOKED":
            raise HTTPException(status_code=409, detail="Only revoked reviews can be declined for remediation")
        if not review[5]:
            raise HTTPException(status_code=409, detail="The original reviewer identity is not verified")
        if review[5] == claims["sub"]:
            raise HTTPException(status_code=403, detail="The reviewer cannot decline their own remediation request")
        decision_event_id = repo.authenticated_revocation_event(conn, review_id)
        binding = repo.review_evidence_binding(conn, review_id)
        if not decision_event_id or not binding:
            raise HTTPException(status_code=409, detail={
                "code": "VERIFIABLE_EVIDENCE_REQUIRED",
                "message": "A snapshot-bound revoke decision and grant evidence are required to record an auditable decline.",
            })
        if repo.get_remediation_approval(conn, review_id):
            raise HTTPException(status_code=409, detail="This remediation request has already been approved")
        if repo.remediation_decline(conn, review_id):
            raise HTTPException(status_code=409, detail="This remediation request has already been declined")
        now = datetime.now(timezone.utc)
        decline_id = str(uuid.uuid4())
        repo.record_remediation_decline(
            conn, decline_id=decline_id, review_id=review_id,
            decision_event_id=decision_event_id, approver_sub=claims["sub"],
            declined_at=now.isoformat(), binding=binding, reason=reason,
        )
        repo.insert_audit_log(
            conn, str(uuid.uuid4()), now, "INFO", "remediation_approval",
            "declined", "Independent approver declined remediation",
            entity_type="access_review", entity_id=review_id,
            details={"approver_sub": claims["sub"], "reviewer_sub": review[5],
                     "decline_id": decline_id, "snapshot_id": binding["snapshot_id"],
                     "grant_id": binding["grant_id"], "reason": reason},
        )
    return {"review_id": review_id, "status": "declined", "decline_id": decline_id}


@app.get("/reviews/{review_id}/remediation")
def get_remediation_history(review_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        campaign = workflow.campaign(conn, review[1])
        if not campaign:
            raise HTTPException(status_code=404, detail="Campaign not found")
        require_account_scope(claims, campaign["account_id"])
        try:
            require_campaign_admin(claims)
        except HTTPException:
            try:
                auth.require_group(claims, os.getenv("REMEDIATION_APPROVER_GROUP", ""))
            except auth.AuthorizationError:
                try:
                    require_remediation_operator(claims)
                except HTTPException:
                    require_reviewer_group(claims)
                    require_review_assignment(
                        conn, review_id, review[1], claims["sub"], claims=claims
                    )
        history = repo.remediation_history(conn, review_id)
        return {"review_id": review_id, "principal_access_status": "not_evaluated",
                **history}


@app.post("/reviews/{review_id}/remediation/reconciliation", status_code=202)
def request_remediation_reconciliation(
    review_id: str, request: ExceptionRequest,
    claims: dict = Depends(current_reviewer),
):
    require_remediation_operator(claims)
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        review = repo.fetch_review_for_decision(conn, review_id)
        if not review:
            raise HTTPException(status_code=404, detail="Review not found")
        require_campaign_scope(conn, claims, review[1])
        repo.lock_inventory_remediation(conn)
        request_id = repo.request_remediation_reconciliation(
            conn, review_id, claims["sub"], reason,
        )
        if not request_id:
            raise HTTPException(
                status_code=409, detail="No eligible unresolved hold or a recheck is pending"
            )
        repo.insert_audit_log(
            conn, str(uuid.uuid4()), datetime.now(timezone.utc), "INFO",
            "remediation_reconciliation_request", "requested",
            "Operator requested a read-only exact-path AWS recheck",
            entity_type="access_review", entity_id=review_id,
            details={"operator_sub": claims["sub"], "request_id": request_id},
        )
    return {"review_id": review_id, "request_id": request_id, "status": "requested"}


def _audit_reader_scope(claims: dict):
    role = require_auditor_or_campaign_admin(claims)
    return auth.identity_summary(claims)["account_scopes"], role


@app.get("/audit/reviews/{review_id}")
def get_audit_review(
    review_id: str, claims: dict = Depends(current_reviewer),
):
    require_auditor_or_campaign_admin(claims)
    with db.get_connection() as conn:
        result = workspaces.audit_review_evidence(
            conn, review_id, auth.identity_summary(claims)["account_scopes"],
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Review not found")
        return result


@app.get("/audit/events")
def list_audit_events(
    campaign_id: str | None = Query(default=None, max_length=128),
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    review_id: str | None = Query(default=None, max_length=128),
    principal: str | None = Query(default=None, max_length=256),
    actor_sub: str | None = Query(default=None, max_length=256),
    decision: Literal["APPROVED", "REVOKED"] | None = None,
    event_type: str | None = Query(default=None, max_length=64),
    remediation_status: str | None = Query(default=None, max_length=48),
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    scopes, _role = _audit_reader_scope(claims)
    if account_id:
        require_account_scope(claims, account_id)
    if since and (since.tzinfo is None or since.utcoffset() is None):
        raise HTTPException(status_code=422, detail="since must include a timezone")
    if until and (until.tzinfo is None or until.utcoffset() is None):
        raise HTTPException(status_code=422, detail="until must include a timezone")
    with db.get_connection() as conn:
        if campaign_id:
            require_campaign_scope(conn, claims, campaign_id)
        return workspaces.audit_events(
            conn, scopes, limit=limit, offset=offset, campaign_id=campaign_id,
            account_id=account_id, review_id=review_id, principal=principal,
            actor_sub=actor_sub, decision=decision, event_type=event_type,
            remediation_status=remediation_status,
            since=since.astimezone(timezone.utc).isoformat() if since else None,
            until=until.astimezone(timezone.utc).isoformat() if until else None,
        )


def _export_record(conn, export_id: str, claims: dict):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", export_id):
        raise HTTPException(status_code=404, detail="Export not found")
    cur = conn.cursor()
    # Narrow in SQL (export_id is hex/dash only, so no LIKE wildcards); the exact
    # match on the parsed export_run_id below still decides.
    db.execute(cur, """SELECT id,timestamp,status,CAST(details AS TEXT) FROM audit_logs
        WHERE action='export_audit' AND status='success'
          AND CAST(details AS TEXT) LIKE ? ORDER BY timestamp DESC""",
        (f"%{export_id}%",))
    for row in cur.fetchall():
        try:
            details = json.loads(row[3]) if row[3] else {}
        except (TypeError, json.JSONDecodeError):
            continue
        if not isinstance(details, dict) or details.get("export_run_id") != export_id:
            continue
        scopes = details.get("account_scopes")
        campaign_id = details.get("campaign_id")
        if campaign_id:
            campaign = workflow.campaign(conn, campaign_id)
            if not campaign:
                raise HTTPException(status_code=404, detail="Export not found")
            require_account_scope(claims, campaign["account_id"])
        elif scopes is None or "*" in scopes:
            active_scopes = auth.identity_summary(claims)["account_scopes"]
            if active_scopes is not None and "*" not in active_scopes:
                raise HTTPException(status_code=404, detail="Export not found")
        else:
            for account in scopes:
                require_account_scope(claims, account)
        return {"id": row[0], "created_at": str(row[1]), "status": row[2],
                "details": details}
    raise HTTPException(status_code=404, detail="Export not found")


def _read_export_bytes(record: dict, artifact: str) -> bytes:
    details = record["details"]
    run_id = details["export_run_id"]
    if artifact not in {"csv", "json", "evidence", "manifest"}:
        raise HTTPException(status_code=422, detail="Unsupported export artifact")
    s3_location = details.get("s3_location")
    if s3_location:
        parsed = urlparse(s3_location)
        bucket = parsed.netloc
        prefix = parsed.path.lstrip("/")
        suffix = (
            "manifest.json" if artifact == "manifest"
            else "evidence.json" if artifact == "evidence"
            else f"access_certification.{artifact}"
        )
        try:
            from common import aws_clients
            response = aws_clients.client("s3").get_object(
                Bucket=bucket, Key=f"{prefix}/{suffix}"
            )
            return response["Body"].read()
        except Exception:
            raise HTTPException(status_code=503, detail="The authorized export artifact is unavailable") from None
    reports_dir = Path(__file__).resolve().parents[1] / "reports"
    pattern = (
        f"access_certification_*_{run_id}.manifest.json" if artifact == "manifest"
        else f"access_certification_*_{run_id}.evidence.json" if artifact == "evidence"
        else f"access_certification_*_{run_id}.{artifact}"
    )
    match = next(iter(reports_dir.glob(pattern)), None)
    if not match or match.resolve().parent != reports_dir.resolve():
        raise HTTPException(status_code=404, detail="Export artifact not found")
    return match.read_bytes()


@app.get("/exports")
def list_exports(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    scopes, _role = _audit_reader_scope(claims)
    if db._is_sqlite_now():
        document = "CASE WHEN json_valid(details) THEN details END"
        valid_run_id = """length(run_id)=36 AND run_id NOT GLOB '*[^0-9a-fA-F-]*'
                       AND instr(run_id,char(0))=0"""
        scopes_are_array = "json_type(export_scopes)='array'"
        scope_elements = "json_each"
        scope_is_string = "scope.type='text'"
        scope_value = "scope.value"
    else:
        # Some legacy PostgreSQL audit tables retained TEXT after migration.
        document = """CASE WHEN pg_input_is_valid(details::text, 'jsonb')
                      THEN details::jsonb END"""
        valid_run_id = "run_id ~ '^[0-9a-fA-F-]{36}$'"
        scopes_are_array = "jsonb_typeof(export_scopes)='array'"
        scope_elements = "jsonb_array_elements"
        scope_is_string = "jsonb_typeof(scope.value)='string'"
        scope_value = "(scope.value #>> '{}')"

    values: list = []
    campaign_scope = workspaces._scope_filter("c.account_id", scopes, values)
    account_scope = workspaces._scope_filter(scope_value, scopes, values)
    campaign_visible = "c.campaign_id IS NOT NULL"
    unbound_visible = "1=1"
    if campaign_scope:
        campaign_visible += f" AND {campaign_scope}"
        # An account-scoped export is visible only if every account is in scope.
        unbound_visible = f"""{scopes_are_array} AND NOT EXISTS (
            SELECT 1 FROM {scope_elements}(
                CASE WHEN {scopes_are_array} THEN export_scopes ELSE '[]' END
            ) AS scope WHERE NOT COALESCE(({scope_is_string} AND {account_scope}), FALSE)
        )"""

    with db.get_connection() as conn:
        cur = conn.cursor()
        db.execute(cur, f"""WITH export_logs AS (
            SELECT id,timestamp,status,{document} AS document
            FROM audit_logs WHERE action='export_audit' AND status='success'
        ), export_records AS (
            SELECT id,timestamp,status,document,document ->> 'export_run_id' AS run_id,
                NULLIF(document ->> 'campaign_id', '') AS campaign_ref,
                document -> 'account_scopes' AS export_scopes
            FROM export_logs
        ), visible AS (
            SELECT e.id,e.timestamp,e.status,e.run_id,e.document
            FROM export_records e LEFT JOIN campaigns c ON c.campaign_id=e.campaign_ref
            WHERE {valid_run_id} AND (
                (e.campaign_ref IS NOT NULL AND {campaign_visible})
                OR (e.campaign_ref IS NULL AND {unbound_visible})
            )
        ), page AS (
            SELECT * FROM visible ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?
        )
        SELECT totals.total,page.run_id,page.timestamp,page.status,CAST(page.document AS TEXT)
        FROM (SELECT COUNT(*) AS total FROM visible) AS totals LEFT JOIN page ON TRUE
        ORDER BY page.timestamp DESC,page.id DESC""",
            [*values, limit, min(offset, (1 << 63) - 1)])
        rows = cur.fetchall()
        total = rows[0][0]
        exports = []
        for _, run_id, created_at, status, document_json in rows:
            if run_id is None:
                continue
            details = json.loads(document_json)
            exports.append({
                "export_id": run_id, "created_at": str(created_at),
                "status": status, "requested_by": details.get("requested_by"),
                "campaign_id": details.get("campaign_id"),
                "record_count": details.get("record_count", 0),
                "csv_sha256": details.get("csv_sha256"),
                "json_sha256": details.get("json_sha256"),
                "evidence_sha256": details.get("evidence_sha256"),
                "manifest_sha256": details.get("manifest_sha256"),
            })
        return {"exports": exports, "limit": limit, "offset": offset,
                "total": total, "has_more": offset + limit < total}


@app.post("/exports", status_code=201)
def request_audit_export(request: ExportRequest, claims: dict = Depends(current_reviewer)):
    _audit_reader_scope(claims)
    scopes = auth.identity_summary(claims)["account_scopes"]
    if request.account_id:
        require_account_scope(claims, request.account_id)
        scopes = [request.account_id]
    with db.get_connection() as conn:
        if request.campaign_id:
            campaign = require_campaign_scope(conn, claims, request.campaign_id)
            if request.account_id and campaign["account_id"] != request.account_id:
                raise HTTPException(status_code=422, detail="Campaign is outside the selected account")
            scopes = [campaign["account_id"]] if campaign["account_id"] else scopes
    try:
        agent_items = None
        if config.unified_governance_enabled() and not request.campaign_id:
            with db.get_connection() as conn:
                agent_items = certification.export_items(conn, scopes)
        from reports.export_audit import export_audit_report
        result = export_audit_report(
            campaign_id=request.campaign_id, account_scopes=scopes,
            requested_by=claims["sub"], max_rows=MAX_EXPORT_RECORDS, agent_certifications=agent_items,
        )
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from None
    except LookupError:
        raise HTTPException(status_code=409, detail="There are no access review records to export") from None
    except Exception:
        raise HTTPException(status_code=503, detail="The audit export could not be generated") from None
    return {"export_id": result["export_run_id"], "status": "complete",
            "created_at": result["generated_at"], "record_count": result["record_count"],
            "csv_sha256": result["csv_sha256"], "json_sha256": result["json_sha256"],
            "evidence_sha256": result["evidence_sha256"],
            "manifest_sha256": result["manifest_sha256"]}


@app.get("/exports/{export_id}")
def get_audit_export(export_id: str, claims: dict = Depends(current_reviewer)):
    _audit_reader_scope(claims)
    with db.get_connection() as conn:
        record = _export_record(conn, export_id, claims)
        details = record["details"]
        return {"export_id": export_id, "status": record["status"],
                "created_at": record["created_at"], "record_count": details.get("record_count"),
                "csv_sha256": details.get("csv_sha256"),
                "json_sha256": details.get("json_sha256"),
                "evidence_sha256": details.get("evidence_sha256"),
                "manifest_sha256": details.get("manifest_sha256"),
                "campaign_id": details.get("campaign_id")}


@app.get("/exports/{export_id}/verify")
def verify_audit_export(export_id: str, claims: dict = Depends(current_reviewer)):
    _audit_reader_scope(claims)
    with db.get_connection() as conn:
        record = _export_record(conn, export_id, claims)
        manifest_bytes = _read_export_bytes(record, "manifest")
        manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
        try:
            manifest = json.loads(manifest_bytes)
        except json.JSONDecodeError:
            raise HTTPException(status_code=409, detail="Export manifest is invalid") from None
        checked = {}
        for artifact in ("csv", "json", "evidence"):
            if artifact == "evidence" and artifact not in manifest.get("artifacts", {}):
                continue
            data = _read_export_bytes(record, artifact)
            actual = hashlib.sha256(data).hexdigest()
            expected = manifest.get("artifacts", {}).get(artifact, {}).get("sha256")
            checked[artifact] = {"valid": actual == expected, "sha256": actual}
        return {"export_id": export_id, "manifest_sha256": manifest_hash,
                "manifest_valid": manifest_hash == record["details"].get("manifest_sha256"),
                "artifacts": checked,
                "valid": manifest_hash == record["details"].get("manifest_sha256")
                         and all(item["valid"] for item in checked.values())}


@app.get("/exports/{export_id}/download")
def download_audit_export(
    export_id: str,
    artifact: Literal["csv", "json", "evidence", "manifest"] = "csv",
    claims: dict = Depends(current_reviewer),
):
    _audit_reader_scope(claims)
    with db.get_connection() as conn:
        record = _export_record(conn, export_id, claims)
        data = _read_export_bytes(record, artifact)
        repo.insert_audit_log(
            conn, str(uuid.uuid4()), datetime.now(timezone.utc), "INFO",
            "export_download", "success", "Authorized audit artifact downloaded",
            entity_type="audit_export", entity_id=export_id,
            details={"actor_sub": claims["sub"], "artifact": artifact},
        )
    media_type = {"csv": "text/csv", "json": "application/json",
                  "evidence": "application/json",
                  "manifest": "application/json"}[artifact]
    suffix = "manifest.json" if artifact == "manifest" else "evidence.json" if artifact == "evidence" else artifact
    filename = f"access_certification_{export_id}.{suffix}"
    return Response(content=data, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"',
                             "Cache-Control": "no-store"})


@app.get("/operations/health")
def operations_health(claims: dict = Depends(current_reviewer)):
    require_remediation_operator(claims)
    database = "ready"
    try:
        with db.get_connection() as conn:
            db.execute(conn.cursor(), "SELECT 1")
    except Exception:
        database = "unavailable"
    return {"api": "ready", "database": database,
            "status": "ready" if database == "ready" else "degraded",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "worker_heartbeat_available": False}


@app.get("/operations/integrations")
def operations_integrations(claims: dict = Depends(current_reviewer)):
    require_remediation_operator(claims)
    try:
        approval = provider_controls.current_approval(
            model=config.get_genai_model(), prompt=provider_controls.PROMPT_PREFIX,
        )
    except provider_controls.ApprovalRejected:
        approval = None
    return {
        "oidc": {"configured": bool(os.getenv("OIDC_ISSUER") and os.getenv("OIDC_AUDIENCE") and os.getenv("OIDC_JWKS_URL"))},
        "aws": {"credential_source_configured": bool(os.getenv("AWS_ROLE_ARN") or os.getenv("AWS_PROFILE") or os.getenv("AWS_ACCESS_KEY_ID")),
                "source_mode": config.iam_source_mode(),
                "mock_mode": config.is_seeded_iam(), "region_configured": bool(os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")),
                "connectivity": "not_checked"},
        "genai": {
            "enabled": config.is_genai_enabled(),
            "provider_data_approved": os.getenv("AI_PROVIDER_DATA_APPROVED", "").lower() == "true",
            "provider_approval_current": approval is not None,
            "provider_region": approval["region"] if approval else None,
        },
        "audit_storage": {"s3_bucket_configured": bool(os.getenv("AUDIT_S3_BUCKET")),
                          "kms_key_configured": bool(os.getenv("AUDIT_S3_KMS_KEY_ID"))},
        "remediation": {"enabled": config.is_remediation_enabled(),
                        "dry_run": config.is_dry_run(),
                        "live_gate_configured": config.is_live_remediation_explicitly_allowed()},
    }


@app.get("/operations/jobs")
def operations_jobs(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_remediation_operator(claims)
    scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        cur = conn.cursor()
        discovery_values: list = []
        ai_values: list = []
        remediation_values: list = []
        discovery_scope = workspaces._scope_filter("d.account_id", scopes, discovery_values)
        ai_scope = workspaces._scope_filter("c.account_id", scopes, ai_values)
        remediation_scope = workspaces._scope_filter("c.account_id", scopes, remediation_values)
        union = f"""WITH jobs AS (
            SELECT d.run_id AS job_id,'DISCOVERY' AS job_type,d.status,
                d.started_at,d.completed_at,d.source,d.account_id,d.source_scope,
                d.users_seen AS items_seen,d.errors,NULL AS error_code,
                NULL AS review_id,NULL AS actor_sub
            FROM discovery_runs d WHERE {discovery_scope or '1=1'}
            UNION ALL
            SELECT j.job_id,'AI_EXPLANATION',j.status,j.created_at,j.updated_at,
                NULL,c.account_id,NULL,NULL,NULL,j.last_error_code,j.review_id,NULL
            FROM ai_jobs j JOIN access_reviews r ON r.review_id=j.review_id
            JOIN campaigns c ON c.campaign_id=r.campaign_id
            WHERE {ai_scope or '1=1'}
            UNION ALL
            SELECT e.event_id,'REMEDIATION',e.event_type,e.created_at,NULL,
                NULL,c.account_id,NULL,NULL,NULL,NULL,e.review_id,e.actor_id
            FROM remediation_action_events e
            JOIN access_reviews r ON r.review_id=e.review_id
            JOIN campaigns c ON c.campaign_id=r.campaign_id
            WHERE {remediation_scope or '1=1'}
        )"""
        values = [*discovery_values, *ai_values, *remediation_values]
        db.execute(cur, union + " SELECT COUNT(*) FROM jobs", values)
        total = int(cur.fetchone()[0])
        db.execute(cur, union + """ SELECT * FROM jobs
            ORDER BY started_at DESC,job_id DESC LIMIT ? OFFSET ?""",
            [*values, limit, offset])
        jobs = []
        for row in cur.fetchall():
            item = {
                "job_id": row[0], "job_type": row[1], "status": row[2],
                "started_at": str(row[3]), "account_id": row[6],
            }
            if row[1] == "DISCOVERY":
                item.update(completed_at=str(row[4]) if row[4] else None,
                            source=row[5], source_scope=row[7],
                            items_seen=row[8], errors=row[9])
            elif row[1] == "AI_EXPLANATION":
                item.update(completed_at=str(row[4]) if row[4] else None,
                            error_code=row[10], review_id=row[11])
            else:
                item.update(review_id=row[11], actor_sub=row[12])
            jobs.append(item)
        return {"jobs": jobs, "limit": limit,
                "offset": offset, "total": total,
                "has_more": offset + len(jobs) < total,
                "worker_heartbeat_available": False}


@app.get("/operations/audit")
def operations_audit(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    require_remediation_operator(claims)
    scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        cur = conn.cursor()
        values: list = []
        scope_sql = workspaces._scope_filter("COALESCE(c.account_id,rc.account_id)", scopes, values)
        scope_clause = f" AND {scope_sql}" if scope_sql else ""
        db.execute(cur, f"""SELECT DISTINCT a.id,a.timestamp,a.level,a.action,a.entity_type,a.status
            FROM audit_logs a
            LEFT JOIN campaigns c ON a.entity_type='campaign' AND c.campaign_id=a.entity_id
            LEFT JOIN access_reviews r ON a.entity_type='access_review' AND r.review_id=a.entity_id
            LEFT JOIN campaigns rc ON rc.campaign_id=r.campaign_id
            WHERE (a.entity_type='campaign' AND c.campaign_id IS NOT NULL
                   OR a.entity_type='access_review' AND rc.campaign_id IS NOT NULL){scope_clause}
            ORDER BY a.timestamp DESC,a.id DESC LIMIT ? OFFSET ?""",
            [*values, limit, offset])
        rows = [{"event_id": row[0], "created_at": str(row[1]), "level": row[2],
                 "action": row[3], "entity_type": row[4], "status": row[5],
                 "details_redacted": True} for row in cur.fetchall()]
        return {"events": rows, "limit": limit, "offset": offset,
                "next_offset": offset + len(rows) if len(rows) == limit else None}


# --- AI asset inventory and Blueprints ---

def require_blueprint_reader(claims: dict):
    if not any(auth.has_group(claims, os.getenv(name, "")) for name in
               ("BLUEPRINT_AUTHOR_GROUP", "BLUEPRINT_APPROVER_GROUP", "AUDITOR_GROUP")):
        raise HTTPException(status_code=403, detail="Blueprint author, approver or auditor role required")


def require_blueprint_group(claims: dict, env_name: str, label: str):
    try:
        auth.require_group(claims, os.getenv(env_name, ""))
    except auth.AuthorizationError:
        raise HTTPException(status_code=403, detail=f"{label} group membership required") from None


def _blueprint_scope(conn, claims: dict, blueprint_id: str) -> str:
    account_id = blueprints.blueprint_account(conn, blueprint_id)
    if account_id is None:
        raise HTTPException(status_code=404, detail="Blueprint not found")
    require_account_scope(claims, account_id)
    return account_id


@app.get("/ai-assets")
def list_ai_assets(
    account_id: str = Query(min_length=12, max_length=12),
    claims: dict = Depends(current_reviewer),
):
    require_blueprint_reader(claims)
    require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        assets = ai_inventory.current_assets(conn, account_id)
        attestations = blueprints.latest_attestations(conn, account_id)
        for asset in assets:
            if asset["kind"] == "TOOL":
                asset["telemetry_fingerprint"] = mcp.telemetry_fingerprint(asset)
                asset["attestation"] = attestations.get((asset["asset_id"], asset["content_sha256"]))
                review = asset["attestation"]
                if review:
                    attributes = asset["attributes"]
                    review["valid_for_current_classification"] = blueprints.attestation_valid(
                        review, {(attributes.get("classification_version"), attributes.get("capability"))})
        return {"account_id": account_id, "assets": assets}


@app.post("/ai-assets/{asset_id}/attestations", status_code=201)
def attest_ai_tool(asset_id: str, request: ToolAttestationRequest, claims: dict = Depends(current_reviewer)):
    """A Blueprint approver states what a tool really does; only then may a Blueprint ALLOW it."""
    require_blueprint_group(claims, "BLUEPRINT_APPROVER_GROUP", "Blueprint approver")
    require_account_scope(claims, request.account_id)
    with db.get_connection() as conn:
        try:
            attestation_id = blueprints.attest_tool(
                conn, request.account_id, asset_id, request.capability,
                _nonblank(request.evidence, "evidence"), claims["sub"],
                override_reason=request.override_reason, disputed=request.disputed)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"attestation_id": attestation_id}


@app.get("/blueprints")
def list_blueprints(
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    claims: dict = Depends(current_reviewer),
):
    require_blueprint_reader(claims)
    if account_id:
        require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        return {"blueprints": blueprints.list_blueprints(
            conn, auth.identity_summary(claims)["account_scopes"], account_id=account_id)}


@app.post("/blueprints", status_code=201)
def create_blueprint(request: BlueprintCreateRequest, claims: dict = Depends(current_reviewer)):
    require_blueprint_group(claims, "BLUEPRINT_AUTHOR_GROUP", "Blueprint author")
    require_account_scope(claims, request.account_id)
    with db.get_connection() as conn:
        try:
            blueprint_id = blueprints.create_blueprint(
                conn, request.account_id, _nonblank(request.name, "name"),
                _nonblank(request.owner_sub, "owner_sub"), claims["sub"], request.content)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from None
        return {"blueprint_id": blueprint_id, "version": 1}


@app.get("/blueprints/{blueprint_id}")
def get_blueprint(blueprint_id: str, claims: dict = Depends(current_reviewer)):
    require_blueprint_reader(claims)
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        summary = next(b for b in blueprints.list_blueprints(conn, None, account_id=account_id)
                       if b["blueprint_id"] == blueprint_id)
        return {**summary,
                "versions": blueprints.list_versions(conn, account_id, blueprint_id),
                "history": blueprints.history(conn, account_id, blueprint_id),
                "effective": blueprints.check_effective(conn, account_id, blueprint_id)}


@app.get("/blueprints/{blueprint_id}/versions/{version}")
def get_blueprint_version(blueprint_id: str, version: int, claims: dict = Depends(current_reviewer)):
    require_blueprint_reader(claims)
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        loaded = blueprints.load_version(conn, account_id, blueprint_id, version)
        if loaded is None:
            raise HTTPException(status_code=404, detail="Blueprint version not found")
        loaded["problems"] = blueprints.validate_against_inventory(conn, account_id, loaded["content"])
        return loaded


@app.get("/blueprints/{blueprint_id}/compare/{before}/{after}")
def compare_blueprint_versions(
    blueprint_id: str, before: int, after: int, claims: dict = Depends(current_reviewer),
):
    require_blueprint_reader(claims)
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        try:
            return blueprints.compare_versions(conn, account_id, blueprint_id, before, after)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from None


@app.post("/blueprints/{blueprint_id}/versions", status_code=201)
def create_blueprint_version(
    blueprint_id: str, request: BlueprintContentRequest, claims: dict = Depends(current_reviewer),
):
    require_blueprint_group(claims, "BLUEPRINT_AUTHOR_GROUP", "Blueprint author")
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        try:
            version = blueprints.create_version(conn, account_id, blueprint_id, claims["sub"], request.content)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"blueprint_id": blueprint_id, "version": version}


@app.post("/blueprints/{blueprint_id}/versions/{version}/content")
def update_blueprint_draft(
    blueprint_id: str, version: int, request: BlueprintContentRequest,
    claims: dict = Depends(current_reviewer),
):
    require_blueprint_group(claims, "BLUEPRINT_AUTHOR_GROUP", "Blueprint author")
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        try:
            blueprints.update_draft(conn, account_id, blueprint_id, version, claims["sub"], request.content)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"blueprint_id": blueprint_id, "version": version}


@app.post("/blueprints/{blueprint_id}/versions/{version}/{action}")
def blueprint_action(
    blueprint_id: str, version: int,
    action: Literal["submit", "approve", "reject", "deprecate", "revoke"],
    request: BlueprintActionRequest | None = None,
    claims: dict = Depends(current_reviewer),
):
    if action == "submit":
        require_blueprint_group(claims, "BLUEPRINT_AUTHOR_GROUP", "Blueprint author")
    else:
        require_blueprint_group(claims, "BLUEPRINT_APPROVER_GROUP", "Blueprint approver")
    reason = (request.reason if request else "").strip()
    if action in {"reject", "deprecate", "revoke"} and not reason:
        raise HTTPException(status_code=422, detail="A reason is required")
    with db.get_connection() as conn:
        account_id = _blueprint_scope(conn, claims, blueprint_id)
        args = (conn, account_id, blueprint_id, version, claims["sub"])
        try:
            if action == "submit":
                blueprints.submit(*args)
            elif action == "approve":
                blueprints.approve(*args, reason or None)
            else:
                getattr(blueprints, action)(*args, reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"blueprint_id": blueprint_id, "version": version,
                "status": blueprints.load_version(conn, account_id, blueprint_id, version)["status"]}


# --- Agent identity (M4) ---

def _agent_reader(claims: dict) -> bool:
    return any(auth.has_group(claims, os.getenv(name, "")) for name in (
        "AGENT_ADMIN_GROUP", "BLUEPRINT_AUTHOR_GROUP", "BLUEPRINT_APPROVER_GROUP", "AUDITOR_GROUP",
        *(("GOVERNANCE_ANALYST_GROUP",) if config.unified_governance_enabled() else ())))


def _agent_scope(conn, claims: dict, principal_id: str) -> tuple[str, dict]:
    """Account of a principal the caller may see: a reader role, or its owner or proposed owner."""
    account_id = agents.principal_account(conn, principal_id)
    if account_id is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    require_account_scope(claims, account_id)
    principal = agents.load(conn, account_id, principal_id)
    if not _agent_reader(claims) and claims["sub"] not in (
            principal["owner_sub"], principal["pending_owner_sub"]):
        raise HTTPException(status_code=403, detail="Agent reader role or ownership required")
    return account_id, principal


@app.get("/agents")
def list_agents(
    account_id: str | None = Query(default=None, min_length=12, max_length=12),
    claims: dict = Depends(current_reviewer),
):
    if account_id:
        require_account_scope(claims, account_id)
    with db.get_connection() as conn:
        return {"agents": agents.list_principals(
            conn, auth.identity_summary(claims)["account_scopes"], account_id=account_id,
            person_sub=None if _agent_reader(claims) else claims["sub"])}


@app.post("/agents", status_code=201)
def register_agent(request: AgentRegisterRequest, claims: dict = Depends(current_reviewer)):
    require_blueprint_group(claims, "AGENT_ADMIN_GROUP", "Agent admin")
    require_account_scope(claims, request.account_id)
    with db.get_connection() as conn:
        try:
            principal_id = agents.register(
                conn, request.account_id, request.agent_asset_id.strip(),
                _nonblank(request.owner_sub, "owner_sub"), claims["sub"], request.reason.strip() or None)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"principal_id": principal_id, "status": "PENDING"}


@app.get("/agents/{principal_id}")
def get_agent(principal_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, principal = _agent_scope(conn, claims, principal_id)
        return {**principal,
                "history": agents.history(conn, account_id, principal_id),
                "effective": agents.check_effective(conn, account_id, principal_id)}


@app.post("/agents/{principal_id}/owner")
def propose_agent_owner(principal_id: str, request: AgentOwnerRequest, claims: dict = Depends(current_reviewer)):
    require_blueprint_group(claims, "AGENT_ADMIN_GROUP", "Agent admin")
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            agents.propose_owner(conn, account_id, principal_id, _nonblank(request.owner_sub, "owner_sub"),
                                 claims["sub"], reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return agents.load(conn, account_id, principal_id)


@app.post("/agents/{principal_id}/accept-ownership")
def accept_agent_ownership(principal_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            agents.accept_ownership(conn, account_id, principal_id, claims["sub"])
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return agents.load(conn, account_id, principal_id)


# --- Delegation and credentials (M5), approvals (M6), activity (M7) ---

def _agent_admin(claims: dict) -> bool:
    return auth.has_group(claims, os.getenv("AGENT_ADMIN_GROUP", ""))


def _agent_delegation(conn, account_id: str, principal_id: str, delegation_id: str) -> dict:
    grant = delegations.load(conn, account_id, delegation_id)
    if grant is None or grant["principal_id"] != principal_id:
        raise HTTPException(status_code=404, detail="Delegation not found")
    return grant


@app.get("/agents/{principal_id}/delegations")
def list_agent_delegations(principal_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        return {"delegations": delegations.list_delegations(conn, account_id, principal_id)}


@app.get("/agents/{principal_id}/delegable")
def list_agent_delegable(principal_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        return {"blueprints": delegations.delegable(conn, account_id, principal_id)}


@app.post("/agents/{principal_id}/delegations", status_code=201)
def grant_agent_delegation(principal_id: str, request: DelegationRequest, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            delegation_id = delegations.grant(
                conn, account_id, principal_id, request.blueprint_id.strip(), request.tools,
                request.expires_at.strip(), claims["sub"], request.reason.strip() or None)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return delegations.load(conn, account_id, delegation_id)


@app.post("/agents/{principal_id}/delegations/{delegation_id}/revoke")
def revoke_agent_delegation(principal_id: str, delegation_id: str, request: BlueprintActionRequest,
                            claims: dict = Depends(current_reviewer)):
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        _agent_delegation(conn, account_id, principal_id, delegation_id)
        try:
            delegations.revoke(conn, account_id, delegation_id, claims["sub"], reason, is_admin=_agent_admin(claims))
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return delegations.load(conn, account_id, delegation_id)


@app.post("/agents/{principal_id}/delegations/{delegation_id}/credentials", status_code=201)
def issue_agent_credential(principal_id: str, delegation_id: str, request: CredentialRequest,
                           response: Response, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        _agent_delegation(conn, account_id, principal_id, delegation_id)
        try:
            issued = delegations.issue_credential(conn, account_id, delegation_id, claims["sub"], request.ttl_seconds)
        except delegations.SigningKeyMissing as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
    response.headers["Cache-Control"] = "no-store"
    return issued


@app.post("/agents/{principal_id}/credentials/{jti}/revoke")
def revoke_agent_credential(principal_id: str, jti: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            delegations.revoke_credential(conn, account_id, jti, claims["sub"], is_admin=_agent_admin(claims))
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"jti": jti, "revoked": True}


@app.get("/agents/{principal_id}/approvals")
def list_agent_approvals(principal_id: str, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        return {"approvals": agent_policy.list_approvals(conn, account_id, principal_id)}


@app.post("/agents/{principal_id}/approvals/{approval_id}/{action}")
def decide_agent_approval(principal_id: str, approval_id: str, action: Literal["approve", "deny"],
                          request: BlueprintActionRequest, claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            agent_policy.decide_approval(conn, account_id, principal_id, approval_id, claims["sub"],
                                         action == "approve", request.reason.strip() or None)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return {"approval_id": approval_id, "status": "APPROVED" if action == "approve" else "DENIED"}


@app.get("/agents/{principal_id}/activity")
def agent_activity(principal_id: str, limit: int = Query(default=200, ge=1, le=1000),
                   claims: dict = Depends(current_reviewer)):
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        return {"activity": agent_policy.activity(conn, account_id, principal_id, limit)}


@app.post("/agent-gateway/mcp/{server_name}", include_in_schema=False)
def agent_gateway(
    server_name: str, body: dict = Body(...),
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    mcp_session_id: str | None = Header(default=None),
    x_parent_execution_id: str | None = Header(default=None),
):
    """MCP endpoint for agent runtimes; authenticated by a delegation credential, not a user token."""
    token = credentials.credentials if credentials and credentials.scheme.lower() == "bearer" else None
    try:
        reply, headers = gateway.handle(token, server_name, body, mcp_session_id, x_parent_execution_id)
    except gateway.GatewayError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc),
                            headers={"WWW-Authenticate": "Bearer"} if exc.status == 401 else None) from None
    except delegations.SigningKeyMissing:
        raise HTTPException(status_code=503, detail="Agent gateway is not configured") from None
    if reply is None:
        return Response(status_code=202)
    return JSONResponse(reply, headers=headers)


@app.post("/agents/{principal_id}/{action}")
def agent_status_action(
    principal_id: str, action: Literal["suspend", "reactivate", "decommission"],
    request: BlueprintActionRequest, claims: dict = Depends(current_reviewer),
):
    require_blueprint_group(claims, "AGENT_ADMIN_GROUP", "Agent admin")
    reason = _nonblank(request.reason, "reason")
    with db.get_connection() as conn:
        account_id, _ = _agent_scope(conn, claims, principal_id)
        try:
            getattr(agents, action)(conn, account_id, principal_id, claims["sub"], reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return agents.load(conn, account_id, principal_id)
