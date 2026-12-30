"""Unified governance API (docs/unified-governance.md, section 14), behind ENABLE_UNIFIED_GOVERNANCE."""

import os
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from api.security import current_reviewer, require_account_scope
from common import auth, logger, repo
from common.agent_identity import registry as agents
from common.db import db
from common.governance import activity, adapters, certification, findings, identity_links, paths, runtime_identity

router = APIRouter(prefix="/governance")
owner_router = APIRouter()  # under /agents, hidden with the rest while the feature is off


class RuntimeIdentityRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    server_asset_id: str = Field(min_length=1, max_length=128)
    edge_type: Literal["CONFIGURED_TO_AUTHENTICATE_AS"] = "CONFIGURED_TO_AUTHENTICATE_AS"
    target_type: Literal["IAM_ROLE", "IAM_USER", "NON_AWS"]
    target_ref: str = Field(min_length=1, max_length=640)
    reason: str = Field(min_length=1, max_length=4000)


class IdentityLinkRequest(BaseModel):
    human_sub: str = Field(min_length=1, max_length=255)
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    target_type: Literal["IAM_USER", "IDC_USER"]
    target: str = Field(min_length=1, max_length=640, description="IAM user ARN, or Identity Store user ID")
    reason: str = Field(min_length=1, max_length=4000)


class IdentityLinkAction(BaseModel):
    reason: str = Field(min_length=1, max_length=4000)


class FindingAcknowledgement(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    evidence_sha256: str = Field(min_length=64, max_length=64, description="The evidence hash you reviewed")
    note: str = Field(min_length=1, max_length=4000)


class CertificationBatchRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    name: str = Field(min_length=1, max_length=256)
    reviewer_sub: str = Field(min_length=1, max_length=255)
    due_at: datetime


class CertificationAssignment(BaseModel):
    reviewer_sub: str = Field(min_length=1, max_length=255)


class CertificationDecision(BaseModel):
    decision: Literal["APPROVED", "REJECTED"]
    reason: str = Field(default="", max_length=4000)
    acknowledged_path_sha256: str | None = Field(
        default=None, max_length=64, description="The current path_sha256, needed when the path has changed")
    acknowledge_declared_identity: bool = Field(
        default=False, description="You know the runtime identity on the path is configured, not verified")
    acknowledge_evidence_gaps: bool = Field(
        default=False, description="Needed to approve when evidence on the path is missing, out of date or not shown")


def _issuer() -> str:
    return os.getenv("OIDC_ISSUER", "").strip()


def _require_any(claims: dict, names: tuple[str, ...], label: str):
    if not any(auth.has_group(claims, os.getenv(name, "")) for name in names):
        raise HTTPException(status_code=403, detail=f"{label} group membership required")


@router.get("/runtime-identities")
def list_runtime_identities(account_id: str = Query(pattern=r"^\d{12}$"), claims: dict = Depends(current_reviewer)):
    """For agent admins: each MCP server and what is declared for it. Like declaring, never says if the ARN resolved."""
    _require_any(claims, ("AGENT_ADMIN_GROUP",), "Agent admin")
    require_account_scope(claims, account_id)
    scopes = auth.identity_summary(claims)["account_scopes"]
    with db.get_connection() as conn:
        servers = runtime_identity.declared_servers(conn, account_id)
    result = []
    for server in servers:
        claim, declaration = server["declaration"], None
        if claim:
            withheld = adapters.hidden({"type": claim["target_type"], "label": claim["target_ref"]}, scopes)
            declaration = {
                # Say that something is declared, so it is not replaced by accident, but not where it points.
                "withheld": withheld, **{key: None if withheld else claim[key] for key in (
                    "target_type", "target_ref", "reason")},
                "declared_by": claim["declared_by"], "declared_at": claim["declared_at"],
                "server_moved": server["urls"] != {claim["pinned_server_url"]}}
        result.append({"server_asset_id": server["server_asset_id"], "name": server["name"],
                       "urls": sorted(filter(None, server["urls"])), "declaration": declaration})
    return {"servers": result}


@router.post("/runtime-identities", status_code=201)
def declare_runtime_identity(request: RuntimeIdentityRequest, claims: dict = Depends(current_reviewer)):
    _require_any(claims, ("AGENT_ADMIN_GROUP",), "Agent admin")
    require_account_scope(claims, request.account_id)
    with db.get_connection() as conn:
        try:
            claim = runtime_identity.declare(
                conn, request.account_id, request.server_asset_id.strip(), request.edge_type, request.target_type,
                request.target_ref, claims["sub"], request.reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
    # Never says whether the ARN resolved: agent admins may not use this to probe IAM.
    return {key: claim[key] for key in (
        "claim_id", "account_id", "server_asset_id", "edge_type", "target_type", "target_ref", "declared_at")}


@router.get("/paths")
def get_paths(
    template: Literal["E1", "E1_TRUST", "T2"] = Query(), subject: str = Query(min_length=1, max_length=255),
    claims: dict = Depends(current_reviewer),
):
    _require_any(claims, ("GOVERNANCE_ANALYST_GROUP", "AUDITOR_GROUP"), "Governance analyst or auditor")
    started = time.perf_counter()
    try:
        with adapters.read_snapshot() as reader:
            scopes = auth.identity_summary(claims)["account_scopes"]
            if template == "T2":
                result = paths.human_authority(reader, _issuer(), subject, scopes)
            else:
                account_id = agents.principal_account(reader.conn, subject)
                result = account_id and paths.agent_exposure(
                    reader, account_id, subject, scopes, trust=template == "E1_TRUST")
                result = result and paths.with_exercise(reader, result)
    except Exception as exc:
        logger.log("governance_paths", "error", "Path evaluation failed", level="ERROR",
                   details={"template": template, "error_type": type(exc).__name__})
        raise HTTPException(status_code=503, detail="Governance evidence is unavailable") from None
    if not result:  # the same answer for an unknown agent and one outside the caller's accounts
        raise HTTPException(status_code=404, detail="Agent not found")
    logger.log("governance_paths", "success", "Path evaluated", details={
        "template": template, "duration_ms": round((time.perf_counter() - started) * 1000),
        "paths": len(result["paths"]), "truncated": result["truncated"],
        "hop_counts": dict(Counter(hop["edge_type"] for path in result["paths"] for hop in path["hops"]))})
    return JSONResponse(result)  # already plain JSON data; FastAPI's encoder would walk all of it again


@owner_router.get("/agents/{principal_id}/runtime-summary")
def get_runtime_summary(principal_id: str, claims: dict = Depends(current_reviewer)):
    """For the agent's own owner: each MCP server's declared identity, and the worst severity it could reach."""
    def read(reader):
        account_id = agents.principal_account(reader.conn, principal_id)
        scopes = auth.identity_summary(claims)["account_scopes"]
        principal = account_id and adapters.in_scope(account_id, scopes) and agents.load(
            reader.conn, account_id, principal_id)
        if not principal or principal["owner_sub"] != claims["sub"]:
            raise HTTPException(status_code=404, detail="Agent not found")
        return paths.owner_summary(reader, account_id, principal, scopes)
    servers = _evaluate("agent_runtime_summary", read)
    with db.get_connection() as conn:  # the answer reveals that an assessed grant exists, so each read is recorded
        repo.insert_audit_log(
            conn, str(uuid.uuid4()), datetime.now(timezone.utc), "INFO", "agent_runtime_summary_read", "success",
            "Agent owner read the declared runtime exposure", entity_type="agent_principal", entity_id=principal_id,
            details={"actor_sub": claims["sub"]})
    return {"principal_id": principal_id, "servers": servers}


# --- findings and freshness (10) ---

def _read(claims: dict, account_id: str, name: str, function):
    """function(reader) for a governance reader of this account."""
    _require_any(claims, ("GOVERNANCE_ANALYST_GROUP", "AUDITOR_GROUP"), "Governance analyst or auditor")
    require_account_scope(claims, account_id)
    return _evaluate(name, function)


def _evaluate(name: str, function):
    """function(reader) on one snapshot; 503 if the evidence cannot be read."""
    started = time.perf_counter()
    try:
        with adapters.read_snapshot() as reader:
            result = function(reader)
    except HTTPException:
        raise
    except Exception as exc:
        logger.log(name, "error", "Evaluation failed", level="ERROR", details={"error_type": type(exc).__name__})
        raise HTTPException(status_code=503, detail="Governance evidence is unavailable") from None
    logger.log(name, "success", "Evaluated", details={
        "duration_ms": round((time.perf_counter() - started) * 1000)})
    return result


def _finding(claims: dict, account_id: str, finding_key: str) -> dict:
    def find(reader):
        found = findings.compute(reader, _issuer(), account_id, auth.identity_summary(claims)["account_scopes"])
        return findings.with_acknowledgements(
            reader, [item for item in found["findings"] if item["finding_key"] == finding_key])
    result = _read(claims, account_id, "governance_finding", find)
    if not result:  # cleared, never existed, or withheld: the same answer
        raise HTTPException(status_code=404, detail="Finding not found")
    return result[0]


@router.get("/findings")
def list_findings(
    account_id: str = Query(min_length=12, max_length=12),
    producer: Literal["IAM", "AI", "CROSS_DOMAIN"] | None = Query(default=None),
    type: str | None = Query(default=None, max_length=64),
    severity_scale: Literal["IAM_GRANT_SEVERITY", "AI_TOOL_RISK"] | None = Query(default=None),
    severity: Literal["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    if severity and not severity_scale:
        raise HTTPException(status_code=422, detail="A severity needs its severity_scale; scales are not comparable")

    def evaluate(reader):
        found = findings.compute(
            reader, _issuer(), account_id, auth.identity_summary(claims)["account_scopes"], producer)
        matching = [item for item in found["findings"] if (not type or item["type"] == type) and (
            not severity_scale or item["severity"] and item["severity"]["scale"] == severity_scale
            and severity in (None, item["severity"]["value"]))]
        return {
            "account_id": account_id, "evaluated_at": reader.now.isoformat(), "notice": paths.NOTICE,
            "complete": not found["truncated"], "total": len(matching), "limit": limit, "offset": offset,
            "next_offset": offset + limit if len(matching) > offset + limit else None,
            "findings": findings.with_acknowledgements(reader, matching[offset:offset + limit]),
            "unknown": [item for item in found["unknown"] if type in (None, item["type"])]}
    return JSONResponse(_read(claims, account_id, "governance_findings", evaluate))


@router.get("/findings/{finding_key}")
def get_finding(
    finding_key: str, account_id: str = Query(min_length=12, max_length=12), claims: dict = Depends(current_reviewer),
):
    return JSONResponse(_finding(claims, account_id, finding_key))


@router.get("/findings/{finding_key}/agents")
def list_affected_agents(
    finding_key: str, account_id: str = Query(min_length=12, max_length=12),
    gateway: Literal["ALLOWED", "REFUSED"] | None = Query(default=None),
    certification: Literal["CERTIFIED", "ACCESS_GREW", "NOT_CERTIFIED"] | None = Query(default=None),
    called: bool | None = Query(default=None), owner: str | None = Query(default=None, min_length=1, max_length=255),
    limit: int = Query(default=25, ge=1, le=100), offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    """The agents behind a finding about an MCP server."""
    def evaluate(reader):
        scopes = auth.identity_summary(claims)["account_scopes"]
        finding = next((item for item in findings.compute(reader, _issuer(), account_id, scopes, "CROSS_DOMAIN")["findings"]
                        if item["finding_key"] == finding_key and "affected_agents" in item["detail"]), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="Finding not found")
        matching = [item for item in findings.server_agents(reader, account_id, scopes, finding["subject"]["ref"])
                    if gateway in (None, item["gateway"]) and certification in (None, item["certification"])
                    and called in (None, item["successful_calls"] > 0) and owner in (None, item["owner_sub"])]
        return {"finding_key": finding_key, "total": len(matching), "limit": limit, "offset": offset,
                "next_offset": offset + limit if len(matching) > offset + limit else None, "notice": paths.NOTICE,
                "agents": matching[offset:offset + limit]}
    return JSONResponse(_read(claims, account_id, "governance_finding_agents", evaluate))


@router.post("/findings/{finding_key}/acknowledge", status_code=201)
def acknowledge_finding(
    finding_key: str, request: FindingAcknowledgement, claims: dict = Depends(current_reviewer),
):
    """Record that a person has seen this evidence. It hides nothing and ends when the evidence changes."""
    _require_any(claims, ("GOVERNANCE_ANALYST_GROUP",), "Governance analyst")
    finding = _finding(claims, request.account_id, finding_key)
    if finding["evidence_sha256"] != request.evidence_sha256:
        raise HTTPException(status_code=409, detail="The finding's evidence changed; review it again")
    with db.get_connection() as conn:
        try:
            findings.acknowledge(conn, finding, claims["sub"], request.note)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
    return {"finding_key": finding_key, "evidence_sha256": finding["evidence_sha256"]}


@router.get("/freshness")
def get_freshness(account_id: str = Query(min_length=12, max_length=12), claims: dict = Depends(current_reviewer)):
    return _read(claims, account_id, "governance_freshness", lambda reader: {
        "account_id": account_id, "evaluated_at": reader.now.isoformat(),
        "sources": findings.freshness(reader, account_id)})


# --- identity links (6.4) ---

_ANALYST, _READERS = ("GOVERNANCE_ANALYST_GROUP",), ("GOVERNANCE_ANALYST_GROUP", "AUDITOR_GROUP")


def _reader_scopes(claims: dict) -> list[str]:
    """Accounts whose links the caller may read by role; everyone may also read links to themselves."""
    if not any(auth.has_group(claims, os.getenv(name, "")) for name in _READERS):
        return []
    return auth.identity_summary(claims)["account_scopes"]


def _is_person(link: dict, claims: dict) -> bool:
    return (link["human_issuer"], link["human_sub"]) == (_issuer(), claims["sub"])


@router.get("/identity-links")
def list_identity_links(
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    with db.get_connection() as conn:
        links = identity_links.visible(conn, _issuer(), claims["sub"], _reader_scopes(claims), limit + 1, offset)
    return {"links": links[:limit], "limit": limit, "offset": offset,
            "next_offset": offset + limit if len(links) > limit else None}


@router.post("/identity-links", status_code=201)
def propose_identity_link(request: IdentityLinkRequest, claims: dict = Depends(current_reviewer)):
    _require_any(claims, _ANALYST, "Governance analyst")
    require_account_scope(claims, request.account_id)
    with db.get_connection() as conn:
        try:
            link_id = identity_links.propose(
                conn, _issuer(), request.human_sub, request.account_id, request.target_type, request.target,
                claims["sub"], request.reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None
        return identity_links.load(conn, link_id)


def _act(link_id: str, event: str, request: IdentityLinkAction, claims: dict, person_may: bool = False) -> dict:
    with db.get_connection() as conn:
        link = identity_links.load(conn, link_id)
        person = link is not None and _is_person(link, claims)
        if link is None or not person and not adapters.in_scope(link["account_id"], _reader_scopes(claims)):
            raise HTTPException(status_code=404, detail="Identity link not found")
        if not (person and person_may):
            _require_any(claims, _ANALYST, "Governance analyst")
            require_account_scope(claims, link["account_id"])
        try:
            return identity_links.act(conn, link_id, event, claims["sub"], request.reason)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from None


@router.post("/identity-links/{link_id}/confirm")
def confirm_identity_link(link_id: str, request: IdentityLinkAction, claims: dict = Depends(current_reviewer)):
    return _act(link_id, "CONFIRMED", request, claims)


@router.post("/identity-links/{link_id}/resolve")
def resolve_identity_link(link_id: str, request: IdentityLinkAction, claims: dict = Depends(current_reviewer)):
    return _act(link_id, "RESOLVED", request, claims)


@router.post("/identity-links/{link_id}/revoke")
def revoke_identity_link(link_id: str, request: IdentityLinkAction, claims: dict = Depends(current_reviewer)):
    return _act(link_id, "REVOKED", request, claims, person_may=True)


@router.post("/identity-links/{link_id}/dispute")
def dispute_identity_link(link_id: str, request: IdentityLinkAction, claims: dict = Depends(current_reviewer)):
    return _act(link_id, "DISPUTED", request, claims, person_may=True)


# --- certification (12) ---

_CERTIFICATION_READERS = ("AGENT_REVIEWER_GROUP", "REVIEWER_GROUP", "CAMPAIGN_ADMIN_GROUP", "AUDITOR_GROUP")
_AGENT_ITEMS = ("AGENT_OWNERSHIP", "AGENT_DELEGATION")


def _in_group(claims: dict, name: str) -> bool:
    return auth.has_group(claims, os.getenv(name, ""))


def _verify_agent_reviewer(reviewer_sub: str, account_id: str):
    try:
        auth.require_verified_reviewer_assignment(reviewer_sub, account_id, "AGENT_REVIEWER_GROUP")
    except auth.ReviewerDirectoryUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
    except auth.AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


def _certification_write(name: str, function):
    """function(conn) in one transaction. Nothing is kept unless all of it succeeds."""
    try:
        with db.get_connection() as conn:
            return function(conn)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except Exception as exc:
        # Someone else changed the same rows first: serialization failure, deadlock or duplicate event.
        if getattr(exc, "pgcode", None) in ("40001", "40P01", "23505"):
            raise HTTPException(status_code=409, detail="This item changed while you decided; try again") from None
        logger.log(name, "error", "Certification write failed", level="ERROR",
                   details={"error_type": type(exc).__name__})
        raise HTTPException(status_code=503, detail="The certification could not be recorded") from None


def _visible_item(conn, item_id: str, claims: dict, roles: tuple[str, ...]) -> dict:
    """An item these roles may see: by role within the account scope, or as its assigned agent reviewer."""
    item = certification.load(conn, item_id)
    if item and adapters.in_scope(item["account_id"], auth.identity_summary(claims)["account_scopes"]) and (
            any(_in_group(claims, name) for name in roles)
            or _in_group(claims, "AGENT_REVIEWER_GROUP") and item["assigned_reviewer_sub"] == claims["sub"]):
        return item
    raise HTTPException(status_code=404, detail="Certification item not found")


@router.get("/certifications")
def list_certifications(
    state: Literal["PENDING", "APPROVED", "REVOKED", "REJECTED"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200), offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    """IAM reviews and agent items in one queue. Reviewers see only items assigned to them by name."""
    _require_any(claims, _CERTIFICATION_READERS, "Reviewer, campaign administrator or auditor")
    admin = _in_group(claims, "CAMPAIGN_ADMIN_GROUP")
    everything = admin or _in_group(claims, "AUDITOR_GROUP")
    types = (("IAM_GRANT",) if everything or _in_group(claims, "REVIEWER_GROUP") else ()) + (
        _AGENT_ITEMS if everything or _in_group(claims, "AGENT_REVIEWER_GROUP") else ())

    def read(reader):
        rows = certification.queue(
            reader, auth.identity_summary(claims)["account_scopes"], item_types=types, state=state,
            reviewer_sub=None if everything else claims["sub"], limit=limit + 1, offset=offset)
        rows, more = rows[:limit], len(rows) > limit
        stuck = certification.without_eligible_reviewer(reader, [
            row["item_id"] for row in rows if row["state"] == "PENDING" and row["item_type"] in _AGENT_ITEMS
        ]) if admin else ()
        for row in rows:
            if row["item_id"] in stuck:
                row["problem"] = "NO_ELIGIBLE_REVIEWER"
        return {"items": rows, "limit": limit, "offset": offset,
                "next_offset": offset + limit if more else None}
    return JSONResponse(_evaluate("governance_certifications", read))


@router.post("/certifications/batches", status_code=201)
def create_certification_batch(request: CertificationBatchRequest, claims: dict = Depends(current_reviewer)):
    """One item per owned agent and live delegation of the account that has none open."""
    _require_any(claims, ("CAMPAIGN_ADMIN_GROUP",), "Campaign administrator")
    require_account_scope(claims, request.account_id)
    name, reviewer_sub = request.name.strip(), request.reviewer_sub.strip()
    if not name or not reviewer_sub:
        raise HTTPException(status_code=422, detail="A batch needs a name and a reviewer")
    if request.due_at.tzinfo is None or request.due_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=422, detail="due_at must be in the future and include a timezone")
    _verify_agent_reviewer(reviewer_sub, request.account_id)
    planned, left = _evaluate(
        "governance_certification_batch", lambda reader: certification.plan_batch(reader, request.account_id))
    created = _certification_write("governance_certification_batch", lambda conn: certification.create_batch(
        conn, request.account_id, name, reviewer_sub, request.due_at.astimezone(timezone.utc).isoformat(),
        claims["sub"], planned))
    return {**created, **left}


@router.get("/certifications/{item_id}")
def get_certification(item_id: str, claims: dict = Depends(current_reviewer)):
    """One agent item. Its assigned reviewer and auditors also get the access path; a campaign admin does not."""
    _require_any(claims, _CERTIFICATION_READERS, "Reviewer, campaign administrator or auditor")

    def read(reader):
        item = _visible_item(reader.conn, item_id, claims, ("CAMPAIGN_ADMIN_GROUP", "AUDITOR_GROUP"))
        reviewer = _in_group(claims, "AGENT_REVIEWER_GROUP") and item["assigned_reviewer_sub"] == claims["sub"]
        if not reviewer and not _in_group(claims, "AUDITOR_GROUP"):
            return item
        scopes = auth.identity_summary(claims)["account_scopes"]
        path = paths.with_exercise(reader, certification.access_path(reader, item, scopes))
        changed, decided = path["path_sha256"] != item["path_sha256"], None
        if item["state"] != "PENDING":
            decided, keys = certification.decided_path(reader, item, scopes)
            changed = path["path_sha256"] != item["events"][-1]["path_sha256"] if keys is None else bool(
                certification.not_covered(path["paths"], keys))
        return {**item, "current_path": path, "decided_path": decided, "path_changed": changed,
                "evidence_gaps": paths.evidence_gaps(path),
                "you_are_excluded_as": certification.exclusions(reader, item, claims["sub"]) if reviewer else []}
    return JSONResponse(_evaluate("governance_certification", read))


@router.post("/certifications/{item_id}/assign")
def assign_certification(item_id: str, request: CertificationAssignment, claims: dict = Depends(current_reviewer)):
    _require_any(claims, ("CAMPAIGN_ADMIN_GROUP",), "Campaign administrator")
    with db.get_connection() as conn:
        item = _visible_item(conn, item_id, claims, ("CAMPAIGN_ADMIN_GROUP",))
    reviewer_sub = request.reviewer_sub.strip()
    _verify_agent_reviewer(reviewer_sub, item["account_id"])
    _certification_write("governance_certification_assign", lambda conn: certification.assign(
        conn, item_id, reviewer_sub, claims["sub"]))
    return {"item_id": item_id, "assigned_reviewer_sub": reviewer_sub}


@router.post("/certifications/{item_id}/decision")
def decide_certification(item_id: str, request: CertificationDecision, claims: dict = Depends(current_reviewer)):
    """Approve, or reject and at once revoke the item's delegation or suspend its agent."""
    _require_any(claims, ("AGENT_REVIEWER_GROUP",), "Agent reviewer")
    with db.get_connection() as conn:
        _visible_item(conn, item_id, claims, ())
    return _certification_write("governance_certification_decision", lambda conn: certification.decide(
        conn, item_id, claims["sub"], auth.identity_summary(claims)["account_scopes"], request.decision,
        request.reason, request.acknowledged_path_sha256, request.acknowledge_declared_identity,
        request.acknowledge_evidence_gaps))


# --- activity (11) ---

@router.get("/activity")
def get_activity(
    account_id: str = Query(min_length=12, max_length=12), source: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=20, ge=1, le=200), offset: int = Query(default=0, ge=0),
    claims: dict = Depends(current_reviewer),
):
    """Newest events of each source, side by side. Page one source at a time."""
    _require_any(claims, ("AUDITOR_GROUP",), "Auditor")
    require_account_scope(claims, account_id)
    if source not in (None, *activity.SOURCES) or offset and not source:
        raise HTTPException(status_code=422, detail="Unknown source, or an offset without a source")
    return JSONResponse(_evaluate("governance_activity", lambda reader: {
        "account_id": account_id, "evaluated_at": reader.now.isoformat(),
        "notice": "Sources have separate clocks and orders. Their events are not in one global order.",
        "sources": activity.timeline(reader, account_id, source, limit, offset)}))
