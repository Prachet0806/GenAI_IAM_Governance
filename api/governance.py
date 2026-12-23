"""Unified governance API (docs/unified-governance.md, section 14), behind ENABLE_UNIFIED_GOVERNANCE."""

import os
import time
from collections import Counter
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from api.security import current_reviewer, require_account_scope
from common import auth, logger
from common.agent_identity import registry as agents
from common.db import db
from common.governance import adapters, findings, identity_links, paths, runtime_identity

router = APIRouter(prefix="/governance")


class RuntimeIdentityRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    server_asset_id: str = Field(min_length=1, max_length=128)
    edge_type: Literal["CONFIGURED_TO_AUTHENTICATE_AS", "CONFIGURED_HOSTED_AS"] = "CONFIGURED_TO_AUTHENTICATE_AS"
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


def _issuer() -> str:
    return os.getenv("OIDC_ISSUER", "").strip()


def _require_any(claims: dict, names: tuple[str, ...], label: str):
    if not any(auth.has_group(claims, os.getenv(name, "")) for name in names):
        raise HTTPException(status_code=403, detail=f"{label} group membership required")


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


# --- findings and freshness (10) ---

def _read(claims: dict, account_id: str, name: str, function):
    """function(reader) for a governance reader of this account; 503 if the evidence cannot be read."""
    _require_any(claims, ("GOVERNANCE_ANALYST_GROUP", "AUDITOR_GROUP"), "Governance analyst or auditor")
    require_account_scope(claims, account_id)
    started = time.perf_counter()
    try:
        with adapters.read_snapshot() as reader:
            result = function(reader)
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
