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
from common.governance import adapters, paths, runtime_identity

router = APIRouter(prefix="/governance")


class RuntimeIdentityRequest(BaseModel):
    account_id: str = Field(min_length=12, max_length=12, pattern=r"^\d{12}$")
    server_asset_id: str = Field(min_length=1, max_length=128)
    edge_type: Literal["CONFIGURED_TO_AUTHENTICATE_AS", "CONFIGURED_HOSTED_AS"] = "CONFIGURED_TO_AUTHENTICATE_AS"
    target_type: Literal["IAM_ROLE", "IAM_USER", "NON_AWS"]
    target_ref: str = Field(min_length=1, max_length=640)
    reason: str = Field(min_length=1, max_length=4000)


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
    template: Literal["E1"] = Query(), subject: str = Query(min_length=1, max_length=128),
    claims: dict = Depends(current_reviewer),
):
    _require_any(claims, ("GOVERNANCE_ANALYST_GROUP", "AUDITOR_GROUP"), "Governance analyst or auditor")
    started = time.perf_counter()
    try:
        with adapters.read_snapshot() as reader:
            account_id = agents.principal_account(reader.conn, subject)
            result = account_id and paths.agent_exposure(
                reader, account_id, subject, auth.identity_summary(claims)["account_scopes"])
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
