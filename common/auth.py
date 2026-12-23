"""OIDC access-token validation for the reviewer API."""

import json
import os
import re
from functools import lru_cache
from urllib.parse import urlparse

import urllib3

from common import config


class AuthenticationError(Exception):
    pass


class AuthorizationError(Exception):
    pass


def validate_account_scope_configuration() -> None:
    """Fail startup when a shared environment has no account boundary."""
    environment = os.getenv("APP_ENV", "").strip().lower()
    account_claim = os.getenv("OIDC_ACCOUNT_SCOPE_CLAIM", "").strip()
    if environment in {"staging", "production"} and not account_claim:
        raise RuntimeError(
            "OIDC_ACCOUNT_SCOPE_CLAIM must be configured in staging and production"
        )


class ReviewerDirectoryUnavailable(Exception):
    pass


_directory_http = urllib3.PoolManager()


def _reviewer_directory(group: str = "REVIEWER_GROUP"):
    endpoint = os.getenv("OIDC_REVIEWER_DIRECTORY_URL", "").strip()
    token = os.getenv("OIDC_REVIEWER_DIRECTORY_TOKEN", "").strip()
    try:
        parsed = urlparse(endpoint)
        _ = parsed.port
    except ValueError:
        return None
    if (parsed.scheme == "https" and parsed.hostname and parsed.username is None
            and parsed.password is None and not parsed.query and not parsed.fragment
            and token and os.getenv("OIDC_ISSUER", "").strip() and os.getenv(group, "").strip()
            and os.getenv("OIDC_ACCOUNT_SCOPE_CLAIM", "").strip()):
        return endpoint, token
    return None


def _local_assignment_enabled() -> bool:
    return (
        os.getenv("APP_ENV", "").strip().lower() == "development"
        and os.getenv("OIDC_ALLOW_UNVERIFIED_REVIEWER_ASSIGNMENTS", "")
        .strip().lower() == "true"
    )


def reviewer_assignment_mode() -> str:
    if _reviewer_directory():
        return "directory"
    if any(os.getenv(name, "").strip() for name in ("OIDC_REVIEWER_DIRECTORY_URL", "OIDC_REVIEWER_DIRECTORY_TOKEN")):
        return "unavailable"
    return "development" if _local_assignment_enabled() else "unavailable"


def reviewer_assignment_available() -> bool:
    return reviewer_assignment_mode() != "unavailable"


def require_verified_reviewer_assignment(subject: str, account_id: str, group: str = "REVIEWER_GROUP") -> None:
    """group names the setting that holds the group a reviewer of this kind of item must be in."""
    configuration = _reviewer_directory(group)
    if not configuration:
        if reviewer_assignment_mode() == "development":
            return
        raise ReviewerDirectoryUnavailable("Reviewer assignment requires identity-provider directory verification")
    endpoint, token = configuration
    response = None
    try:
        response = _directory_http.request(
            "POST", endpoint, body=json.dumps({"sub": subject, "account_id": account_id}).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                     "Accept": "application/json"},
            timeout=urllib3.Timeout(connect=2, read=3), retries=False, redirect=False, preload_content=False,
        )
        if response.status == 404:
            raise AuthorizationError("Reviewer is not eligible for this account")
        if response.status != 200:
            raise ReviewerDirectoryUnavailable("Reviewer directory is unavailable")
        raw = response.read(64 * 1024 + 1, decode_content=False)
        if not raw or len(raw) > 64 * 1024:
            raise ValueError("Directory record too large")
        record = json.loads(raw)
        if not isinstance(record, dict):
            raise ValueError("Invalid directory record")
    except (OSError, ValueError, urllib3.exceptions.HTTPError):
        raise ReviewerDirectoryUnavailable("Reviewer directory is unavailable") from None
    finally:
        if response is not None:
            response.close()
            response.release_conn()
    scopes = record.get(os.environ["OIDC_ACCOUNT_SCOPE_CLAIM"])
    if isinstance(scopes, str):
        scopes = [scopes]
    if (record.get("sub") != subject or record.get("active") is not True
            or record.get("iss") != os.environ["OIDC_ISSUER"].strip()
            or not isinstance(scopes, list) or account_id not in scopes
            or not has_group(record, os.environ[group].strip())):
        raise AuthorizationError("Reviewer is not eligible for this account")


def validate_account_scope_claim(claims: dict) -> None:
    """Reject authenticated API requests without a valid tenant-scope claim."""
    identity = identity_summary(claims)
    if identity["scope_mode"] == "unconfigured":
        raise AuthorizationError("A valid account-scope claim is required")


@lru_cache(maxsize=4)
def _jwks_client(url: str):
    from jwt import PyJWKClient

    return PyJWKClient(url, cache_jwk_set=True, lifespan=300, timeout=5)


def verify_access_token(token: str) -> dict:
    issuer = os.getenv("OIDC_ISSUER", "").strip()
    audience = os.getenv("OIDC_AUDIENCE", "").strip()
    jwks_url = os.getenv("OIDC_JWKS_URL", "").strip()
    parsed = urlparse(jwks_url)
    issuer_url = urlparse(issuer)
    if (
        issuer_url.scheme != "https"
        or not issuer_url.netloc
        or not audience
        or parsed.scheme != "https"
        or not parsed.netloc
    ):
        raise AuthenticationError(
            "OIDC issuer, audience, and HTTPS JWKS URL must be configured"
        )
    try:
        import jwt

        signing_key = _jwks_client(jwks_url).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256", "ES256"],
            audience=audience,
            issuer=issuer,
            options={"require": ["exp", "iss", "aud", "sub"]},
            leeway=30,
        )
        if not isinstance(claims.get("sub"), str) or not claims["sub"].strip():
            raise AuthenticationError("Token subject is invalid")
        return claims
    except AuthenticationError:
        raise
    except Exception:
        raise AuthenticationError("Access token validation failed") from None


def require_group(claims: dict, group_name: str, *, claim_name: str | None = None):
    if not group_name:
        raise AuthorizationError("Required reviewer group is not configured")
    if not has_group(claims, group_name, claim_name=claim_name):
        raise AuthorizationError("Required group membership is missing")


def has_group(claims: dict, group_name: str, *, claim_name: str | None = None) -> bool:
    if not group_name:
        return False
    key = claim_name or os.getenv("OIDC_GROUP_CLAIM", "groups")
    groups = claims.get(key, [])
    if isinstance(groups, str):
        groups = [groups]
    return isinstance(groups, list) and group_name in groups


def identity_summary(claims: dict) -> dict:
    """Return a safe, normalized identity/permission projection for the UI."""
    claim_name = os.getenv("OIDC_GROUP_CLAIM", "groups")
    raw_groups = claims.get(claim_name, [])
    if isinstance(raw_groups, str):
        groups = {raw_groups}
    elif isinstance(raw_groups, list) and all(isinstance(value, str) for value in raw_groups):
        groups = set(raw_groups)
    else:
        groups = set()
    role_groups = {
        "reviewer": os.getenv("REVIEWER_GROUP", ""),
        "campaign_admin": os.getenv("CAMPAIGN_ADMIN_GROUP", ""),
        "remediation_approver": os.getenv("REMEDIATION_APPROVER_GROUP", ""),
        "remediation_operator": os.getenv("REMEDIATION_OPERATOR_GROUP", ""),
        "auditor": os.getenv("AUDITOR_GROUP", ""),
        "blueprint_author": os.getenv("BLUEPRINT_AUTHOR_GROUP", ""),
        "blueprint_approver": os.getenv("BLUEPRINT_APPROVER_GROUP", ""),
        "agent_admin": os.getenv("AGENT_ADMIN_GROUP", ""),
    }
    governance = config.unified_governance_enabled()
    if governance:  # while the feature is off, its groups grant nothing
        role_groups["governance_analyst"] = os.getenv("GOVERNANCE_ANALYST_GROUP", "")
        role_groups["agent_reviewer"] = os.getenv("AGENT_REVIEWER_GROUP", "")
    roles = sorted(role for role, group in role_groups.items() if group and group in groups)
    permissions_by_role = {
        "reviewer": ["reviews:read_assigned", "reviews:decide"],
        "campaign_admin": ["campaigns:manage", "source_coverage:read", "ai_jobs:retry"],
        "remediation_approver": ["remediation:approve", "remediation:read"],
        "remediation_operator": ["remediation:reconcile", "remediation:read"],
        "auditor": ["audit:read", "exports:read", "blueprints:read", "ai_assets:read", "agents:read"],
        "blueprint_author": ["blueprints:read", "blueprints:write", "ai_assets:read"],
        "blueprint_approver": ["blueprints:read", "blueprints:approve", "ai_assets:read"],
        "agent_admin": ["agents:read", "agents:manage", "ai_assets:read"],
        "governance_analyst": ["agents:read", "governance_paths:read", "governance_findings:read",
                               "governance_findings:acknowledge", "identity_links:read", "identity_links:manage"],
        "agent_reviewer": ["certifications:read_assigned", "certifications:decide"],
    }
    if governance:
        permissions_by_role["auditor"] += ["governance_paths:read", "governance_findings:read", "identity_links:read",
                                           "certifications:read", "activity:read"]
        permissions_by_role["campaign_admin"] += ["certifications:read", "certifications:manage"]
        permissions_by_role["agent_admin"].append("runtime_identities:declare")
    permissions = sorted({
        permission
        for role in roles
        for permission in permissions_by_role[role]
    })
    account_claim = os.getenv("OIDC_ACCOUNT_SCOPE_CLAIM", "").strip()
    environment = os.getenv("APP_ENV", "").strip().lower()
    global_scope_enabled = (
        environment == "development"
        and os.getenv("OIDC_ALLOW_GLOBAL_SCOPE", "").strip().lower() == "true"
    )
    account_scopes: list[str] = []
    scope_mode = "unconfigured"
    if account_claim:
        raw_scopes = claims.get(account_claim)
        values = [raw_scopes] if isinstance(raw_scopes, str) else raw_scopes
        if (
            isinstance(values, list)
            and values
            and all(isinstance(value, str) and value.strip() for value in values)
        ):
            normalized = [value.strip() for value in values]
            if (
                all(
                    (value == "*" and global_scope_enabled)
                    or re.fullmatch(r"\d{12}", value)
                    for value in normalized
                )
                and (
                    "*" not in normalized or len(normalized) == 1
                )
            ):
                account_scopes = sorted(set(normalized))
                scope_mode = "claim"
    elif global_scope_enabled:
        # Local development global access is an explicit operator opt-in.
        account_scopes = ["*"]
        scope_mode = "global_admin"
    return {
        "subject": claims["sub"],
        "display_name": claims.get("name") or claims.get("preferred_username") or "",
        "email": claims.get("email") or "",
        "roles": roles,
        "permissions": permissions,
        "account_scopes": account_scopes,
        "scope_mode": scope_mode,
        "unified_governance": governance,
        "reviewer_assignment_available": reviewer_assignment_available(),
        "reviewer_assignment_mode": reviewer_assignment_mode(),
    }


def require_account_scope(claims: dict, account_id: str | None):
    """Enforce claim scope, or an explicit development-only global-scope opt-in."""
    identity = identity_summary(claims)
    scopes = identity["account_scopes"] or []
    if not account_id and "*" not in scopes:
        raise AuthorizationError("Resource has no account scope")
    if "*" not in scopes and account_id not in scopes:
        raise AuthorizationError("AWS account is outside the authenticated user's scope")
