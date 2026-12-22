"""Authentication and account scope shared by every API router."""

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from common import auth

bearer = HTTPBearer(auto_error=False)


def current_reviewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Bearer token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        claims = auth.verify_access_token(credentials.credentials)
    except auth.AuthenticationError:
        raise HTTPException(
            status_code=401,
            detail="Invalid access token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        auth.validate_account_scope_claim(claims)
    except auth.AuthorizationError:
        raise HTTPException(
            status_code=403,
            detail="A valid account-scope claim is required",
        ) from None
    return claims


def require_account_scope(claims: dict, account_id: str | None):
    try:
        auth.require_account_scope(claims, account_id)
    except auth.AuthorizationError:
        raise HTTPException(status_code=403, detail="AWS account is outside the user's authorized scope")
