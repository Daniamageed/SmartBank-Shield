"""Authentication dependencies for protected API operations."""
from typing import Any

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from database.users_db import get_user_for_session

_bearer_scheme = HTTPBearer(auto_error=False)


def authenticated_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict[str, Any]:
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Sign in is required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = get_user_for_session(credentials.credentials)
    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Session is invalid or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_admin(
    user: dict[str, Any] = Depends(authenticated_user),
) -> dict[str, Any]:
    if str(user.get("role", "")).upper() not in {"ADMIN", "ADMINISTRATOR"}:
        raise HTTPException(status_code=403, detail="Administrator access is required")
    return user
