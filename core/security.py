# core/security.py
import os
from typing import Any, Dict

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from core.firebase_client import verify_firebase_token

_bearer_scheme = HTTPBearer()


class UserContext(BaseModel):
    uid: str
    email: str
    tenant_id: str
    role: str


def _is_production() -> bool:
    return os.getenv("ENVIRONMENT", "development").strip().lower() == "production"


def _is_dev_mfa_bypass_enabled() -> bool:
    return os.getenv("ALLOW_DEV_MFA_BYPASS", "false").strip().lower() == "true"


def validate_security_settings() -> None:
    """Bloquea el inicio si se intenta activar bypass de MFA en producción."""
    if _is_production() and _is_dev_mfa_bypass_enabled():
        raise RuntimeError(
            "FATAL SECURITY ERROR: ALLOW_DEV_MFA_BYPASS=true está prohibido cuando ENVIRONMENT=production."
        )


# Validación fail-fast al importar el módulo de seguridad
validate_security_settings()


def get_current_user_context(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
) -> UserContext:
    """Dependencia FastAPI que exige Firebase ID Token válido (no revocado), 2FA (TOTP) y tenant_id."""
    validate_security_settings()

    if not credentials or credentials.scheme.lower() != "bearer" or not credentials.credentials.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_AUTH_HEADER",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials.strip()

    try:
        decoded: Dict[str, Any] = verify_firebase_token(token, check_revoked=True)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_OR_EXPIRED_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not isinstance(decoded, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_OR_EXPIRED_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Exigencia estricta de 2FA (TOTP / segundo factor de Firebase Auth)
    firebase_claim = decoded.get("firebase")
    second_factor = (
        firebase_claim.get("sign_in_second_factor")
        if isinstance(firebase_claim, dict)
        else None
    )
    if not second_factor and not _is_dev_mfa_bypass_enabled():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA_REQUIRED",
        )

    # Exigencia estricta de Tenant asignado en Custom Claims
    tenant_id = decoded.get("tenant_id")
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="TENANT_NOT_ASSIGNED",
        )

    uid = str(decoded.get("uid") or decoded.get("sub") or "").strip()
    if not uid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_OR_EXPIRED_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = str(decoded.get("email") or "").strip()
    role = str(decoded.get("role") or "viewer").strip()

    return UserContext(
        uid=uid,
        email=email,
        tenant_id=tenant_id.strip(),
        role=role,
    )
