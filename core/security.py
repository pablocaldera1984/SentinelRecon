# core/security.py
import os
import secrets
from typing import Any, Dict, Optional

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from core.firebase_client import verify_firebase_token

_bearer_scheme = HTTPBearer()
_optional_bearer_scheme = HTTPBearer(auto_error=False)


class UserContext(BaseModel):
    uid: str
    email: str
    tenant_id: str
    tenant_role: str
    role: str = "viewer"
    platform_admin: bool = False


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


def _verify_bearer_with_mfa(
    credentials: HTTPAuthorizationCredentials,
) -> Dict[str, Any]:
    """Verifica Firebase ID Token no revocado y exigencia estricta de 2FA TOTP."""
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

    return decoded


def get_current_user_context(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
) -> UserContext:
    """Dependencia FastAPI que exige Firebase ID Token válido (no revocado), 2FA (TOTP) y tenant_id."""
    decoded = _verify_bearer_with_mfa(credentials)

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
    raw_tenant_role = decoded.get("tenant_role")
    if isinstance(raw_tenant_role, str) and raw_tenant_role.strip():
        resolved_role = raw_tenant_role.strip()
    else:
        resolved_role = str(decoded.get("role") or "viewer").strip()

    is_platform_admin = decoded.get("platform_admin") is True

    return UserContext(
        uid=uid,
        email=email,
        tenant_id=tenant_id.strip(),
        tenant_role=resolved_role,
        role=resolved_role,
        platform_admin=is_platform_admin,
    )


def require_platform_admin(
    credentials: HTTPAuthorizationCredentials = Depends(_bearer_scheme),
) -> UserContext:
    """Exige estrictamente Superadmin de plataforma (custom claim booleano platform_admin: true + 2FA).

    Un usuario cliente con role='ADMIN' o tenant_role='admin' sin platform_admin: true es rechazado con 403.
    """
    decoded = _verify_bearer_with_mfa(credentials)

    if decoded.get("platform_admin") is not True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="PLATFORM_ADMIN_REQUIRED",
        )

    uid = str(decoded.get("uid") or decoded.get("sub") or "").strip()
    if not uid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INVALID_OR_EXPIRED_TOKEN",
            headers={"WWW-Authenticate": "Bearer"},
        )

    email = str(decoded.get("email") or "").strip()
    raw_tenant_id = decoded.get("tenant_id")
    resolved_tenant_id = (
        raw_tenant_id.strip()
        if isinstance(raw_tenant_id, str) and raw_tenant_id.strip()
        else "global365_platform"
    )
    raw_tenant_role = decoded.get("tenant_role")
    if isinstance(raw_tenant_role, str) and raw_tenant_role.strip():
        resolved_role = raw_tenant_role.strip()
    else:
        resolved_role = str(decoded.get("role") or "platform_admin").strip()

    return UserContext(
        uid=uid,
        email=email,
        tenant_id=resolved_tenant_id,
        tenant_role=resolved_role,
        role=resolved_role,
        platform_admin=True,
    )


def require_legacy_endpoint_access(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_optional_bearer_scheme),
    x_internal_api_key: Optional[str] = Header(default=None, alias="X-Internal-API-Key"),
) -> Optional[UserContext]:
    """Protege endpoints legacy en producción exigiendo Auth+2FA o X-Internal-API-Key.

    - En ENVIRONMENT=production rechaza peticiones anónimas con 401/403.
    - Permite llamadas automatizadas de Cloud Scheduler mediante header X-Internal-API-Key
      comparado en tiempo constante con secrets.compare_digest contra INTERNAL_API_KEY.
    """
    validate_security_settings()

    expected_internal_key = os.getenv("INTERNAL_API_KEY", "").strip()
    if x_internal_api_key is not None and expected_internal_key:
        if secrets.compare_digest(x_internal_api_key.strip(), expected_internal_key):
            return None
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="INVALID_INTERNAL_API_KEY",
        )

    if _is_production():
        if credentials is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="AUTH_OR_INTERNAL_KEY_REQUIRED",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return get_current_user_context(credentials)

    if credentials is not None:
        return get_current_user_context(credentials)

    return None


def require_internal_api_key(
    x_internal_api_key: Optional[str] = Header(default=None, alias="X-Internal-API-Key"),
) -> bool:
    """Exige estrictamente header X-Internal-API-Key validado con secrets.compare_digest."""
    validate_security_settings()

    if not x_internal_api_key or not x_internal_api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="INTERNAL_API_KEY_REQUIRED",
        )

    expected_internal_key = os.getenv("INTERNAL_API_KEY", "").strip()
    if not expected_internal_key or not secrets.compare_digest(
        x_internal_api_key.strip(), expected_internal_key
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="INVALID_INTERNAL_API_KEY",
        )

    return True
