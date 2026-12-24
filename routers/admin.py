# routers/admin.py
"""Router administrativo exclusivo para Superadmin de plataforma Global365 (claim platform_admin: true)."""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from core.firebase_client import get_firestore_client
from core.security import UserContext, require_platform_admin
from services.domain_verification import verify_domain_by_contract

router = APIRouter(prefix="/api/v1/admin", tags=["Platform Admin"])


class ContractVerificationRequest(BaseModel):
    contract_ref: str = Field(..., description="Referencia obligatoria de contrato firmado (ej. CONTRATO-2026-004).")


@router.post("/tenants/{tenant_id}/domains/{domain_id}/verify-contract")
def verify_tenant_domain_by_contract(
    tenant_id: str,
    domain_id: str,
    payload: ContractVerificationRequest,
    admin_user: UserContext = Depends(require_platform_admin),
):
    """Aprueba un dominio por contrato firmado (CONTRACT_SIGNED). Exclusivo Superadmin platform_admin: true."""
    db = get_firestore_client()
    actor = admin_user.email or admin_user.uid
    try:
        return verify_domain_by_contract(
            db=db,
            tenant_id=tenant_id,
            domain_id=domain_id,
            contract_ref=payload.contract_ref,
            verified_by=actor,
            verified_by_uid=admin_user.uid,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    except LookupError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
