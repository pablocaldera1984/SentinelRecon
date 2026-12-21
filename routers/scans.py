# routers/scans.py
"""Router multi-tenant para escaneos pasivos OSINT y escaneos activos de solo lectura."""
from fastapi import APIRouter, Depends, HTTPException, status

from core.firebase_client import get_firestore_client
from core.security import UserContext, get_current_user_context
from services.orchestrator import run_active_readonly_scan, run_passive_scan

router = APIRouter(prefix="/api/v1/scans", tags=["Scans"])


@router.post("/{domain_id}/passive")
async def trigger_passive_scan(
    domain_id: str,
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    try:
        return await run_passive_scan(
            db=db,
            tenant_id=user.tenant_id,
            domain_id=domain_id,
            actor=user.email or user.uid,
        )
    except LookupError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DOMAIN_NOT_FOUND",
        )


@router.post("/{domain_id}/active")
async def trigger_active_scan(
    domain_id: str,
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    try:
        return await run_active_readonly_scan(
            db=db,
            tenant_id=user.tenant_id,
            domain_id=domain_id,
            actor=user.email or user.uid,
        )
    except PermissionError:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="DOMAIN_NOT_VERIFIED",
        )
    except LookupError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DOMAIN_NOT_FOUND",
        )
