# routers/domains.py
"""Router multi-tenant de autoservicio y verificación DNS TXT de dominios."""
from datetime import datetime
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from firebase_admin import firestore
from pydantic import BaseModel

from core.firebase_client import get_firestore_client
from core.security import UserContext, get_current_user_context
from services.audit_logger import log_audit_event
from services.dns_verifier import (
    generate_verification_token,
    normalize_and_validate_fqdn,
    verify_domain_txt,
)
from services.domain_verification import (
    VERIFICATION_METHOD_DNS_TXT,
    resolve_verification_method,
)

router = APIRouter(prefix="/api/v1/domains", tags=["Domains"])


class DomainCreateRequest(BaseModel):
    fqdn: str


def _serialize_timestamp(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return None
    if value is firestore.SERVER_TIMESTAMP:
        return None
    return value


def _serialize_domain_doc(doc_id: str, data: Dict[str, Any]) -> Dict[str, Any]:
    v_status = str(data.get("verification_status") or data.get("status") or "PENDING").strip().upper()
    return {
        "domain_id": doc_id,
        "fqdn": data.get("fqdn", ""),
        "verification_token": data.get("verification_token", ""),
        "status": v_status,
        "verification_status": v_status,
        "verification_method": resolve_verification_method(data),
        "contract_ref": data.get("contract_ref"),
        "verified_by": data.get("verified_by"),
        "active_scan_enabled": bool(data.get("active_scan_enabled", False)),
        "created_by": data.get("created_by"),
        "created_at": _serialize_timestamp(data.get("created_at")),
        "verified_at": _serialize_timestamp(data.get("verified_at")),
        "rdap_expiration_date": data.get("rdap_expiration_date"),
        "rdap_days_remaining": data.get("rdap_days_remaining"),
        "ct_logs_summary": data.get("ct_logs_summary"),
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_domain(
    payload: DomainCreateRequest,
    user: UserContext = Depends(get_current_user_context),
):
    try:
        fqdn = normalize_and_validate_fqdn(payload.fqdn)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="INVALID_FQDN",
        )

    db = get_firestore_client()
    domain_id = fqdn.replace(".", "_")
    domains_col = db.collection("tenants").document(user.tenant_id).collection("domains")
    doc_ref = domains_col.document(domain_id)

    if doc_ref.get().exists:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="DOMAIN_ALREADY_EXISTS",
        )

    token = generate_verification_token()
    actor = user.email or user.uid
    domain_doc = {
        "domain_id": domain_id,
        "fqdn": fqdn,
        "verification_token": token,
        "status": "PENDING",
        "verification_status": "PENDING",
        "verification_method": None,
        "active_scan_enabled": False,
        "created_by": actor,
        "created_at": firestore.SERVER_TIMESTAMP,
    }
    doc_ref.set(domain_doc)

    log_audit_event(
        db=db,
        tenant_id=user.tenant_id,
        event_type="PORTAL_ACTION",
        actor=actor,
        action="DOMAIN_CREATED",
        details={"domain_id": domain_id, "fqdn": fqdn},
    )

    return {
        "domain_id": domain_id,
        "fqdn": fqdn,
        "verification_token": token,
        "status": "PENDING",
        "verification_status": "PENDING",
        "verification_method": None,
        "active_scan_enabled": False,
    }


@router.get("")
def list_domains(user: UserContext = Depends(get_current_user_context)):
    db = get_firestore_client()
    domains_col = db.collection("tenants").document(user.tenant_id).collection("domains")

    items: List[Dict[str, Any]] = []
    for snap in domains_col.stream():
        items.append(_serialize_domain_doc(snap.id, snap.to_dict() or {}))

    return {
        "tenant_id": user.tenant_id,
        "domains": items,
    }


@router.post("/{domain_id}/verify")
def verify_domain(
    domain_id: str,
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    doc_ref = (
        db.collection("tenants")
        .document(user.tenant_id)
        .collection("domains")
        .document(domain_id)
    )
    snap = doc_ref.get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DOMAIN_NOT_FOUND",
        )

    data = snap.to_dict() or {}
    fqdn = data.get("fqdn", "")
    expected_token = data.get("verification_token", "")
    actor = user.email or user.uid

    is_verified = verify_domain_txt(fqdn, expected_token)
    if is_verified:
        doc_ref.update(
            {
                "status": "VERIFIED",
                "verification_status": "VERIFIED",
                "verification_method": VERIFICATION_METHOD_DNS_TXT,
                "verified_by": actor,
                "verified_at": firestore.SERVER_TIMESTAMP,
                "active_scan_enabled": True,
            }
        )
        log_audit_event(
            db=db,
            tenant_id=user.tenant_id,
            event_type="PORTAL_ACTION",
            actor=actor,
            action="DOMAIN_VERIFIED",
            details={
                "domain_id": domain_id,
                "fqdn": fqdn,
                "verification_method": VERIFICATION_METHOD_DNS_TXT,
            },
        )
        return {
            "domain_id": domain_id,
            "fqdn": fqdn,
            "verified": True,
            "status": "VERIFIED",
            "verification_status": "VERIFIED",
            "verification_method": VERIFICATION_METHOD_DNS_TXT,
            "active_scan_enabled": True,
        }

    log_audit_event(
        db=db,
        tenant_id=user.tenant_id,
        event_type="PORTAL_ACTION",
        actor=actor,
        action="DOMAIN_VERIFICATION_FAILED",
        details={"domain_id": domain_id, "fqdn": fqdn},
    )
    return {
        "domain_id": domain_id,
        "fqdn": fqdn,
        "verified": False,
        "verification_status": data.get("verification_status", "PENDING"),
        "active_scan_enabled": bool(data.get("active_scan_enabled", False)),
    }


@router.delete("/{domain_id}")
def delete_domain(
    domain_id: str,
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    doc_ref = (
        db.collection("tenants")
        .document(user.tenant_id)
        .collection("domains")
        .document(domain_id)
    )
    snap = doc_ref.get()
    if not snap.exists:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DOMAIN_NOT_FOUND",
        )

    data = snap.to_dict() or {}
    doc_ref.delete()

    log_audit_event(
        db=db,
        tenant_id=user.tenant_id,
        event_type="PORTAL_ACTION",
        actor=user.email or user.uid,
        action="DOMAIN_DELETED",
        details={"domain_id": domain_id, "fqdn": data.get("fqdn", "")},
    )

    return {
        "status": "deleted",
        "domain_id": domain_id,
    }
