# routers/domains.py
"""Router multi-tenant de autoservicio y verificación DNS TXT de dominios."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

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
from services.domain_cleanup import cascade_delete_domain_data
from services.domain_verification import (
    VERIFICATION_METHOD_DNS_TXT,
    resolve_verification_method,
)

router = APIRouter(prefix="/api/v1/domains", tags=["Domains"])
OPEN_FINDING_STATUSES = frozenset({"OPEN", "CONFIRMED"})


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


def _pick_latest_iso(*values: Any) -> Optional[str]:
    latest_dt: Optional[datetime] = None
    latest_iso: Optional[str] = None
    for raw_val in values:
        serialized = _serialize_timestamp(raw_val)
        if not isinstance(serialized, str) or not serialized.strip():
            continue
        cleaned = serialized.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
        except Exception:
            continue
        if latest_dt is None or dt_utc > latest_dt:
            latest_dt = dt_utc
            latest_iso = dt_utc.isoformat()
    return latest_iso


def _serialize_domain_doc(
    doc_id: str,
    data: Dict[str, Any],
    open_findings_count: int = 0,
    fallback_last_scan_at: Any = None,
) -> Dict[str, Any]:
    v_status = str(data.get("verification_status") or data.get("status") or "PENDING").strip().upper()
    last_passive = _serialize_timestamp(data.get("last_passive_scan_at"))
    last_active = _serialize_timestamp(data.get("last_active_scan_at"))
    last_scan_at = _pick_latest_iso(
        last_active,
        last_passive,
        data.get("last_scan_at"),
        fallback_last_scan_at,
    )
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
        "last_passive_scan_at": last_passive,
        "last_active_scan_at": last_active,
        "last_scan_at": last_scan_at,
        "open_findings_count": int(open_findings_count or 0),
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
    tenant_ref = db.collection("tenants").document(user.tenant_id)
    domains_col = tenant_ref.collection("domains")

    domain_entries = [(snap.id, snap.to_dict() or {}) for snap in domains_col.stream()]

    # Contar hallazgos abiertos por dominio (estrictamente aislado dentro de tenants/{tenant_id}/findings)
    counts_by_domain_id: Dict[str, int] = {}
    counts_by_root_domain: Dict[str, int] = {}
    open_subdomains: List[str] = []
    try:
        for f_snap in tenant_ref.collection("findings").stream():
            f_data = f_snap.to_dict() or {}
            if str(f_data.get("status") or "OPEN").strip().upper() not in OPEN_FINDING_STATUSES:
                continue
            f_dom_id = str(f_data.get("domain_id") or "").strip()
            f_root = str(f_data.get("root_domain") or "").strip().lower().rstrip(".")
            if f_dom_id:
                counts_by_domain_id[f_dom_id] = counts_by_domain_id.get(f_dom_id, 0) + 1
            elif f_root:
                counts_by_root_domain[f_root] = counts_by_root_domain.get(f_root, 0) + 1
            else:
                f_sub = str(f_data.get("subdomain") or "").strip().lower().rstrip(".")
                if f_sub:
                    open_subdomains.append(f_sub)
    except Exception:
        pass

    # Respaldo de último escaneo por dominio desde audit_logs para dominios históricos sin campo explícito
    scan_ts_by_domain_id: Dict[str, List[Any]] = {}
    scan_ts_by_fqdn: Dict[str, List[Any]] = {}
    try:
        for log_snap in tenant_ref.collection("audit_logs").stream():
            log_data = log_snap.to_dict() or {}
            action_up = str(log_data.get("action") or "").strip().upper()
            log_type_up = str(log_data.get("type") or "").strip().upper()
            if "SCAN" not in action_up and log_type_up != "PERIMETER_DIFF":
                continue
            log_ts = (
                log_data.get("timestamp")
                or log_data.get("detected_at")
                or log_data.get("created_at")
            )
            if log_ts is None:
                continue
            details = log_data.get("details") if isinstance(log_data.get("details"), dict) else {}
            l_dom_id = str(details.get("domain_id") or "").strip()
            l_fqdn = str(details.get("fqdn") or "").strip().lower().rstrip(".")
            if l_dom_id:
                scan_ts_by_domain_id.setdefault(l_dom_id, []).append(log_ts)
            if l_fqdn:
                scan_ts_by_fqdn.setdefault(l_fqdn, []).append(log_ts)
    except Exception:
        pass

    items: List[Dict[str, Any]] = []
    for doc_id, dom_data in domain_entries:
        fqdn = str(dom_data.get("fqdn") or "").strip().lower().rstrip(".")
        open_count = counts_by_domain_id.get(doc_id, 0)
        if fqdn:
            open_count += counts_by_root_domain.get(fqdn, 0)
            open_count += sum(
                1 for sub in open_subdomains if sub == fqdn or sub.endswith(f".{fqdn}")
            )
        audit_candidates = list(scan_ts_by_domain_id.get(doc_id) or []) + list(
            scan_ts_by_fqdn.get(fqdn) or []
        )
        fallback_scan = _pick_latest_iso(*audit_candidates) if audit_candidates else None
        items.append(
            _serialize_domain_doc(
                doc_id,
                dom_data,
                open_findings_count=open_count,
                fallback_last_scan_at=fallback_scan,
            )
        )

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
    fqdn = str(data.get("fqdn") or "").strip().lower().rstrip(".")

    cascade_res = cascade_delete_domain_data(
        db=db,
        tenant_id=user.tenant_id,
        domain_id=domain_id,
        fqdn=fqdn,
    )
    doc_ref.delete()

    log_audit_event(
        db=db,
        tenant_id=user.tenant_id,
        event_type="PORTAL_ACTION",
        actor=user.email or user.uid,
        action="DOMAIN_DELETED",
        details={
            "domain_id": domain_id,
            "fqdn": fqdn,
            "deleted_assets_count": cascade_res["deleted_assets_count"],
            "deleted_findings_count": cascade_res["deleted_findings_count"],
        },
    )

    return {
        "status": "deleted",
        "domain_id": domain_id,
        "fqdn": fqdn,
        "deleted_assets_count": cascade_res["deleted_assets_count"],
        "deleted_findings_count": cascade_res["deleted_findings_count"],
    }
