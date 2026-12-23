# routers/dashboard.py
"""Router de lectura multi-tenant para el Dashboard del portal protegido con 2FA."""
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from firebase_admin import firestore

from core.firebase_client import get_firestore_client
from core.security import UserContext, get_current_user_context
from services.deterministic_engine import get_tenant_compliance_profile, is_ai_allowed

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])


def _serialize_value(value: Any) -> Any:
    if value is firestore.SERVER_TIMESTAMP:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return None
    if isinstance(value, dict):
        return {k: _serialize_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_serialize_value(v) for v in value]
    return value


def _serialize_doc(doc_id: str, data: Dict[str, Any], id_field: str = "id") -> Dict[str, Any]:
    serialized = _serialize_value(data or {})
    serialized.setdefault(id_field, doc_id)
    return serialized


def _timestamp_sort_key(item: Dict[str, Any]) -> str:
    ts = item.get("timestamp")
    if isinstance(ts, str):
        return ts
    return ""


@router.get("/summary")
def get_dashboard_summary(user: UserContext = Depends(get_current_user_context)):
    db = get_firestore_client()
    tenant_ref = db.collection("tenants").document(user.tenant_id)

    domains_total = 0
    domains_verified = 0
    domains_pending = 0
    for snap in tenant_ref.collection("domains").stream():
        data = snap.to_dict() or {}
        domains_total += 1
        status_val = str(data.get("verification_status") or "PENDING").upper()
        if status_val == "VERIFIED":
            domains_verified += 1
        else:
            domains_pending += 1

    assets_total = 0
    assets_wildcards = 0
    for snap in tenant_ref.collection("assets").stream():
        data = snap.to_dict() or {}
        assets_total += 1
        if data.get("is_wildcard") is True:
            assets_wildcards += 1

    open_findings_by_severity = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    findings_by_lifecycle = {
        "PENDING_CONFIRMATION": 0,
        "CONFIRMED": 0,
        "AUTO_RESOLVED": 0,
    }
    for snap in tenant_ref.collection("findings").stream():
        data = snap.to_dict() or {}
        f_status = str(data.get("status") or "OPEN").upper()
        f_lifecycle = str(data.get("lifecycle_status") or "").upper()
        if f_lifecycle in findings_by_lifecycle:
            findings_by_lifecycle[f_lifecycle] += 1
        elif f_status == "OPEN":
            findings_by_lifecycle["CONFIRMED"] += 1
        elif f_status == "RESOLVED":
            findings_by_lifecycle["AUTO_RESOLVED"] += 1

        if f_status != "OPEN":
            continue
        sev = str(data.get("severity") or "").upper()
        if sev in open_findings_by_severity:
            open_findings_by_severity[sev] += 1

    ai_enabled = is_ai_allowed(db, user.tenant_id)
    compliance_profile = get_tenant_compliance_profile(db, user.tenant_id)

    return {
        "tenant_id": user.tenant_id,
        "ai_enabled": ai_enabled,
        "compliance_profile": compliance_profile,
        "domains": {
            "total": domains_total,
            "verified": domains_verified,
            "pending": domains_pending,
        },
        "assets": {
            "total": assets_total,
            "wildcards": assets_wildcards,
        },
        "open_findings_by_severity": open_findings_by_severity,
        "findings_by_lifecycle": findings_by_lifecycle,
    }


@router.get("/assets")
def list_dashboard_assets(user: UserContext = Depends(get_current_user_context)):
    db = get_firestore_client()
    assets_col = db.collection("tenants").document(user.tenant_id).collection("assets")
    items: List[Dict[str, Any]] = [
        _serialize_doc(snap.id, snap.to_dict() or {}, id_field="asset_id")
        for snap in assets_col.stream()
    ]
    return {
        "tenant_id": user.tenant_id,
        "total": len(items),
        "assets": items,
    }


@router.get("/findings")
def list_dashboard_findings(
    severity: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    lifecycle_status: Optional[str] = Query(default=None),
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    findings_col = db.collection("tenants").document(user.tenant_id).collection("findings")

    sev_filter = severity.strip().upper() if severity else None
    status_filter = status.strip().upper() if status else None
    lifecycle_filter = lifecycle_status.strip().upper() if lifecycle_status else None

    items: List[Dict[str, Any]] = []
    for snap in findings_col.stream():
        doc = _serialize_doc(snap.id, snap.to_dict() or {}, id_field="finding_id")
        doc_sev = str(doc.get("severity") or "").upper()
        doc_status = str(doc.get("status") or "OPEN").upper()
        doc_lifecycle = str(doc.get("lifecycle_status") or ("CONFIRMED" if doc_status == "OPEN" else "AUTO_RESOLVED")).upper()

        if sev_filter and doc_sev != sev_filter:
            continue
        if status_filter and doc_status != status_filter:
            continue
        if lifecycle_filter and doc_lifecycle != lifecycle_filter:
            continue
        items.append(doc)

    return {
        "tenant_id": user.tenant_id,
        "total": len(items),
        "findings": items,
    }


@router.get("/audit-logs")
def list_dashboard_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    logs_col = db.collection("tenants").document(user.tenant_id).collection("audit_logs")

    snaps = None
    if hasattr(logs_col, "order_by"):
        try:
            query = logs_col.order_by("timestamp", direction=firestore.Query.DESCENDING).limit(limit)
            snaps = list(query.stream())
        except Exception:
            snaps = None

    if snaps is None:
        items = [
            _serialize_doc(snap.id, snap.to_dict() or {}, id_field="log_id")
            for snap in logs_col.stream()
        ]
        items.sort(key=_timestamp_sort_key, reverse=True)
        items = items[:limit]
    else:
        items = [
            _serialize_doc(snap.id, snap.to_dict() or {}, id_field="log_id")
            for snap in snaps
        ]

    return {
        "tenant_id": user.tenant_id,
        "total": len(items),
        "limit": limit,
        "audit_logs": items,
    }
