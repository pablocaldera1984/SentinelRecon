# routers/dashboard.py
"""Router de lectura multi-tenant para el Dashboard del portal protegido con 2FA."""
from datetime import datetime, timezone
import math
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Query
from firebase_admin import firestore

from core.firebase_client import get_firestore_client
from core.security import UserContext, get_current_user_context
from services.deterministic_engine import get_tenant_compliance_profile, is_ai_allowed

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])

PRIORITY_RANK: Dict[str, int] = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}
SEVERITY_TO_FALLBACK_PRIORITY: Dict[str, str] = {
    "CRITICAL": "P0",
    "HIGH": "P1",
    "MEDIUM": "P2",
    "LOW": "P3",
    "INFO": "P3",
}
LIFECYCLE_RANK: Dict[str, int] = {
    "CONFIRMED": 0,
    "PENDING_CONFIRMATION": 1,
    "AUTO_RESOLVED": 2,
    "DISCARDED_TRANSIENT": 3,
}
OPEN_FINDING_STATUSES = frozenset({"OPEN", "CONFIRMED"})
SCAN_AUDIT_ACTIONS = frozenset({"PASSIVE_SCAN_COMPLETED", "ACTIVE_READONLY_SCAN_COMPLETED"})


def calculate_posture_score(crit: int, high: int, med: int, low: int) -> int:
    """Índice determinista de postura (0–100 pts) con decaimiento exponencial suavizado.

    Sincronizado exactamente con frontend/js/portal_utils.js:
    W = 32*C + 11*H + 3.5*M + 1.2*L; score = round(100 * exp(-W / 105)).
    """
    c = max(0, int(crit or 0))
    h = max(0, int(high or 0))
    m = max(0, int(med or 0))
    l = max(0, int(low or 0))
    weighted_risk = c * 32.0 + h * 11.0 + m * 3.5 + l * 1.2
    if weighted_risk <= 0.0:
        return 100
    raw = 100.0 * math.exp(-weighted_risk / 105.0)
    return max(0, min(100, int(math.floor(raw + 0.5))))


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


def _parse_iso_to_utc(value: Any) -> Optional[datetime]:
    serialized = _serialize_value(value)
    if not isinstance(serialized, str) or not serialized.strip():
        return None
    raw = serialized.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _pick_latest_iso(candidates: List[Any]) -> Optional[str]:
    latest_dt: Optional[datetime] = None
    latest_iso: Optional[str] = None
    for candidate in candidates:
        dt = _parse_iso_to_utc(candidate)
        if dt is None:
            continue
        if latest_dt is None or dt > latest_dt:
            latest_dt = dt
            latest_iso = dt.isoformat()
    return latest_iso


def _resolve_finding_priority(doc: Dict[str, Any]) -> str:
    raw_prio = str(doc.get("ctem_priority") or "").strip().upper()
    if raw_prio in PRIORITY_RANK:
        return raw_prio
    sev = str(doc.get("severity") or "INFO").strip().upper()
    return SEVERITY_TO_FALLBACK_PRIORITY.get(sev, "P3")


def _finding_risk_sort_key(doc: Dict[str, Any]) -> Tuple[int, int, int, str, str]:
    prio = _resolve_finding_priority(doc)
    sev = str(doc.get("severity") or "INFO").strip().upper()
    doc_status = str(doc.get("status") or "OPEN").strip().upper()
    lifecycle = str(
        doc.get("lifecycle_status") or ("CONFIRMED" if doc_status == "OPEN" else "AUTO_RESOLVED")
    ).strip().upper()
    sub = str(doc.get("subdomain") or doc.get("root_domain") or "").strip().lower()
    title = str(doc.get("title") or doc.get("code") or "").strip().lower()
    return (
        PRIORITY_RANK.get(prio, 4),
        SEVERITY_RANK.get(sev, 5),
        LIFECYCLE_RANK.get(lifecycle, 4),
        sub,
        title,
    )


def _normalize_domain_candidate(raw_value: Any) -> str:
    s = str(raw_value or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if ":" in s:
        parts = s.split(":")
        if len(parts) == 2 and parts[1].isdigit():
            s = parts[0]
    return s.rstrip(".")


def _value_matches_domain(raw_value: Any, domain_filter: str) -> bool:
    needle = _normalize_domain_candidate(domain_filter)
    if not needle:
        return True
    candidate = _normalize_domain_candidate(raw_value)
    if not candidate:
        return False
    slug = needle.replace(".", "_")
    return candidate == needle or candidate == slug or candidate.endswith(f".{needle}")


def _matches_domain_filter(doc: Dict[str, Any], domain_filter: str) -> bool:
    needle = _normalize_domain_candidate(domain_filter)
    if not needle:
        return True
    details = doc.get("details") if isinstance(doc.get("details"), dict) else {}
    candidates = (
        doc.get("domain_id"),
        doc.get("root_domain"),
        doc.get("domain"),
        doc.get("fqdn"),
        doc.get("subdomain"),
        doc.get("asset"),
        doc.get("canonical_asset"),
        doc.get("target"),
        details.get("domain_id"),
        details.get("root_domain"),
        details.get("domain"),
        details.get("fqdn"),
        details.get("subdomain"),
        details.get("asset"),
        details.get("canonical_asset"),
        details.get("target"),
    )
    return any(_value_matches_domain(val, needle) for val in candidates)


@router.get("/summary")
def get_dashboard_summary(user: UserContext = Depends(get_current_user_context)):
    db = get_firestore_client()
    tenant_ref = db.collection("tenants").document(user.tenant_id)

    domains_total = 0
    domains_verified = 0
    domains_pending = 0
    scan_timestamps: List[Any] = []
    try:
        tenant_snap = tenant_ref.get()
        if tenant_snap.exists:
            t_data = tenant_snap.to_dict() or {}
            if t_data.get("last_scan_at") is not None:
                scan_timestamps.append(t_data.get("last_scan_at"))
    except Exception:
        pass

    for snap in tenant_ref.collection("domains").stream():
        data = snap.to_dict() or {}
        domains_total += 1
        status_val = str(data.get("verification_status") or data.get("status") or "PENDING").upper()
        if status_val == "VERIFIED":
            domains_verified += 1
        else:
            domains_pending += 1
        for ts_field in ("last_active_scan_at", "last_passive_scan_at", "last_scan_at"):
            if data.get(ts_field) is not None:
                scan_timestamps.append(data.get(ts_field))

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
    open_findings_by_lifecycle = {
        "CONFIRMED": 0,
        "PENDING_CONFIRMATION": 0,
    }
    for snap in tenant_ref.collection("findings").stream():
        data = snap.to_dict() or {}
        f_status = str(data.get("status") or "OPEN").strip().upper()
        f_lifecycle = str(data.get("lifecycle_status") or "").strip().upper()
        is_open = f_status in OPEN_FINDING_STATUSES

        if f_lifecycle in findings_by_lifecycle:
            findings_by_lifecycle[f_lifecycle] += 1
        elif is_open:
            findings_by_lifecycle["CONFIRMED"] += 1
        elif f_status == "RESOLVED":
            findings_by_lifecycle["AUTO_RESOLVED"] += 1

        if not is_open:
            continue
        if f_lifecycle == "PENDING_CONFIRMATION":
            open_findings_by_lifecycle["PENDING_CONFIRMATION"] += 1
        else:
            open_findings_by_lifecycle["CONFIRMED"] += 1
        sev = str(data.get("severity") or "").strip().upper()
        if sev in open_findings_by_severity:
            open_findings_by_severity[sev] += 1

    last_scan_at = _pick_latest_iso(scan_timestamps)
    if last_scan_at is None:
        try:
            audit_scan_ts: List[Any] = []
            audit_diff_ts: List[Any] = []
            for snap in tenant_ref.collection("audit_logs").stream():
                log_data = snap.to_dict() or {}
                action_up = str(log_data.get("action") or "").strip().upper()
                log_type_up = str(log_data.get("type") or "").strip().upper()
                log_ts = (
                    log_data.get("timestamp")
                    or log_data.get("detected_at")
                    or log_data.get("created_at")
                )
                if log_ts is None:
                    continue
                if action_up in SCAN_AUDIT_ACTIONS or "SCAN" in action_up:
                    audit_scan_ts.append(log_ts)
                elif log_type_up == "PERIMETER_DIFF":
                    audit_diff_ts.append(log_ts)
            last_scan_at = _pick_latest_iso(audit_scan_ts) or _pick_latest_iso(audit_diff_ts)
        except Exception:
            last_scan_at = None

    posture_score = calculate_posture_score(
        open_findings_by_severity["CRITICAL"],
        open_findings_by_severity["HIGH"],
        open_findings_by_severity["MEDIUM"],
        open_findings_by_severity["LOW"],
    )

    ai_enabled = is_ai_allowed(db, user.tenant_id)
    compliance_profile = get_tenant_compliance_profile(db, user.tenant_id)

    return {
        "tenant_id": user.tenant_id,
        "ai_enabled": ai_enabled,
        "compliance_profile": compliance_profile,
        "last_scan_at": last_scan_at,
        "posture_score": posture_score,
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
        "open_findings_by_lifecycle": open_findings_by_lifecycle,
    }


@router.get("/assets")
def list_dashboard_assets(
    domain: Optional[str] = Query(default=None),
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    assets_col = db.collection("tenants").document(user.tenant_id).collection("assets")
    domain_filter = _normalize_domain_candidate(domain) if domain else None
    items: List[Dict[str, Any]] = []
    for snap in assets_col.stream():
        doc = _serialize_doc(snap.id, snap.to_dict() or {}, id_field="asset_id")
        if domain_filter and not _matches_domain_filter(doc, domain_filter):
            continue
        items.append(doc)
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
    domain_id: Optional[str] = Query(default=None),
    domain: Optional[str] = Query(default=None),
    ctem_priority: Optional[str] = Query(default=None),
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    findings_col = db.collection("tenants").document(user.tenant_id).collection("findings")

    sev_filter = severity.strip().upper() if severity else None
    status_filter = status.strip().upper() if status else None
    lifecycle_filter = lifecycle_status.strip().upper() if lifecycle_status else None
    raw_domain = domain or domain_id
    domain_filter = _normalize_domain_candidate(raw_domain) if raw_domain else None
    priority_filter = ctem_priority.strip().upper() if ctem_priority else None

    items: List[Dict[str, Any]] = []
    for snap in findings_col.stream():
        doc = _serialize_doc(snap.id, snap.to_dict() or {}, id_field="finding_id")
        doc_sev = str(doc.get("severity") or "").strip().upper()
        doc_status = str(doc.get("status") or "OPEN").strip().upper()
        doc_lifecycle = str(
            doc.get("lifecycle_status")
            or ("CONFIRMED" if doc_status in OPEN_FINDING_STATUSES else "AUTO_RESOLVED")
        ).strip().upper()
        doc_priority = _resolve_finding_priority(doc)

        doc["ctem_priority"] = doc_priority
        doc["lifecycle_status"] = doc_lifecycle

        if sev_filter and doc_sev != sev_filter:
            continue
        if status_filter:
            if status_filter == "OPEN":
                if doc_status not in OPEN_FINDING_STATUSES:
                    continue
            elif doc_status != status_filter:
                continue
        if lifecycle_filter and doc_lifecycle != lifecycle_filter:
            continue
        if domain_filter and not _matches_domain_filter(doc, domain_filter):
            continue
        if priority_filter and doc_priority != priority_filter:
            continue
        items.append(doc)

    items.sort(key=_finding_risk_sort_key)

    return {
        "tenant_id": user.tenant_id,
        "total": len(items),
        "findings": items,
    }


@router.get("/audit-logs")
def list_dashboard_audit_logs(
    limit: int = Query(default=50, ge=1, le=500),
    domain: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    user: UserContext = Depends(get_current_user_context),
):
    db = get_firestore_client()
    logs_col = db.collection("tenants").document(user.tenant_id).collection("audit_logs")
    domain_filter = _normalize_domain_candidate(domain) if domain else None
    type_filter = event_type.strip().upper() if event_type else None
    has_filters = bool(domain_filter or type_filter)

    snaps = None
    if hasattr(logs_col, "order_by") and not has_filters:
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
        if type_filter:
            items = [it for it in items if str(it.get("type") or "").strip().upper() == type_filter]
        if domain_filter:
            items = [it for it in items if _matches_domain_filter(it, domain_filter)]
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
