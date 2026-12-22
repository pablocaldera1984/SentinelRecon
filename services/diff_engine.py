# services/diff_engine.py
"""Motor determinista de detección de cambios cronológicos en el perímetro (Diff Engine)."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from services.audit_logger import log_audit_event


def _normalize_subdomain(asset: Dict[str, Any]) -> str:
    return str(asset.get("subdomain") or "").strip().lower().rstrip(".")


def _extract_ssl_signature(asset: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extrae (expiry, issuer, cert_type) desde campos SSL anidados o planos del activo."""
    ssl_obj = asset.get("ssl_certificate") if isinstance(asset.get("ssl_certificate"), dict) else {}

    expiry = (
        ssl_obj.get("valid_until")
        or ssl_obj.get("not_after")
        or ssl_obj.get("expiry_date")
        or ssl_obj.get("expires_at")
        or asset.get("ssl_valid_until")
        or asset.get("ssl_expiry")
        or asset.get("ssl_not_after")
        or asset.get("cert_expiry")
    )
    issuer = (
        ssl_obj.get("issuer")
        or ssl_obj.get("issuer_cn")
        or asset.get("ssl_issuer")
        or asset.get("cert_issuer")
    )
    cert_type = ssl_obj.get("cert_type") or asset.get("ssl_cert_type")

    norm_expiry = str(expiry).strip() if expiry not in (None, "") else None
    norm_issuer = str(issuer).strip() if issuer not in (None, "") else None
    norm_type = str(cert_type).strip().upper() if cert_type not in (None, "") else None
    return norm_expiry, norm_issuer, norm_type


def compute_perimeter_diff(
    previous_assets: List[Dict[str, Any]],
    current_assets: List[Dict[str, Any]],
    new_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Compara estado anterior vs actual de activos y hallazgos, devolviendo eventos de diff."""
    detected_at = datetime.now(timezone.utc).isoformat()
    events: List[Dict[str, Any]] = []

    prev_map: Dict[str, Dict[str, Any]] = {}
    for asset in previous_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        sub = _normalize_subdomain(asset)
        if sub:
            prev_map[sub] = asset

    curr_map: Dict[str, Dict[str, Any]] = {}
    for asset in current_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        sub = _normalize_subdomain(asset)
        if sub:
            curr_map[sub] = asset

    # 1. NEW_SUBDOMAIN (excluye estrictamente activos con is_wildcard=True)
    for sub in sorted(curr_map.keys()):
        curr = curr_map[sub]
        if sub not in prev_map and curr.get("dns_active", True):
            events.append(
                {
                    "event_type": "NEW_SUBDOMAIN",
                    "severity": "MEDIUM",
                    "subdomain": sub,
                    "details": {
                        "subdomain": sub,
                        "ips": curr.get("ips") or [],
                        "cname": curr.get("cname"),
                        "sources": curr.get("sources") or [],
                    },
                    "detected_at": detected_at,
                }
            )

    # 2. REMOVED_SUBDOMAIN (desapareció del inventario o dejó de resolver en DNS)
    for sub in sorted(prev_map.keys()):
        prev = prev_map[sub]
        prev_was_active = prev.get("dns_active", True)
        if sub not in curr_map:
            events.append(
                {
                    "event_type": "REMOVED_SUBDOMAIN",
                    "severity": "LOW",
                    "subdomain": sub,
                    "details": {
                        "subdomain": sub,
                        "reason": "REMOVED_FROM_INVENTORY",
                        "previous_ips": prev.get("ips") or [],
                    },
                    "detected_at": detected_at,
                }
            )
        elif prev_was_active and curr_map[sub].get("dns_active", True) is False:
            events.append(
                {
                    "event_type": "REMOVED_SUBDOMAIN",
                    "severity": "LOW",
                    "subdomain": sub,
                    "details": {
                        "subdomain": sub,
                        "reason": "DNS_STOPPED_RESOLVING",
                        "previous_ips": prev.get("ips") or [],
                    },
                    "detected_at": detected_at,
                }
            )

    # 3. SSL_CHANGED (cambio en fecha de expiración, emisor o tipo Wildcard/Individual)
    for sub in sorted(set(prev_map.keys()).intersection(curr_map.keys())):
        prev_expiry, prev_issuer, prev_type = _extract_ssl_signature(prev_map[sub])
        curr_expiry, curr_issuer, curr_type = _extract_ssl_signature(curr_map[sub])

        expiry_changed = bool(prev_expiry and curr_expiry and prev_expiry != curr_expiry)
        issuer_changed = bool(prev_issuer and curr_issuer and prev_issuer != curr_issuer)
        type_changed = bool(prev_type and curr_type and prev_type != curr_type)

        if expiry_changed or issuer_changed or type_changed:
            events.append(
                {
                    "event_type": "SSL_CHANGED",
                    "severity": "MEDIUM",
                    "subdomain": sub,
                    "details": {
                        "subdomain": sub,
                        "expiry_changed": expiry_changed,
                        "issuer_changed": issuer_changed,
                        "cert_type_changed": type_changed,
                        "previous_ssl": {
                            "expiry": prev_expiry,
                            "issuer": prev_issuer,
                            "cert_type": prev_type,
                        },
                        "current_ssl": {
                            "expiry": curr_expiry,
                            "issuer": curr_issuer,
                            "cert_type": curr_type,
                        },
                    },
                    "detected_at": detected_at,
                }
            )

    # 4. NEW_HIGH_RISK_FINDING (CRITICAL o HIGH, incluyendo Dangling IP / Redirect Takeover)
    for finding in new_findings or []:
        sev = str(finding.get("severity") or "").strip().upper()
        if sev in ("CRITICAL", "HIGH"):
            code = str(finding.get("code") or "HIGH_RISK_FINDING").strip().upper()
            sub = str(finding.get("subdomain") or finding.get("target") or "").strip().lower()
            events.append(
                {
                    "event_type": "NEW_HIGH_RISK_FINDING",
                    "severity": sev,
                    "subdomain": sub,
                    "details": {
                        "code": code,
                        "severity": sev,
                        "subdomain": sub,
                        "title": finding.get("title") or code,
                        "category": finding.get("category"),
                    },
                    "detected_at": detected_at,
                }
            )

    return events


def persist_perimeter_diff_events(
    db: Any,
    tenant_id: str,
    diff_events: List[Dict[str, Any]],
    actor: str = "system",
    domain_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Persiste cada evento de diff como registro inmutable en tenants/{tenant_id}/audit_logs."""
    persisted: List[Dict[str, Any]] = []
    for event in diff_events or []:
        details = dict(event.get("details") or {})
        if domain_id:
            details["domain_id"] = domain_id
        details["severity"] = event.get("severity", "INFO")
        if event.get("subdomain"):
            details.setdefault("subdomain", event["subdomain"])

        entry = log_audit_event(
            db=db,
            tenant_id=tenant_id,
            event_type="PERIMETER_DIFF",
            actor=actor,
            action=event["event_type"],
            details=details,
        )
        persisted.append(entry)
    return persisted
