# routers/internal.py
"""Endpoints internos de operación y Cloud Scheduler protegidos por X-Internal-API-Key."""
from typing import Any, Dict, List, Optional, Set

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status

from core.firebase_client import get_firestore_client
from core.security import require_internal_api_key
from services.diff_engine import LIFECYCLE_PENDING
from services.domain_verification import evaluate_active_scan_gate
from services.notifier import send_zero_exposure_alert
from services.orchestrator import (
    reverify_pending_findings,
    run_active_readonly_scan,
    run_passive_scan,
)

router = APIRouter(
    prefix="/api/v1/internal",
    tags=["Internal Operations"],
    dependencies=[Depends(require_internal_api_key)],
)

EGRESS_IP_LOOKUP_URL = "https://api.ipify.org?format=json"
EGRESS_IP_TIMEOUT = 5.0

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

RELEVANT_DIFF_EVENTS = frozenset(
    {
        "NEW_SUBDOMAIN",
        "REMOVED_SUBDOMAIN",
        "SSL_CHANGED",
        "NEW_HIGH_RISK_FINDING",
        "FINDING_CONFIRMED",
        "NEW_AUTH_SURFACE_EXPOSED",
        "AUTH_SHIELDING_DEGRADED",
    }
)


def _pick_highest_severity(severities: List[str]) -> str:
    best = "LOW"
    best_rank = 0
    for raw in severities:
        sev = str(raw or "").strip().upper()
        rank = SEVERITY_RANK.get(sev, 0)
        if rank > best_rank:
            best_rank = rank
            best = sev
    return best if best_rank > 0 else "MEDIUM"


@router.get("/egress-ip")
async def get_egress_ip():
    """Consulta la IP pública de salida del contenedor para confirmar NAT estático en Cloud Run."""
    try:
        async with httpx.AsyncClient(timeout=EGRESS_IP_TIMEOUT) as client:
            resp = await client.get(EGRESS_IP_LOOKUP_URL)
            resp.raise_for_status()
            payload = resp.json()
            egress_ip = str(payload.get("ip") or "").strip()
            if not egress_ip:
                raise ValueError("Respuesta sin campo 'ip'.")
            return {"egress_ip": egress_ip}
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"EGRESS_IP_LOOKUP_FAILED: {str(exc)}",
        )


@router.post("/run-scheduled-scans")
async def run_scheduled_scans():
    """Ejecuta barrido programado diario (Cloud Scheduler) por tenant/dominio con alertas Cero Exposición."""
    db = get_firestore_client()

    tenants_processed = 0
    domains_scanned = 0
    active_scans_executed = 0
    alerts_sent = 0
    errors: List[Dict[str, Any]] = []

    try:
        tenant_snaps = list(db.collection("tenants").stream())
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"FAILED_LISTING_TENANTS: {str(exc)}",
        )

    for tenant_snap in tenant_snaps:
        tenant_id = tenant_snap.id
        tenant_data = tenant_snap.to_dict() or {}

        tenant_status = str(tenant_data.get("status") or "ACTIVE").strip().upper()
        if tenant_status != "ACTIVE":
            continue

        tenant_name = str(tenant_data.get("name") or tenant_id)
        recipients = {
            "phone": str(tenant_data.get("alert_phone") or tenant_data.get("phone") or "").strip(),
            "email": str(tenant_data.get("alert_email") or tenant_data.get("email") or "").strip(),
        }

        tenant_diff_events: List[Dict[str, Any]] = []
        tenant_high_crit_findings: List[Dict[str, Any]] = []
        forbidden_tokens: Set[str] = set()

        try:
            domain_snaps = list(
                db.collection("tenants").document(tenant_id).collection("domains").stream()
            )
        except Exception as exc:
            errors.append(
                {
                    "tenant_id": tenant_id,
                    "domain_id": None,
                    "stage": "list_domains",
                    "error": str(exc),
                }
            )
            continue

        for dom_snap in domain_snaps:
            domain_id = dom_snap.id
            dom_data = dom_snap.to_dict() or {}
            fqdn = str(dom_data.get("fqdn") or "").strip().lower()
            if fqdn:
                forbidden_tokens.add(fqdn)

            # 1. Escaneo Pasivo en todos los dominios
            try:
                passive_res = await run_passive_scan(
                    db=db,
                    tenant_id=tenant_id,
                    domain_id=domain_id,
                    actor="cloud-scheduler",
                )
                domains_scanned += 1
                for ev in passive_res.get("diff_events") or []:
                    if ev.get("event_type") in RELEVANT_DIFF_EVENTS:
                        tenant_diff_events.append(ev)
                    if ev.get("subdomain"):
                        forbidden_tokens.add(str(ev["subdomain"]))
            except Exception as exc:
                errors.append(
                    {
                        "tenant_id": tenant_id,
                        "domain_id": domain_id,
                        "stage": "passive_scan",
                        "error": str(exc),
                    }
                )

            # 2. Escaneo Activo (Solo Lectura) únicamente en dominios autorizados (DNS_TXT o CONTRACT_SIGNED)
            is_verified, _gate_reason = evaluate_active_scan_gate(dom_data, recheck_dns_txt=True)
            if is_verified:
                try:
                    active_res = await run_active_readonly_scan(
                        db=db,
                        tenant_id=tenant_id,
                        domain_id=domain_id,
                        actor="cloud-scheduler",
                    )
                    active_scans_executed += 1

                    for ev in active_res.get("diff_events") or []:
                        if ev.get("subdomain"):
                            forbidden_tokens.add(str(ev["subdomain"]))
                        ev_lifecycle = str(ev.get("lifecycle_status") or "").strip().upper()
                        if (
                            ev.get("event_type") in RELEVANT_DIFF_EVENTS
                            and ev.get("notifiable", True) is not False
                            and ev_lifecycle != LIFECYCLE_PENDING
                        ):
                            tenant_diff_events.append(ev)

                    for finding in active_res.get("findings") or []:
                        sev = str(finding.get("severity") or "").upper()
                        ctem_prio = str(finding.get("ctem_priority") or "").upper()
                        lifecycle = str(finding.get("lifecycle_status") or "").strip().upper()
                        if finding.get("subdomain"):
                            forbidden_tokens.add(str(finding["subdomain"]))
                        if finding.get("code"):
                            forbidden_tokens.add(str(finding["code"]))
                        # Histéresis 2-de-2: nunca notificar en PENDING_CONFIRMATION ni repetir ya confirmados
                        is_high_or_p0_p1 = sev in ("CRITICAL", "HIGH") or ctem_prio in ("P0", "P1")
                        if is_high_or_p0_p1 and lifecycle != LIFECYCLE_PENDING:
                            if not lifecycle or finding.get("just_confirmed") is True:
                                tenant_high_crit_findings.append(finding)
                except Exception as exc:
                    errors.append(
                        {
                            "tenant_id": tenant_id,
                            "domain_id": domain_id,
                            "stage": "active_scan",
                            "error": str(exc),
                        }
                    )

        tenants_processed += 1

        # 3. Alerta "Cero Exposición" si hubo cambios relevantes o hallazgos CRITICAL/HIGH
        total_changes = max(len(tenant_diff_events), len(tenant_high_crit_findings))
        if total_changes > 0:
            all_severities = [
                str(ev.get("severity") or "MEDIUM") for ev in tenant_diff_events
            ] + [
                str(f.get("severity") or "HIGH") for f in tenant_high_crit_findings
            ]
            highest_severity = _pick_highest_severity(all_severities)

            try:
                alert_res = await send_zero_exposure_alert(
                    tenant_name=tenant_name,
                    severity=highest_severity,
                    changes_count=total_changes,
                    recipients=recipients,
                    forbidden_tokens=sorted(forbidden_tokens),
                )
                if alert_res.get("dispatched"):
                    alerts_sent += 1
            except Exception as exc:
                errors.append(
                    {
                        "tenant_id": tenant_id,
                        "domain_id": None,
                        "stage": "zero_exposure_alert",
                        "error": str(exc),
                    }
                )

    return {
        "status": "ok",
        "tenants_processed": tenants_processed,
        "domains_scanned": domains_scanned,
        "active_scans_executed": active_scans_executed,
        "alerts_sent": alerts_sent,
        "errors": errors,
    }


@router.post("/reverify-pending")
async def reverify_pending_endpoint(
    tenant_id: Optional[str] = Query(default=None),
    min_age_seconds: Optional[int] = Query(default=None, ge=0),
    force: bool = Query(default=False),
):
    """Re-verifica únicamente los hallazgos en PENDING_CONFIRMATION (Histéresis 2-de-2)."""
    db = get_firestore_client()
    return await reverify_pending_findings(
        db=db,
        tenant_id=tenant_id,
        min_age_seconds=min_age_seconds,
        force=force,
        notify=True,
        actor="cloud-scheduler-reverify",
    )
