# services/orchestrator.py
"""Orquestador que separa estrictamente el modo Pasivo OSINT del modo Activo de Solo Lectura
e integra el ciclo de vida determinista con Histéresis 2-de-2 y Auto-Cierre (Fase B).
"""
import asyncio
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from firebase_admin import firestore

from modules.auth_surface_scanner import scan_auth_surface, scan_auth_surface_batch
from modules.dangling_dns_scanner import (
    audit_dangling_dns_and_cloud_ip,
    check_cloud_ip_takeover,
    check_dangling_cname,
    check_dangling_mx,
    check_dangling_ns,
    run_dangling_dns_and_cloud_takeover_batch,
)
from modules.dangling_ip_checker import check_dangling_ip
from modules.dns_scanner import scan_dns_email
from modules.passive_subdomain_scanner import run_deep_passive_enumeration
from modules.shadow_api_and_debug_scanner import (
    scan_shadow_apis_and_debug,
    scan_shadow_apis_and_debug_batch,
)
from modules.shadow_ai_and_data_scanner import (
    scan_shadow_ai_and_data,
    scan_shadow_ai_and_data_batch,
)
from modules.supply_chain_sri_scanner import (
    scan_supply_chain_sri,
    scan_supply_chain_sri_batch,
)
from modules.web_scanner import get_ssl_certificate_info
from services.active_checks import (
    check_critical_ports_exposed,
    check_domain_rdap_expiration,
    check_email_dns_posture,
    check_http_security_headers,
    inspect_asset_ssl_tls,
    run_active_checks_suite,
)
from services.audit_logger import log_audit_event
from services.deterministic_engine import (
    build_deterministic_finding,
    evaluate_auth_surface_findings,
    get_tenant_compliance_profile,
    is_ai_allowed,
)
from services.diff_engine import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_DISCARDED_TRANSIENT,
    LIFECYCLE_PENDING,
    apply_reverification_outcome,
    build_finding_key_from_dict,
    compute_perimeter_diff,
    is_pending_ready_for_reverification,
    persist_perimeter_diff_events,
    reconcile_findings_lifecycle,
)
from services.domain_verification import evaluate_active_scan_gate
from services.notifier import (
    load_tenant_forbidden_domains,
    record_alert_email_audit,
    resolve_tenant_alert_emails,
    send_zero_exposure_alert,
)

PASSIVE_FINDING_CODES = frozenset(
    {
        "SPF_MISSING",
        "SPF_PERMISSIVE",
        "DMARC_MISSING",
        "DMARC_POLICY_NONE",
        "CAA_MISSING",
        "DNSSEC_DISABLED",
        "DNSSEC_MISSING",
        "DOMAIN_EXPIRING_HIGH",
        "DOMAIN_EXPIRING_MEDIUM",
    }
)
CT_LOG_SOURCES = frozenset({"crt.sh", "certspotter"})

_SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


def _pick_highest_severity(severities: List[str]) -> str:
    best = "HIGH"
    best_rank = 0
    for raw in severities:
        sev = str(raw or "").strip().upper()
        rank = _SEVERITY_RANK.get(sev, 0)
        if rank > best_rank:
            best_rank = rank
            best = sev
    return best if best_rank > 0 else "HIGH"


def _make_asset_id(subdomain: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "_", subdomain.strip().lower().rstrip("."))


def _is_record_wildcard(
    record: Dict[str, Any],
    root_domain: str,
    root_wc_ips: Set[str],
    dev_wc_ips: Set[str],
) -> bool:
    sub = (record.get("subdomain") or "").strip().lower()
    if sub.startswith("*."):
        return True

    ips = set(record.get("ips") or [])
    if not ips:
        return False

    if record.get("is_dev_branch") and dev_wc_ips and ips.issubset(dev_wc_ips):
        return True

    if sub != root_domain and root_wc_ips and ips.issubset(root_wc_ips):
        return True

    return False


def _load_domain_assets(tenant_ref: Any, domain_id: str, fqdn: str) -> List[Dict[str, Any]]:
    assets: List[Dict[str, Any]] = []
    try:
        for snap in tenant_ref.collection("assets").stream():
            info = snap.to_dict() or {}
            if info.get("domain_id") == domain_id or info.get("root_domain") == fqdn:
                assets.append(info)
    except Exception:
        pass
    return assets


def _load_domain_findings(tenant_ref: Any, domain_id: str, fqdn: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    try:
        for snap in tenant_ref.collection("findings").stream():
            info = snap.to_dict() or {}
            doc_domain_id = info.get("domain_id")
            doc_root = (info.get("root_domain") or "").strip().lower().rstrip(".")
            if doc_domain_id == domain_id or (not doc_domain_id and doc_root == fqdn):
                entry = dict(info)
                entry["doc_id"] = snap.id
                entry.setdefault("finding_id", snap.id)
                findings.append(entry)
    except Exception:
        pass
    return findings


def _sanitize_finding_for_firestore(doc: Dict[str, Any], include_detected_ts: bool = False) -> Dict[str, Any]:
    """Elimina banderas efímeras de reconciliación antes de persistir en Firestore."""
    out = {
        k: v
        for k, v in doc.items()
        if k not in ("doc_id", "just_confirmed", "notifiable")
    }
    if include_detected_ts:
        out["detected_at"] = firestore.SERVER_TIMESTAMP
    return out


def _extract_ct_logs_summary(
    passive_result: Dict[str, Any],
    assets: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Resume los registros públicos de Certificate Transparency (crt.sh / certspotter) del escaneo pasivo."""
    source_counts = passive_result.get("source_counts") or {}
    wildcard_certs = list(passive_result.get("wildcard_certificates_seen") or [])
    ct_assets_count = sum(
        1
        for asset in assets
        if any(str(src).lower() in CT_LOG_SOURCES for src in (asset.get("sources") or []))
    )
    return {
        "sources_queried": sorted(CT_LOG_SOURCES),
        "crt_sh_count": int(source_counts.get("crt.sh") or 0),
        "certspotter_count": int(source_counts.get("certspotter") or 0),
        "ct_discovered_assets": ct_assets_count,
        "wildcard_certificates_seen": wildcard_certs[:50],
        "wildcard_certificates_count": len(wildcard_certs),
    }


async def run_passive_scan(
    db: Any,
    tenant_id: str,
    domain_id: str,
    actor: str = "system",
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Ejecuta escaneo 100% pasivo / registros públicos (sin tráfico al cliente) incluso en dominios PENDING.

    Incluye:
    - Enumeración pasiva de subdominios + Wildcard DNS + Certificate Transparency (CT Logs).
    - Postura DNS pública del dominio raíz (SPF, DMARC, CAA, DNSSEC).
    - Vencimiento de dominio vía RDAP público.
    Todos los hallazgos pasan por deterministic_engine (compliance_profile + CTEM) y diff_engine (finding_key).
    """
    tenant_ref = db.collection("tenants").document(tenant_id)
    domain_ref = tenant_ref.collection("domains").document(domain_id)
    domain_snap = domain_ref.get()
    if not domain_snap.exists:
        raise LookupError("DOMAIN_NOT_FOUND")

    domain_data = domain_snap.to_dict() or {}
    fqdn = (domain_data.get("fqdn") or "").strip().lower().rstrip(".")
    if not fqdn:
        raise ValueError("DOMAIN_MISSING_FQDN")

    tenant_ai_enabled = is_ai_allowed(db, tenant_id)
    tenant_compliance_profile = get_tenant_compliance_profile(db, tenant_id)

    previous_assets = _load_domain_assets(tenant_ref, domain_id, fqdn)
    existing_findings = _load_domain_findings(tenant_ref, domain_id, fqdn)

    passive_result, email_dns_res, rdap_res = await asyncio.gather(
        run_deep_passive_enumeration(fqdn),
        asyncio.to_thread(check_email_dns_posture, fqdn),
        asyncio.to_thread(check_domain_rdap_expiration, fqdn),
    )

    wc_map = passive_result.get("wildcard_dns_detected") or {}
    root_wc_ips = set(wc_map.get(fqdn) or [])
    dev_wc_ips = set(wc_map.get(f"dev.{fqdn}") or [])

    all_records: List[Dict[str, Any]] = (
        (passive_result.get("dev_branch_active") or [])
        + (passive_result.get("other_active") or [])
        + (passive_result.get("dev_branch_historical") or [])
        + (passive_result.get("other_historical") or [])
    )

    assets_col = tenant_ref.collection("assets")
    saved_assets: List[Dict[str, Any]] = []
    current_assets_for_diff: List[Dict[str, Any]] = []
    wildcard_count = 0

    for rec in all_records:
        sub = (rec.get("subdomain") or "").strip().lower().rstrip(".")
        if not sub:
            continue

        is_wc = _is_record_wildcard(rec, fqdn, root_wc_ips, dev_wc_ips)
        if is_wc:
            wildcard_count += 1

        raw_sources = rec.get("sources") or []
        ct_sources = sorted(
            {str(src).lower() for src in raw_sources if str(src).lower() in CT_LOG_SOURCES}
        )

        asset_id = _make_asset_id(sub)
        asset_doc = {
            "asset_id": asset_id,
            "domain_id": domain_id,
            "root_domain": fqdn,
            "subdomain": sub,
            "dns_active": bool(rec.get("dns_active", False)),
            "ips": rec.get("ips") or [],
            "cname": rec.get("cname"),
            "sources": raw_sources,
            "ct_sources": ct_sources,
            "is_dev_branch": bool(rec.get("is_dev_branch", False)),
            "is_wildcard": is_wc,
            "last_seen_at": firestore.SERVER_TIMESTAMP,
        }
        assets_col.document(asset_id).set(asset_doc, merge=True)
        current_assets_for_diff.append(asset_doc)
        saved_assets.append(
            {
                "asset_id": asset_id,
                "subdomain": sub,
                "dns_active": asset_doc["dns_active"],
                "is_wildcard": is_wc,
                "ct_sources": ct_sources,
            }
        )

    ct_logs_summary = _extract_ct_logs_summary(passive_result, current_assets_for_diff)

    # Enriquecer hallazgos pasivos públicos (DNS SPF/DMARC/CAA/DNSSEC + RDAP) con motor determinista y CTEM
    raw_passive_findings: List[Dict[str, Any]] = []
    for raw_f in (email_dns_res or {}).get("findings") or []:
        raw_passive_findings.append(raw_f)
    for raw_f in (rdap_res or {}).get("findings") or []:
        raw_passive_findings.append(raw_f)

    enriched_passive_findings: List[Dict[str, Any]] = []
    for raw_f in raw_passive_findings:
        enriched = build_deterministic_finding(
            raw_f,
            tenant_ai_enabled=tenant_ai_enabled,
            compliance_profile=tenant_compliance_profile,
        )
        enriched["domain_id"] = domain_id
        enriched["root_domain"] = fqdn
        enriched["scan_mode"] = "PASSIVE"
        enriched_passive_findings.append(enriched)

    # Acotar la reconciliación de ciclo de vida estrictamente a códigos pasivos para no alterar hallazgos activos previos
    existing_passive_findings = [
        f
        for f in existing_findings
        if str(f.get("code") or "").strip().upper() in PASSIVE_FINDING_CODES
    ]

    recorded_passive_findings: List[Dict[str, Any]] = []
    lifecycle_events: List[Dict[str, Any]] = []

    if enriched_passive_findings or existing_passive_findings:
        lifecycle_res = reconcile_findings_lifecycle(
            tenant_id=tenant_id,
            domain_id=domain_id,
            existing_findings=existing_passive_findings,
            current_findings=enriched_passive_findings,
            now_utc=now_utc,
        )
        lifecycle_events = lifecycle_res["lifecycle_events"]

        findings_col = tenant_ref.collection("findings")
        for doc in lifecycle_res["upserts"]:
            doc_id = str(doc.get("doc_id") or doc.get("finding_key") or doc.get("finding_id"))
            persisted = _sanitize_finding_for_firestore(doc, include_detected_ts=True)
            persisted["finding_id"] = doc_id
            persisted["domain_id"] = domain_id
            persisted["root_domain"] = fqdn
            persisted["scan_mode"] = "PASSIVE"
            findings_col.document(doc_id).set(persisted, merge=True)

        for item in lifecycle_res["active_findings"]:
            recorded_passive_findings.append(
                {
                    "finding_id": item["finding_id"],
                    "finding_key": item["finding_key"],
                    "canonical_asset": item["canonical_asset"],
                    "proof_key": item["proof_key"],
                    "subdomain": item["subdomain"],
                    "code": item["code"],
                    "title": item["title"],
                    "severity": item["severity"],
                    "category": item["category"],
                    "ctem_priority": item.get("ctem_priority"),
                    "ssvc_decision": item.get("ssvc_decision"),
                    "priority_layer": item.get("priority_layer"),
                    "ssvc_vector": item.get("ssvc_vector"),
                    "priority_reason": item.get("priority_reason"),
                    "threat_intel_context": item.get("threat_intel_context"),
                    "deterministic_summary": item["deterministic_summary"],
                    "remediation_steps": item["remediation_steps"],
                    "compliance_reference": item["compliance_reference"],
                    "compliance_profile": item["compliance_profile"],
                    "evidence": item.get("evidence") or {},
                    "ai_generated": item["ai_generated"],
                    "status": item["status"],
                    "lifecycle_status": item["lifecycle_status"],
                    "first_seen_at": item.get("first_seen_at"),
                    "pending_since": item.get("pending_since"),
                    "confirmed_at": item.get("confirmed_at"),
                    "consecutive_clean_scans": item.get("consecutive_clean_scans", 0),
                    "just_confirmed": bool(item.get("just_confirmed", False)),
                    "notifiable": bool(item.get("notifiable", False)),
                    "scan_mode": "PASSIVE",
                }
            )

    perimeter_diff_events = compute_perimeter_diff(
        previous_assets=previous_assets,
        current_assets=current_assets_for_diff,
        new_findings=recorded_passive_findings,
    )
    all_diff_events = perimeter_diff_events + lifecycle_events
    persist_perimeter_diff_events(
        db=db,
        tenant_id=tenant_id,
        diff_events=all_diff_events,
        actor=actor,
        domain_id=domain_id,
    )

    dns_posture_summary = {
        "spf_present": bool(((email_dns_res or {}).get("spf") or {}).get("present")),
        "dmarc_present": bool(((email_dns_res or {}).get("dmarc") or {}).get("present")),
        "dmarc_policy": ((email_dns_res or {}).get("dmarc") or {}).get("policy"),
        "caa_present": bool(((email_dns_res or {}).get("caa") or {}).get("present")),
        "dnssec_enabled": bool(((email_dns_res or {}).get("dnssec") or {}).get("enabled")),
    }
    domain_updates: Dict[str, Any] = {
        "last_passive_scan_at": firestore.SERVER_TIMESTAMP,
        "ct_logs_summary": ct_logs_summary,
        "dns_posture_summary": dns_posture_summary,
    }
    if isinstance(rdap_res, dict) and rdap_res.get("available"):
        domain_updates["rdap_expiration_date"] = rdap_res.get("expiration_date")
        domain_updates["rdap_days_remaining"] = rdap_res.get("days_remaining")
    domain_ref.set(domain_updates, merge=True)

    log_audit_event(
        db=db,
        tenant_id=tenant_id,
        event_type="PERIMETER_DIFF",
        actor=actor,
        action="PASSIVE_SCAN_COMPLETED",
        details={
            "domain_id": domain_id,
            "fqdn": fqdn,
            "ai_enabled": tenant_ai_enabled,
            "compliance_profile": tenant_compliance_profile,
            "assets_discovered": len(saved_assets),
            "wildcard_assets": wildcard_count,
            "findings_count": len(recorded_passive_findings),
            "diff_events_count": len(all_diff_events),
            "wildcard_dns_detected": wc_map,
            "ct_logs_summary": ct_logs_summary,
        },
    )

    return {
        "mode": "PASSIVE",
        "domain_id": domain_id,
        "fqdn": fqdn,
        "ai_enabled": tenant_ai_enabled,
        "compliance_profile": tenant_compliance_profile,
        "totals": passive_result.get("totals") or {},
        "wildcard_dns_detected": wc_map,
        "ct_logs_summary": ct_logs_summary,
        "email_dns": email_dns_res or {},
        "rdap": rdap_res or {},
        "assets_saved": len(saved_assets),
        "wildcard_assets_count": wildcard_count,
        "findings_count": len(recorded_passive_findings),
        "findings": recorded_passive_findings,
        "diff_events_count": len(all_diff_events),
        "diff_events": all_diff_events,
        "assets": saved_assets,
    }


async def run_active_readonly_scan(
    db: Any,
    tenant_id: str,
    domain_id: str,
    actor: str = "system",
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Ejecuta chequeos activos de solo lectura únicamente sobre dominios VERIFIED y activos no-wildcard."""
    tenant_ref = db.collection("tenants").document(tenant_id)
    domain_ref = tenant_ref.collection("domains").document(domain_id)
    domain_snap = domain_ref.get()
    if not domain_snap.exists:
        raise LookupError("DOMAIN_NOT_FOUND")

    domain_data = domain_snap.to_dict() or {}

    # Compuerta unificada de autorización (DNS TXT continuo o CONTRACT_SIGNED Superadmin — Invariante #3)
    is_authorized, gate_reason = evaluate_active_scan_gate(domain_data, recheck_dns_txt=True)
    if not is_authorized:
        raise PermissionError(gate_reason)

    fqdn = (domain_data.get("fqdn") or "").strip().lower().rstrip(".")
    if not fqdn:
        raise ValueError("DOMAIN_MISSING_FQDN")

    # Guardián Cero IA y perfil normativo multi-país por tenant
    tenant_ai_enabled = is_ai_allowed(db, tenant_id)
    tenant_compliance_profile = get_tenant_compliance_profile(db, tenant_id)

    # Recopilar todos los dominios raíz del tenant para evitar falsos positivos entre marcas propias
    tenant_root_domains_set: Set[str] = {fqdn}
    try:
        for d_snap in tenant_ref.collection("domains").stream():
            d_info = d_snap.to_dict() or {}
            d_fqdn = (d_info.get("fqdn") or "").strip().lower().rstrip(".")
            if d_fqdn:
                tenant_root_domains_set.add(d_fqdn)
    except Exception:
        pass
    tenant_root_domains = sorted(tenant_root_domains_set)

    # Recopilar activos descubiertos de este dominio separando wildcards
    previous_assets = _load_domain_assets(tenant_ref, domain_id, fqdn)
    existing_findings = _load_domain_findings(tenant_ref, domain_id, fqdn)

    non_wildcard_targets: List[str] = []
    non_wildcard_assets: List[Dict[str, Any]] = []
    skipped_wildcards: List[str] = []

    for a_info in previous_assets:
        sub = (a_info.get("subdomain") or "").strip().lower().rstrip(".")
        if not sub:
            continue
        if a_info.get("is_wildcard") is True:
            skipped_wildcards.append(sub)
            continue
        if a_info.get("dns_active", True) and sub not in non_wildcard_targets:
            non_wildcard_targets.append(sub)
            non_wildcard_assets.append(a_info)

    if fqdn not in non_wildcard_targets:
        non_wildcard_targets.insert(0, fqdn)
        non_wildcard_assets.insert(
            0,
            {
                "subdomain": fqdn,
                "domain_id": domain_id,
                "root_domain": fqdn,
                "dns_active": True,
                "is_wildcard": False,
                "ips": [],
            },
        )

    # Chequeos de solo lectura (DNS/SSL existentes + Dangling IP + 5 módulos activos deterministas)
    sem = asyncio.Semaphore(10)

    async def _run_dangling_check(sub: str) -> Dict[str, Any]:
        async with sem:
            return await asyncio.to_thread(
                check_dangling_ip,
                sub,
                tenant_root_domains,
                False,
            )

    dns_posture, ssl_posture, dangling_results, active_checks_res, phase_c_dangling_res = await asyncio.gather(
        scan_dns_email(fqdn),
        asyncio.to_thread(get_ssl_certificate_info, fqdn),
        asyncio.gather(*[_run_dangling_check(sub) for sub in non_wildcard_targets]),
        run_active_checks_suite(fqdn=fqdn, non_wildcard_assets=non_wildcard_assets),
        run_dangling_dns_and_cloud_takeover_batch(
            non_wildcard_assets=non_wildcard_assets,
            tenant_root_domains=tenant_root_domains,
        ),
    )

    # Fase A: Superficie de Autenticación, WAF/Rate-Limit y Origin IP Bypass (solo no-wildcard)
    spf_record = (
        ((active_checks_res or {}).get("email_dns") or {}).get("spf") or {}
    ).get("record")
    if not spf_record and isinstance(dns_posture, dict):
        spf_record = (dns_posture.get("spf") or {}).get("record")

    auth_surface_by_sub, phase_d_shadow_res, phase_e_ai_data_res, phase_e_sri_res = await asyncio.gather(
        scan_auth_surface_batch(
            non_wildcard_assets=non_wildcard_assets,
            spf_record=spf_record,
        ),
        scan_shadow_apis_and_debug_batch(
            non_wildcard_assets=non_wildcard_assets,
        ),
        scan_shadow_ai_and_data_batch(
            non_wildcard_assets=non_wildcard_assets,
        ),
        scan_supply_chain_sri_batch(
            non_wildcard_assets=non_wildcard_assets,
        ),
    )

    # Guardar resumen SSL y Auth Surface por activo no-wildcard en tenants/{tenant_id}/assets
    assets_col = tenant_ref.collection("assets")
    ssl_by_sub = (active_checks_res or {}).get("ssl_by_subdomain") or {}
    for sub, ssl_summary in ssl_by_sub.items():
        if ssl_summary.get("has_ssl"):
            asset_id = _make_asset_id(sub)
            assets_col.document(asset_id).set(
                {
                    "asset_id": asset_id,
                    "domain_id": domain_id,
                    "root_domain": fqdn,
                    "subdomain": sub,
                    "is_wildcard": False,
                    "ssl_certificate": ssl_summary,
                    "ssl_cert_type": ssl_summary.get("cert_type"),
                    "ssl_days_remaining": ssl_summary.get("days_remaining"),
                    "ssl_issuer": ssl_summary.get("issuer"),
                    "ssl_tls_version": ssl_summary.get("tls_version"),
                    "ssl_valid_until": ssl_summary.get("valid_until"),
                },
                merge=True,
            )

    for sub, auth_summary in (auth_surface_by_sub or {}).items():
        if not isinstance(auth_summary, dict) or auth_summary.get("status") == "SKIPPED_WILDCARD":
            continue
        asset_id = _make_asset_id(sub)
        assets_col.document(asset_id).set(
            {
                "asset_id": asset_id,
                "domain_id": domain_id,
                "root_domain": fqdn,
                "subdomain": sub,
                "is_wildcard": False,
                "auth_surface": auth_summary,
            },
            merge=True,
        )

    # Recopilar hallazgos crudos de Dangling IP + 5 módulos activos + Fase A Auth Surface
    all_raw_findings: List[Dict[str, Any]] = []
    for res in dangling_results:
        if not res.get("alert"):
            continue
        sub = res["subdomain"]
        for raw_finding in res.get("findings") or []:
            all_raw_findings.append({**raw_finding, "subdomain": sub})

    for raw_finding in (active_checks_res or {}).get("raw_findings") or []:
        all_raw_findings.append(raw_finding)

    for raw_finding in (phase_c_dangling_res or {}).get("raw_findings") or []:
        all_raw_findings.append(raw_finding)

    for raw_finding in (phase_d_shadow_res or {}).get("raw_findings") or []:
        all_raw_findings.append(raw_finding)

    for raw_finding in (phase_e_ai_data_res or {}).get("raw_findings") or []:
        all_raw_findings.append(raw_finding)

    for raw_finding in (phase_e_sri_res or {}).get("raw_findings") or []:
        all_raw_findings.append(raw_finding)

    # Construir contexto determinista por subdominio para SSVC (WAF/rate-limit/criticidad)
    asset_context_by_sub: Dict[str, Dict[str, Any]] = {}
    for asset in previous_assets:
        a_sub = (asset.get("subdomain") or "").strip().lower().rstrip(".")
        if a_sub:
            asset_context_by_sub[a_sub] = dict(asset)
    for sub, auth_summary in (auth_surface_by_sub or {}).items():
        if isinstance(auth_summary, dict) and auth_summary.get("status") != "SKIPPED_WILDCARD":
            ctx = asset_context_by_sub.setdefault(sub, {})
            ctx["auth_surface"] = auth_summary
            ctx["waf_cdn_detected"] = bool(auth_summary.get("waf_cdn_detected"))
            if auth_summary.get("waf_cdn_provider"):
                ctx["waf_cdn_provider"] = auth_summary.get("waf_cdn_provider")
            ctx["rate_limit_headers_present"] = bool(auth_summary.get("rate_limit_headers_present"))

    enriched_findings_batch: List[Dict[str, Any]] = []
    for raw_finding in all_raw_findings:
        f_sub = (raw_finding.get("subdomain") or raw_finding.get("target") or "").strip().lower().rstrip(".")
        enriched = build_deterministic_finding(
            raw_finding,
            tenant_ai_enabled=tenant_ai_enabled,
            compliance_profile=tenant_compliance_profile,
            asset_context=asset_context_by_sub.get(f_sub),
        )
        enriched["domain_id"] = domain_id
        enriched["root_domain"] = fqdn
        enriched_findings_batch.append(enriched)

    for auth_sub, auth_summary in (auth_surface_by_sub or {}).items():
        for enriched in evaluate_auth_surface_findings(
            auth_summary,
            compliance_profile=tenant_compliance_profile,
            tenant_ai_enabled=tenant_ai_enabled,
            asset_context=asset_context_by_sub.get(auth_sub),
        ):
            enriched["domain_id"] = domain_id
            enriched["root_domain"] = fqdn
            enriched_findings_batch.append(enriched)

    # Fase B: Deduplicación canónica SHA256 + Histéresis 2-de-2 + Auto-Cierre
    lifecycle_res = reconcile_findings_lifecycle(
        tenant_id=tenant_id,
        domain_id=domain_id,
        existing_findings=existing_findings,
        current_findings=enriched_findings_batch,
        now_utc=now_utc,
    )

    findings_col = tenant_ref.collection("findings")
    for doc in lifecycle_res["upserts"]:
        doc_id = str(doc.get("doc_id") or doc.get("finding_key") or doc.get("finding_id"))
        persisted = _sanitize_finding_for_firestore(doc, include_detected_ts=True)
        persisted["finding_id"] = doc_id
        persisted["domain_id"] = domain_id
        persisted["root_domain"] = fqdn
        findings_col.document(doc_id).set(persisted, merge=True)

    recorded_findings: List[Dict[str, Any]] = []
    for item in lifecycle_res["active_findings"]:
        recorded_findings.append(
            {
                "finding_id": item["finding_id"],
                "finding_key": item["finding_key"],
                "canonical_asset": item["canonical_asset"],
                "proof_key": item["proof_key"],
                "subdomain": item["subdomain"],
                "code": item["code"],
                "title": item["title"],
                "severity": item["severity"],
                "category": item["category"],
                "ctem_priority": item.get("ctem_priority"),
                "ssvc_decision": item.get("ssvc_decision"),
                "priority_layer": item.get("priority_layer"),
                "ssvc_vector": item.get("ssvc_vector"),
                "priority_reason": item.get("priority_reason"),
                "threat_intel_context": item.get("threat_intel_context"),
                "deterministic_summary": item["deterministic_summary"],
                "remediation_steps": item["remediation_steps"],
                "compliance_reference": item["compliance_reference"],
                "compliance_profile": item["compliance_profile"],
                "evidence": item.get("evidence") or {},
                "ai_generated": item["ai_generated"],
                "status": item["status"],
                "lifecycle_status": item["lifecycle_status"],
                "first_seen_at": item.get("first_seen_at"),
                "pending_since": item.get("pending_since"),
                "confirmed_at": item.get("confirmed_at"),
                "consecutive_clean_scans": item.get("consecutive_clean_scans", 0),
                "just_confirmed": bool(item.get("just_confirmed", False)),
                "notifiable": bool(item.get("notifiable", False)),
            }
        )

    # Construir snapshot actual con postura SSL y Auth Surface actualizada para Diff Engine
    previous_assets_for_diff: List[Dict[str, Any]] = list(previous_assets)
    current_assets_for_diff: List[Dict[str, Any]] = []
    seen_diff_subs: Set[str] = set()
    for asset in previous_assets:
        copy_asset = dict(asset)
        sub_norm = (copy_asset.get("subdomain") or "").strip().lower().rstrip(".")
        if sub_norm in ssl_by_sub and ssl_by_sub[sub_norm].get("has_ssl"):
            copy_asset["ssl_certificate"] = ssl_by_sub[sub_norm]
        elif sub_norm == fqdn and isinstance(ssl_posture, dict):
            copy_asset["ssl_certificate"] = ssl_posture
        if sub_norm in (auth_surface_by_sub or {}):
            copy_asset["auth_surface"] = auth_surface_by_sub[sub_norm]
        seen_diff_subs.add(sub_norm)
        current_assets_for_diff.append(copy_asset)

    if fqdn not in seen_diff_subs:
        previous_assets_for_diff.append(
            {
                "subdomain": fqdn,
                "dns_active": True,
                "is_wildcard": False,
            }
        )
        root_ssl = (
            ssl_by_sub[fqdn]
            if fqdn in ssl_by_sub and ssl_by_sub[fqdn].get("has_ssl")
            else (ssl_posture if isinstance(ssl_posture, dict) else {})
        )
        root_asset_entry: Dict[str, Any] = {
            "subdomain": fqdn,
            "dns_active": True,
            "is_wildcard": False,
            "ssl_certificate": root_ssl,
        }
        if fqdn in (auth_surface_by_sub or {}):
            root_asset_entry["auth_surface"] = auth_surface_by_sub[fqdn]
        current_assets_for_diff.append(root_asset_entry)

    perimeter_diff_events = compute_perimeter_diff(
        previous_assets=previous_assets_for_diff,
        current_assets=current_assets_for_diff,
        new_findings=recorded_findings,
    )
    all_diff_events = perimeter_diff_events + lifecycle_res["lifecycle_events"]
    persist_perimeter_diff_events(
        db=db,
        tenant_id=tenant_id,
        diff_events=all_diff_events,
        actor=actor,
        domain_id=domain_id,
    )

    domain_updates: Dict[str, Any] = {"last_active_scan_at": firestore.SERVER_TIMESTAMP}
    rdap_info = (active_checks_res or {}).get("rdap") or {}
    if rdap_info.get("available"):
        domain_updates["rdap_expiration_date"] = rdap_info.get("expiration_date")
        domain_updates["rdap_days_remaining"] = rdap_info.get("days_remaining")
    domain_ref.set(domain_updates, merge=True)

    log_audit_event(
        db=db,
        tenant_id=tenant_id,
        event_type="PERIMETER_DIFF",
        actor=actor,
        action="ACTIVE_READONLY_SCAN_COMPLETED",
        details={
            "domain_id": domain_id,
            "fqdn": fqdn,
            "ai_enabled": tenant_ai_enabled,
            "checked_targets_count": len(non_wildcard_targets),
            "skipped_wildcard_count": len(skipped_wildcards),
            "findings_count": len(recorded_findings),
            "pending_confirmation_count": len(lifecycle_res["newly_pending"]),
            "confirmed_count": len(lifecycle_res["newly_confirmed"]),
            "auto_resolved_count": len(lifecycle_res["auto_resolved"]),
            "diff_events_count": len(all_diff_events),
            "finding_codes": sorted(list({f["code"] for f in recorded_findings})),
        },
    )

    return {
        "mode": "ACTIVE_READONLY",
        "domain_id": domain_id,
        "fqdn": fqdn,
        "ai_enabled": tenant_ai_enabled,
        "compliance_profile": tenant_compliance_profile,
        "checked_targets_count": len(non_wildcard_targets),
        "skipped_wildcard_count": len(skipped_wildcards),
        "findings_count": len(recorded_findings),
        "pending_confirmation_count": len(lifecycle_res["newly_pending"]),
        "confirmed_count": len(lifecycle_res["newly_confirmed"]),
        "auto_resolved_count": len(lifecycle_res["auto_resolved"]),
        "discarded_transient_count": len(lifecycle_res["discarded_transient"]),
        "diff_events_count": len(all_diff_events),
        "diff_events": all_diff_events,
        "findings": recorded_findings,
        "dns_posture": dns_posture,
        "ssl_certificate": ssl_posture,
        "active_checks": {
            "email_dns": (active_checks_res or {}).get("email_dns") or {},
            "rdap": rdap_info,
            "ports": (active_checks_res or {}).get("ports") or {},
            "ssl_by_subdomain": ssl_by_sub,
            "http_headers_by_subdomain": (active_checks_res or {}).get("http_headers_by_subdomain") or {},
            "auth_surface_by_subdomain": auth_surface_by_sub,
            "dangling_dns_by_subdomain": (phase_c_dangling_res or {}).get("by_subdomain") or {},
            "shadow_apis_by_subdomain": (phase_d_shadow_res or {}).get("by_subdomain") or {},
            "shadow_ai_data_by_subdomain": (phase_e_ai_data_res or {}).get("by_subdomain") or {},
            "supply_chain_sri_by_subdomain": (phase_e_sri_res or {}).get("by_subdomain") or {},
        },
    }


# =====================================================================
# Fase B: Re-Verificación Focalizada de Hallazgos en PENDING_CONFIRMATION
# =====================================================================

async def _recheck_single_pending_finding(
    tenant_id: str,
    finding_doc: Dict[str, Any],
    domain_fqdn: str,
    tenant_root_domains: List[str],
    tenant_assets: List[Dict[str, Any]],
    compliance_profile: str,
    tenant_ai_enabled: bool,
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    """Re-evalúa únicamente el chequeo y activo específicos de un hallazgo en PENDING_CONFIRMATION."""
    code = str(finding_doc.get("code") or "").strip().upper()
    target_sub = str(finding_doc.get("subdomain") or domain_fqdn).strip().lower().rstrip(".")
    ev = finding_doc.get("evidence") if isinstance(finding_doc.get("evidence"), dict) else {}

    target_key = str(finding_doc.get("finding_key") or "").strip()
    if not target_key:
        target_key, _, _ = build_finding_key_from_dict(tenant_id, finding_doc)

    # Invariante #3: jamás enviar tráfico a un activo marcado Wildcard DNS
    for asset in tenant_assets:
        a_sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
        if a_sub == target_sub and asset.get("is_wildcard") is True:
            return False, None

    rechecked_enriched: List[Dict[str, Any]] = []

    if code in ("POSSIBLE_DANGLING_IP_TAKEOVER", "EXTERNAL_REDIRECT_TAKEOVER_RISK"):
        dangling_res = await asyncio.to_thread(check_dangling_ip, target_sub, tenant_root_domains, False)
        for rf in dangling_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    {**rf, "subdomain": target_sub},
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code == "DANGLING_NS":
        ns_res = await asyncio.to_thread(check_dangling_ns, target_sub, None, False)
        for rf in ns_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("DANGLING_CNAME_TAKEOVER", "DANGLING_CNAME_MITIGATED"):
        cname_res = await asyncio.to_thread(check_dangling_cname, target_sub, None, False)
        for rf in cname_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code == "DANGLING_MX":
        mx_res = await asyncio.to_thread(check_dangling_mx, target_sub, None, False)
        for rf in mx_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code == "CLOUD_IP_TAKEOVER":
        target_ips: List[str] = []
        ev_ip = str(ev.get("ip") or "").strip()
        if ev_ip:
            target_ips.append(ev_ip)
        for asset in tenant_assets:
            a_sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
            if a_sub == target_sub:
                for ip in asset.get("ips") or []:
                    clean_ip = str(ip or "").strip()
                    if clean_ip and clean_ip not in target_ips:
                        target_ips.append(clean_ip)
        cloud_res = await asyncio.to_thread(
            check_cloud_ip_takeover,
            target_sub,
            target_ips,
            tenant_root_domains,
            None,
            False,
        )
        for rf in cloud_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("CRITICAL_DB_PORT_EXPOSED", "SSH_PORT_EXPOSED"):
        target_ip = str(ev.get("ip") or "").strip()
        if not target_ip:
            for asset in tenant_assets:
                a_sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
                if a_sub == target_sub and asset.get("ips"):
                    target_ip = str(asset["ips"][0]).strip()
                    break
        if target_ip:
            ports_res = await asyncio.to_thread(check_critical_ports_exposed, {target_ip: [target_sub]})
            for rf in ports_res.get("findings") or []:
                rechecked_enriched.append(
                    build_deterministic_finding(
                        rf,
                        tenant_ai_enabled=tenant_ai_enabled,
                        compliance_profile=compliance_profile,
                    )
                )
    elif code in ("SSL_EXPIRED", "SSL_EXPIRING_CRITICAL", "SSL_EXPIRING_SOON", "SSL_DEPRECATED_TLS"):
        ssl_res = await asyncio.to_thread(inspect_asset_ssl_tls, target_sub)
        for rf in ssl_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in (
        "SPF_MISSING",
        "SPF_PERMISSIVE",
        "DMARC_MISSING",
        "DMARC_POLICY_NONE",
        "CAA_MISSING",
        "DNSSEC_DISABLED",
    ):
        dns_res = await asyncio.to_thread(check_email_dns_posture, domain_fqdn)
        for rf in dns_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("DOMAIN_EXPIRING_HIGH", "DOMAIN_EXPIRING_MEDIUM"):
        rdap_res = await asyncio.to_thread(check_domain_rdap_expiration, domain_fqdn)
        for rf in rdap_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("HTTP_SECURITY_HEADERS_MISSING", "HTTP_SERVER_BANNER_EXPOSED"):
        hdr_res = await asyncio.to_thread(check_http_security_headers, target_sub)
        for rf in hdr_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in (
        "AUTH_EXPOSED_OVER_HTTP",
        "HTTP_BASIC_AUTH_EXPOSED",
        "ORIGIN_IP_BYPASS_CONFIRMED",
        "AUTH_LOCAL_NO_WAF_OR_RATELIMIT",
        "AUTH_SURFACE_INVENTORY",
    ):
        tenant_ips: List[str] = []
        edge_ips: Set[str] = set()
        for asset in tenant_assets:
            if asset.get("is_wildcard") is True:
                continue
            a_sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
            for ip in asset.get("ips") or []:
                clean_ip = str(ip or "").strip()
                if not clean_ip:
                    continue
                if clean_ip not in tenant_ips:
                    tenant_ips.append(clean_ip)
                if a_sub == target_sub:
                    edge_ips.add(clean_ip)
        origin_ev_ip = str(ev.get("origin_ip") or "").strip()
        if origin_ev_ip and origin_ev_ip not in tenant_ips:
            tenant_ips.insert(0, origin_ev_ip)

        auth_res = await asyncio.to_thread(
            scan_auth_surface,
            target_sub,
            False,
            tenant_ips,
            None,
            None,
            edge_ips,
        )
        rechecked_enriched.extend(
            evaluate_auth_surface_findings(
                auth_res,
                compliance_profile=compliance_profile,
                tenant_ai_enabled=tenant_ai_enabled,
            )
        )
    elif code in (
        "ENV_FILE_EXPOSED",
        "GIT_HEAD_EXPOSED",
        "ACTUATOR_SENSITIVE_EXPOSED",
        "OPENAPI_SPEC_EXPOSED",
        "GRAPHQL_ENDPOINT_EXPOSED",
        "ACTUATOR_HEALTH_EXPOSED",
    ):
        allow_intro = bool(ev.get("introspection_checked") or ev.get("introspection_enabled"))
        debug_res = await asyncio.to_thread(
            scan_shadow_apis_and_debug,
            target_sub,
            False,
            allow_intro,
        )
        for rf in debug_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("SHADOW_AI_UNAUTH_EXPOSED", "DATA_SERVICE_UNAUTH_EXPOSED"):
        target_ips: List[str] = []
        ev_ip = str(ev.get("ip") or "").strip()
        if ev_ip:
            target_ips.append(ev_ip)
        asset_cname: Optional[str] = None
        asset_buckets: List[str] = []
        if ev.get("bucket_url"):
            asset_buckets.append(str(ev["bucket_url"]))
        for asset in tenant_assets:
            a_sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
            if a_sub == target_sub:
                asset_cname = asset.get("cname") or asset_cname
                for ip in asset.get("ips") or []:
                    clean_ip = str(ip or "").strip()
                    if clean_ip and clean_ip not in target_ips:
                        target_ips.append(clean_ip)
                for b_url in asset.get("bucket_urls") or []:
                    if str(b_url) not in asset_buckets:
                        asset_buckets.append(str(b_url))
        ai_data_res = await asyncio.to_thread(
            scan_shadow_ai_and_data,
            target_sub,
            target_ips,
            asset_cname,
            asset_buckets or None,
            False,
        )
        for rf in ai_data_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )
    elif code in ("DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING", "EXTERNAL_SCRIPT_MISSING_SRI"):
        sri_res = await asyncio.to_thread(scan_supply_chain_sri, target_sub, False)
        for rf in sri_res.get("findings") or []:
            rechecked_enriched.append(
                build_deterministic_finding(
                    rf,
                    tenant_ai_enabled=tenant_ai_enabled,
                    compliance_profile=compliance_profile,
                )
            )

    for candidate in rechecked_enriched:
        cand_key, _, _ = build_finding_key_from_dict(tenant_id, candidate)
        if cand_key == target_key:
            return True, candidate.get("evidence")

    return False, None


async def reverify_pending_findings(
    db: Any,
    tenant_id: Optional[str] = None,
    min_age_seconds: Optional[int] = None,
    force: bool = False,
    notify: bool = True,
    actor: str = "reverify-worker",
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Re-evalúa únicamente los hallazgos en PENDING_CONFIRMATION (Histéresis 2-de-2).

    - Si la segunda verificación confirma -> promueve a CONFIRMED, persiste audit_log
      y despacha alerta 'Cero Exposición'.
    - Si sale limpia -> descarta como DISCARDED_TRANSIENT sin notificar.
    """
    checked = 0
    confirmed = 0
    discarded = 0
    skipped_too_recent = 0
    skipped_unverified_domain = 0
    alerts_sent = 0
    errors: List[Dict[str, Any]] = []
    confirmed_details: List[Dict[str, Any]] = []

    if tenant_id:
        t_snap = db.collection("tenants").document(tenant_id).get()
        tenant_entries = [(tenant_id, t_snap.to_dict() or {})] if t_snap.exists else []
    else:
        tenant_entries = [
            (snap.id, snap.to_dict() or {})
            for snap in db.collection("tenants").stream()
        ]

    for tid, t_data in tenant_entries:
        t_status = str(t_data.get("status") or "ACTIVE").strip().upper()
        if t_status != "ACTIVE":
            continue

        tenant_ref = db.collection("tenants").document(tid)
        tenant_name = str(t_data.get("name") or tid)
        tenant_ai_enabled = is_ai_allowed(db, tid)
        tenant_compliance_profile = get_tenant_compliance_profile(db, tid)
        tenant_phone = str(t_data.get("alert_phone") or t_data.get("phone") or "").strip()

        # Cargar dominios y activos del tenant para validación DNS TXT y pool de contexto
        domains_by_id: Dict[str, Dict[str, Any]] = {}
        tenant_root_domains_set: Set[str] = set()
        forbidden_tokens: Set[str] = set()
        try:
            for d_snap in tenant_ref.collection("domains").stream():
                d_info = d_snap.to_dict() or {}
                domains_by_id[d_snap.id] = d_info
                d_fqdn = str(d_info.get("fqdn") or "").strip().lower().rstrip(".")
                if d_fqdn:
                    tenant_root_domains_set.add(d_fqdn)
                    forbidden_tokens.add(d_fqdn)
        except Exception as exc:
            errors.append({"tenant_id": tid, "stage": "list_domains", "error": str(exc)})
            continue

        tenant_root_domains = sorted(tenant_root_domains_set)
        tenant_assets: List[Dict[str, Any]] = []
        try:
            for a_snap in tenant_ref.collection("assets").stream():
                a_info = a_snap.to_dict() or {}
                tenant_assets.append(a_info)
        except Exception:
            pass

        # Seleccionar exclusivamente hallazgos en PENDING_CONFIRMATION
        findings_col = tenant_ref.collection("findings")
        pending_docs: List[Tuple[str, Dict[str, Any]]] = []
        try:
            for f_snap in findings_col.stream():
                f_data = f_snap.to_dict() or {}
                if str(f_data.get("lifecycle_status") or "").strip().upper() == LIFECYCLE_PENDING:
                    pending_docs.append((f_snap.id, f_data))
        except Exception as exc:
            errors.append({"tenant_id": tid, "stage": "list_findings", "error": str(exc)})
            continue

        confirmed_for_tenant: List[Dict[str, Any]] = []

        for doc_id, f_data in pending_docs:
            if not is_pending_ready_for_reverification(
                finding=f_data,
                now_utc=now_utc,
                min_age_seconds=min_age_seconds,
                force=force,
            ):
                skipped_too_recent += 1
                continue

            domain_id = str(f_data.get("domain_id") or "").strip()
            dom_info = domains_by_id.get(domain_id)
            if not dom_info:
                # Fallback por root_domain si faltara domain_id
                f_root = str(f_data.get("root_domain") or "").strip().lower().rstrip(".")
                for candidate_id, candidate_dom in domains_by_id.items():
                    if str(candidate_dom.get("fqdn") or "").strip().lower().rstrip(".") == f_root:
                        domain_id = candidate_id
                        dom_info = candidate_dom
                        break

            # Compuerta de autorización (Invariante #3):
            # - Hallazgos 100% pasivos (DNS público / RDAP) pueden re-verificarse incluso en PENDING.
            # - Hallazgos activos exigen dominio autorizado vía DNS_TXT o CONTRACT_SIGNED.
            finding_code_upper = str(f_data.get("code") or "").strip().upper()
            if not dom_info:
                skipped_unverified_domain += 1
                continue
            if finding_code_upper not in PASSIVE_FINDING_CODES:
                is_gate_ok, _gate_reason = evaluate_active_scan_gate(dom_info, recheck_dns_txt=True)
                if not is_gate_ok:
                    skipped_unverified_domain += 1
                    continue

            domain_fqdn = str(dom_info.get("fqdn") or f_data.get("root_domain") or "").strip().lower().rstrip(".")
            if f_data.get("subdomain"):
                forbidden_tokens.add(str(f_data["subdomain"]))
            if f_data.get("code"):
                forbidden_tokens.add(str(f_data["code"]))

            try:
                is_still_present, fresh_evidence = await _recheck_single_pending_finding(
                    tenant_id=tid,
                    finding_doc=f_data,
                    domain_fqdn=domain_fqdn,
                    tenant_root_domains=tenant_root_domains,
                    tenant_assets=tenant_assets,
                    compliance_profile=tenant_compliance_profile,
                    tenant_ai_enabled=tenant_ai_enabled,
                )
            except Exception as exc:
                errors.append(
                    {
                        "tenant_id": tid,
                        "finding_id": doc_id,
                        "stage": "reverify_check",
                        "error": str(exc),
                    }
                )
                continue

            checked += 1
            transition = apply_reverification_outcome(
                pending_finding=f_data,
                confirmed_in_recheck=is_still_present,
                updated_evidence=fresh_evidence,
                now_utc=now_utc,
            )

            updated_doc = _sanitize_finding_for_firestore(
                transition["updated_finding"],
                include_detected_ts=False,
            )
            updated_doc["finding_id"] = doc_id
            findings_col.document(doc_id).set(updated_doc, merge=True)

            persist_perimeter_diff_events(
                db=db,
                tenant_id=tid,
                diff_events=[transition["audit_event"]],
                actor=actor,
                domain_id=domain_id or None,
            )

            if transition["outcome"] == LIFECYCLE_CONFIRMED:
                confirmed += 1
                confirmed_for_tenant.append(updated_doc)
                confirmed_details.append(
                    {
                        "tenant_id": tid,
                        "finding_id": doc_id,
                        "finding_key": updated_doc.get("finding_key"),
                        "code": updated_doc.get("code"),
                        "severity": updated_doc.get("severity"),
                    }
                )
            elif transition["outcome"] == LIFECYCLE_DISCARDED_TRANSIENT:
                discarded += 1

        # Notificación "Cero Exposición" consolidada (1 por corrida) para hallazgos promovidos a CONFIRMED
        if notify and confirmed_for_tenant:
            highest_sev = _pick_highest_severity(
                [str(item.get("severity") or "HIGH") for item in confirmed_for_tenant]
            )
            resolved_emails = resolve_tenant_alert_emails(
                db=db,
                tenant_id=tid,
                tenant_data=t_data,
            )
            recipients = {
                "phone": tenant_phone,
                "email": resolved_emails[0] if resolved_emails else "",
                "emails": resolved_emails,
            }
            forbidden_domains = sorted(
                set(load_tenant_forbidden_domains(db=db, tenant_id=tid))
                | tenant_root_domains_set
                | forbidden_tokens
            )
            try:
                alert_res = await send_zero_exposure_alert(
                    tenant_name=tenant_name,
                    severity=highest_sev,
                    changes_count=len(confirmed_for_tenant),
                    recipients=recipients,
                    forbidden_tokens=sorted(forbidden_tokens),
                    forbidden_domains=forbidden_domains,
                    confirmed_findings_count=len(confirmed_for_tenant),
                    perimeter_changes_count=len(confirmed_for_tenant),
                )
                record_alert_email_audit(
                    db=db,
                    tenant_id=tid,
                    alert_result=alert_res,
                    actor=actor,
                )
                if alert_res.get("dispatched"):
                    alerts_sent += 1
            except Exception as exc:
                errors.append(
                    {
                        "tenant_id": tid,
                        "stage": "zero_exposure_alert",
                        "error": str(exc),
                    }
                )

    return {
        "status": "ok",
        "checked": checked,
        "confirmed": confirmed,
        "discarded": discarded,
        "skipped_too_recent": skipped_too_recent,
        "skipped_unverified_domain": skipped_unverified_domain,
        "alerts_sent": alerts_sent,
        "confirmed_findings": confirmed_details,
        "errors": errors,
    }
