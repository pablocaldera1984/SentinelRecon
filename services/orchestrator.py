# services/orchestrator.py
"""Orquestador que separa estrictamente el modo Pasivo OSINT del modo Activo de Solo Lectura."""
import asyncio
import re
from typing import Any, Dict, List, Set

from firebase_admin import firestore

from modules.auth_surface_scanner import scan_auth_surface_batch
from modules.dangling_ip_checker import check_dangling_ip
from modules.dns_scanner import scan_dns_email
from modules.passive_subdomain_scanner import run_deep_passive_enumeration
from modules.web_scanner import get_ssl_certificate_info
from services.active_checks import run_active_checks_suite
from services.audit_logger import log_audit_event
from services.deterministic_engine import (
    build_deterministic_finding,
    evaluate_auth_surface_findings,
    get_tenant_compliance_profile,
    is_ai_allowed,
)
from services.diff_engine import compute_perimeter_diff, persist_perimeter_diff_events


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


async def run_passive_scan(
    db: Any,
    tenant_id: str,
    domain_id: str,
    actor: str = "system",
) -> Dict[str, Any]:
    """Ejecuta enumeración 100% pasiva, persiste activos y registra diff de perímetro."""
    tenant_ref = db.collection("tenants").document(tenant_id)
    domain_ref = tenant_ref.collection("domains").document(domain_id)
    domain_snap = domain_ref.get()
    if not domain_snap.exists:
        raise LookupError("DOMAIN_NOT_FOUND")

    domain_data = domain_snap.to_dict() or {}
    fqdn = (domain_data.get("fqdn") or "").strip().lower().rstrip(".")
    if not fqdn:
        raise ValueError("DOMAIN_MISSING_FQDN")

    previous_assets = _load_domain_assets(tenant_ref, domain_id, fqdn)
    passive_result = await run_deep_passive_enumeration(fqdn)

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

        asset_id = _make_asset_id(sub)
        asset_doc = {
            "asset_id": asset_id,
            "domain_id": domain_id,
            "root_domain": fqdn,
            "subdomain": sub,
            "dns_active": bool(rec.get("dns_active", False)),
            "ips": rec.get("ips") or [],
            "cname": rec.get("cname"),
            "sources": rec.get("sources") or [],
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
            }
        )

    diff_events = compute_perimeter_diff(
        previous_assets=previous_assets,
        current_assets=current_assets_for_diff,
        new_findings=[],
    )
    persist_perimeter_diff_events(
        db=db,
        tenant_id=tenant_id,
        diff_events=diff_events,
        actor=actor,
        domain_id=domain_id,
    )

    domain_ref.set({"last_passive_scan_at": firestore.SERVER_TIMESTAMP}, merge=True)

    log_audit_event(
        db=db,
        tenant_id=tenant_id,
        event_type="PERIMETER_DIFF",
        actor=actor,
        action="PASSIVE_SCAN_COMPLETED",
        details={
            "domain_id": domain_id,
            "fqdn": fqdn,
            "assets_discovered": len(saved_assets),
            "wildcard_assets": wildcard_count,
            "diff_events_count": len(diff_events),
            "wildcard_dns_detected": wc_map,
        },
    )

    return {
        "mode": "PASSIVE",
        "domain_id": domain_id,
        "fqdn": fqdn,
        "totals": passive_result.get("totals") or {},
        "wildcard_dns_detected": wc_map,
        "assets_saved": len(saved_assets),
        "wildcard_assets_count": wildcard_count,
        "diff_events_count": len(diff_events),
        "diff_events": diff_events,
        "assets": saved_assets,
    }


async def run_active_readonly_scan(
    db: Any,
    tenant_id: str,
    domain_id: str,
    actor: str = "system",
) -> Dict[str, Any]:
    """Ejecuta chequeos activos de solo lectura únicamente sobre dominios VERIFIED y activos no-wildcard."""
    tenant_ref = db.collection("tenants").document(tenant_id)
    domain_ref = tenant_ref.collection("domains").document(domain_id)
    domain_snap = domain_ref.get()
    if not domain_snap.exists:
        raise LookupError("DOMAIN_NOT_FOUND")

    domain_data = domain_snap.to_dict() or {}

    # Bloqueo estricto de propiedad verificada
    if (
        domain_data.get("verification_status") != "VERIFIED"
        or domain_data.get("active_scan_enabled") is not True
    ):
        raise PermissionError("DOMAIN_NOT_VERIFIED_FOR_ACTIVE_SCAN")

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

    dns_posture, ssl_posture, dangling_results, active_checks_res = await asyncio.gather(
        scan_dns_email(fqdn),
        asyncio.to_thread(get_ssl_certificate_info, fqdn),
        asyncio.gather(*[_run_dangling_check(sub) for sub in non_wildcard_targets]),
        run_active_checks_suite(fqdn=fqdn, non_wildcard_assets=non_wildcard_assets),
    )

    # Fase A: Superficie de Autenticación, WAF/Rate-Limit y Origin IP Bypass (solo no-wildcard)
    spf_record = (
        ((active_checks_res or {}).get("email_dns") or {}).get("spf") or {}
    ).get("record")
    if not spf_record and isinstance(dns_posture, dict):
        spf_record = (dns_posture.get("spf") or {}).get("record")

    auth_surface_by_sub = await scan_auth_surface_batch(
        non_wildcard_assets=non_wildcard_assets,
        spf_record=spf_record,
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

    enriched_findings_batch: List[Dict[str, Any]] = [
        build_deterministic_finding(
            raw_finding,
            tenant_ai_enabled=tenant_ai_enabled,
            compliance_profile=tenant_compliance_profile,
        )
        for raw_finding in all_raw_findings
    ]

    for auth_summary in (auth_surface_by_sub or {}).values():
        enriched_findings_batch.extend(
            evaluate_auth_surface_findings(
                auth_summary,
                compliance_profile=tenant_compliance_profile,
                tenant_ai_enabled=tenant_ai_enabled,
            )
        )

    findings_col = tenant_ref.collection("findings")
    recorded_findings: List[Dict[str, Any]] = []
    seen_finding_ids: Set[str] = set()

    for enriched in enriched_findings_batch:
        sub = enriched["subdomain"]
        code = enriched["code"]
        asset_id = _make_asset_id(sub)

        # Incluir IP/puerto en ID si corresponde a hallazgo de puerto expuesto para evitar colisiones
        port_suffix = ""
        ev = enriched.get("evidence") or {}
        if ev.get("ip") and ev.get("port"):
            clean_ip_slug = _make_asset_id(str(ev["ip"]))
            port_suffix = f"__{clean_ip_slug}_{ev['port']}"

        finding_id = f"{domain_id}__{asset_id}__{code.lower()}{port_suffix}"
        if finding_id in seen_finding_ids:
            continue
        seen_finding_ids.add(finding_id)

        finding_doc = {
            "finding_id": finding_id,
            "domain_id": domain_id,
            "root_domain": fqdn,
            "subdomain": sub,
            "code": code,
            "title": enriched["title"],
            "severity": enriched["severity"],
            "category": enriched["category"],
            "deterministic_summary": enriched["deterministic_summary"],
            "summary": enriched["summary"],
            "remediation_steps": enriched["remediation_steps"],
            "compliance_reference": enriched["compliance_reference"],
            "compliance_profile": enriched["compliance_profile"],
            "evidence": ev,
            "ai_generated": enriched["ai_generated"],
            "status": "OPEN",
            "detected_at": firestore.SERVER_TIMESTAMP,
        }
        findings_col.document(finding_id).set(finding_doc, merge=True)
        recorded_findings.append(
            {
                "finding_id": finding_id,
                "subdomain": sub,
                "code": code,
                "title": enriched["title"],
                "severity": enriched["severity"],
                "category": enriched["category"],
                "deterministic_summary": enriched["deterministic_summary"],
                "remediation_steps": enriched["remediation_steps"],
                "compliance_reference": enriched["compliance_reference"],
                "compliance_profile": enriched["compliance_profile"],
                "evidence": ev,
                "ai_generated": enriched["ai_generated"],
            }
        )

    # Construir snapshot actual con postura SSL y Auth Surface actualizada para Diff Engine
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

    diff_events = compute_perimeter_diff(
        previous_assets=previous_assets,
        current_assets=current_assets_for_diff,
        new_findings=recorded_findings,
    )
    persist_perimeter_diff_events(
        db=db,
        tenant_id=tenant_id,
        diff_events=diff_events,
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
            "diff_events_count": len(diff_events),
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
        "diff_events_count": len(diff_events),
        "diff_events": diff_events,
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
        },
    }
