# services/orchestrator.py
"""Orquestador que separa estrictamente el modo Pasivo OSINT del modo Activo de Solo Lectura."""
import asyncio
import re
from typing import Any, Dict, List, Set

from firebase_admin import firestore

from modules.dangling_ip_checker import check_dangling_ip
from modules.dns_scanner import scan_dns_email
from modules.passive_subdomain_scanner import run_deep_passive_enumeration
from modules.web_scanner import get_ssl_certificate_info
from services.audit_logger import log_audit_event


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


async def run_passive_scan(
    db: Any,
    tenant_id: str,
    domain_id: str,
    actor: str = "system",
) -> Dict[str, Any]:
    """Ejecuta enumeración 100% pasiva y persiste activos en tenants/{tenant_id}/assets."""
    domain_ref = db.collection("tenants").document(tenant_id).collection("domains").document(domain_id)
    domain_snap = domain_ref.get()
    if not domain_snap.exists:
        raise LookupError("DOMAIN_NOT_FOUND")

    domain_data = domain_snap.to_dict() or {}
    fqdn = (domain_data.get("fqdn") or "").strip().lower().rstrip(".")
    if not fqdn:
        raise ValueError("DOMAIN_MISSING_FQDN")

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

    assets_col = db.collection("tenants").document(tenant_id).collection("assets")
    saved_assets: List[Dict[str, Any]] = []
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
        saved_assets.append(
            {
                "asset_id": asset_id,
                "subdomain": sub,
                "dns_active": asset_doc["dns_active"],
                "is_wildcard": is_wc,
            }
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
    non_wildcard_targets: List[str] = []
    skipped_wildcards: List[str] = []
    try:
        for a_snap in tenant_ref.collection("assets").stream():
            a_info = a_snap.to_dict() or {}
            if a_info.get("domain_id") != domain_id and a_info.get("root_domain") != fqdn:
                continue
            sub = (a_info.get("subdomain") or "").strip().lower().rstrip(".")
            if not sub:
                continue
            if a_info.get("is_wildcard") is True:
                skipped_wildcards.append(sub)
                continue
            if a_info.get("dns_active", True) and sub not in non_wildcard_targets:
                non_wildcard_targets.append(sub)
    except Exception:
        pass

    if fqdn not in non_wildcard_targets:
        non_wildcard_targets.insert(0, fqdn)

    # Chequeos existentes de solo lectura (DNS/Email + SSL) + Dangling IP sobre activos no-wildcard
    sem = asyncio.Semaphore(10)

    async def _run_dangling_check(sub: str) -> Dict[str, Any]:
        async with sem:
            return await asyncio.to_thread(
                check_dangling_ip,
                sub,
                tenant_root_domains,
                False,
            )

    dns_posture, ssl_posture, dangling_results = await asyncio.gather(
        scan_dns_email(fqdn),
        asyncio.to_thread(get_ssl_certificate_info, fqdn),
        asyncio.gather(*[_run_dangling_check(sub) for sub in non_wildcard_targets]),
    )

    findings_col = tenant_ref.collection("findings")
    recorded_findings: List[Dict[str, Any]] = []

    for res in dangling_results:
        if not res.get("alert"):
            continue
        sub = res["subdomain"]
        asset_id = _make_asset_id(sub)
        for finding in res.get("findings") or []:
            code = finding["code"]
            finding_id = f"{domain_id}__{asset_id}__{code.lower()}"
            finding_doc = {
                "finding_id": finding_id,
                "domain_id": domain_id,
                "root_domain": fqdn,
                "subdomain": sub,
                "code": code,
                "severity": finding["severity"],
                "summary": finding.get("summary", ""),
                "evidence": finding.get("evidence") or {},
                "status": "OPEN",
                "detected_at": firestore.SERVER_TIMESTAMP,
            }
            findings_col.document(finding_id).set(finding_doc, merge=True)
            recorded_findings.append(
                {
                    "finding_id": finding_id,
                    "subdomain": sub,
                    "code": code,
                    "severity": finding["severity"],
                    "summary": finding.get("summary", ""),
                    "evidence": finding.get("evidence") or {},
                }
            )

    domain_ref.set({"last_active_scan_at": firestore.SERVER_TIMESTAMP}, merge=True)

    log_audit_event(
        db=db,
        tenant_id=tenant_id,
        event_type="PERIMETER_DIFF",
        actor=actor,
        action="ACTIVE_READONLY_SCAN_COMPLETED",
        details={
            "domain_id": domain_id,
            "fqdn": fqdn,
            "checked_targets_count": len(non_wildcard_targets),
            "skipped_wildcard_count": len(skipped_wildcards),
            "findings_count": len(recorded_findings),
            "finding_codes": sorted(list({f["code"] for f in recorded_findings})),
        },
    )

    return {
        "mode": "ACTIVE_READONLY",
        "domain_id": domain_id,
        "fqdn": fqdn,
        "checked_targets_count": len(non_wildcard_targets),
        "skipped_wildcard_count": len(skipped_wildcards),
        "findings_count": len(recorded_findings),
        "findings": recorded_findings,
        "dns_posture": dns_posture,
        "ssl_certificate": ssl_posture,
    }
