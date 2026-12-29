# services/domain_cleanup.py
"""Borrado en cascada por batch de activos/hallazgos de un dominio y limpieza de datos huérfanos.

Invariantes:
- Aislamiento estricto multi-tenant bajo tenants/{tenant_id}/...
- Nunca modifica ni elimina tenants/{tenant_id}/audit_logs (historial inmutable).
- 100% determinista (Cero IA).
"""
from typing import Any, Dict, List, Optional, Tuple

from services.dns_verifier import normalize_and_validate_fqdn

FIRESTORE_BATCH_CHUNK_SIZE = 400


def _normalize_host_candidate(raw_value: Any) -> str:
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


def value_matches_domain(
    raw_value: Any,
    fqdn: str,
    domain_id: Optional[str] = None,
) -> bool:
    """Verifica coincidencia estricta contra raíz, slug o subdominio válido (*.<fqdn>)."""
    clean_fqdn = _normalize_host_candidate(fqdn)
    clean_dom_id = str(domain_id or "").strip().lower()
    if not clean_fqdn and not clean_dom_id:
        return False

    candidate = _normalize_host_candidate(raw_value)
    if not candidate:
        return False

    if clean_dom_id and candidate == clean_dom_id:
        return True
    if not clean_fqdn:
        return False

    slug = clean_fqdn.replace(".", "_")
    return (
        candidate == clean_fqdn
        or candidate == slug
        or candidate.endswith(f".{clean_fqdn}")
    )


def doc_matches_domain(
    doc_data: Dict[str, Any],
    fqdn: str,
    domain_id: Optional[str] = None,
) -> bool:
    """Determina si un documento de assets o findings pertenece al dominio raíz o a sus subdominios."""
    if not isinstance(doc_data, dict):
        return False

    candidates = (
        doc_data.get("domain_id"),
        doc_data.get("root_domain"),
        doc_data.get("domain"),
        doc_data.get("fqdn"),
        doc_data.get("subdomain"),
        doc_data.get("asset"),
        doc_data.get("canonical_asset"),
        doc_data.get("target"),
    )
    return any(value_matches_domain(val, fqdn=fqdn, domain_id=domain_id) for val in candidates)


def _delete_doc_refs_in_batches(
    db: Any,
    doc_refs: List[Any],
    chunk_size: int = FIRESTORE_BATCH_CHUNK_SIZE,
) -> int:
    """Elimina referencias de Firestore en batches (<= 400 ops/commit) con fallback seguro para mocks."""
    if not doc_refs:
        return 0

    use_batch = callable(getattr(db, "batch", None))
    deleted = 0

    if use_batch:
        for start in range(0, len(doc_refs), chunk_size):
            chunk = doc_refs[start : start + chunk_size]
            batch = db.batch()
            for ref in chunk:
                batch.delete(ref)
            batch.commit()
            deleted += len(chunk)
        return deleted

    for ref in doc_refs:
        ref.delete()
        deleted += 1
    return deleted


def cascade_delete_domain_data(
    db: Any,
    tenant_id: str,
    domain_id: str,
    fqdn: str,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Elimina en cascada (en batches) assets y findings de un dominio y sus subdominios sin tocar audit_logs."""
    clean_tenant_id = str(tenant_id or "").strip()
    clean_domain_id = str(domain_id or "").strip()
    clean_fqdn = _normalize_host_candidate(fqdn)
    if not clean_tenant_id:
        raise ValueError("TENANT_ID_REQUIRED")
    if not clean_fqdn and not clean_domain_id:
        raise ValueError("DOMAIN_REQUIRED")

    tenant_ref = db.collection("tenants").document(clean_tenant_id)
    assets_col = tenant_ref.collection("assets")
    findings_col = tenant_ref.collection("findings")

    asset_refs: List[Any] = []
    asset_ids: List[str] = []
    for snap in assets_col.stream():
        data = snap.to_dict() or {}
        if doc_matches_domain(data, fqdn=clean_fqdn, domain_id=clean_domain_id):
            asset_ids.append(snap.id)
            asset_refs.append(assets_col.document(snap.id))

    finding_refs: List[Any] = []
    finding_ids: List[str] = []
    for snap in findings_col.stream():
        data = snap.to_dict() or {}
        if doc_matches_domain(data, fqdn=clean_fqdn, domain_id=clean_domain_id):
            finding_ids.append(snap.id)
            finding_refs.append(findings_col.document(snap.id))

    if not dry_run:
        _delete_doc_refs_in_batches(db, asset_refs + finding_refs)

    return {
        "tenant_id": clean_tenant_id,
        "domain_id": clean_domain_id,
        "fqdn": clean_fqdn,
        "dry_run": bool(dry_run),
        "deleted_assets_count": len(asset_ids),
        "deleted_findings_count": len(finding_ids),
        "deleted_asset_ids": asset_ids,
        "deleted_finding_ids": finding_ids,
        "audit_logs_touched": False,
    }


def cleanup_orphaned_domain_data(
    db: Any,
    tenant_id: str,
    target_domain: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Purga activos y hallazgos huérfanos en tenants/{tenant_id} sin tocar audit_logs.

    - Si target_domain está definido: purga únicamente los documentos asociados a ese dominio y sus subdominios.
    - Si target_domain es None: detecta automáticamente todos los documentos en assets/findings cuyo dominio
      raíz ya no existe en tenants/{tenant_id}/domains.
    """
    clean_tenant_id = str(tenant_id or "").strip()
    if not clean_tenant_id:
        raise ValueError("TENANT_ID_REQUIRED")

    if target_domain is not None and str(target_domain).strip():
        clean_fqdn = normalize_and_validate_fqdn(str(target_domain))
        res = cascade_delete_domain_data(
            db=db,
            tenant_id=clean_tenant_id,
            domain_id=clean_fqdn.replace(".", "_"),
            fqdn=clean_fqdn,
            dry_run=dry_run,
        )
        res["mode"] = "TARGET_DOMAIN"
        return res

    tenant_ref = db.collection("tenants").document(clean_tenant_id)
    active_domains: List[Tuple[str, str]] = []
    for d_snap in tenant_ref.collection("domains").stream():
        d_data = d_snap.to_dict() or {}
        d_fqdn = _normalize_host_candidate(d_data.get("fqdn") or "")
        active_domains.append((d_snap.id, d_fqdn))

    def _belongs_to_any_active_domain(doc_data: Dict[str, Any]) -> bool:
        return any(
            doc_matches_domain(doc_data, fqdn=active_fqdn, domain_id=active_id)
            for active_id, active_fqdn in active_domains
        )

    assets_col = tenant_ref.collection("assets")
    findings_col = tenant_ref.collection("findings")

    orphan_asset_refs: List[Any] = []
    orphan_asset_ids: List[str] = []
    for snap in assets_col.stream():
        data = snap.to_dict() or {}
        if not _belongs_to_any_active_domain(data):
            orphan_asset_ids.append(snap.id)
            orphan_asset_refs.append(assets_col.document(snap.id))

    orphan_finding_refs: List[Any] = []
    orphan_finding_ids: List[str] = []
    for snap in findings_col.stream():
        data = snap.to_dict() or {}
        if not _belongs_to_any_active_domain(data):
            orphan_finding_ids.append(snap.id)
            orphan_finding_refs.append(findings_col.document(snap.id))

    if not dry_run:
        _delete_doc_refs_in_batches(db, orphan_asset_refs + orphan_finding_refs)

    return {
        "tenant_id": clean_tenant_id,
        "mode": "AUTO_ORPHANS",
        "active_domains": [fqdn or dom_id for dom_id, fqdn in active_domains],
        "dry_run": bool(dry_run),
        "deleted_assets_count": len(orphan_asset_ids),
        "deleted_findings_count": len(orphan_finding_ids),
        "deleted_asset_ids": orphan_asset_ids,
        "deleted_finding_ids": orphan_finding_ids,
        "audit_logs_touched": False,
    }
