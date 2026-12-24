# services/domain_verification.py
"""Lógica compartida de verificación de dominios (DNS TXT y Contrato Superadmin) y compuerta de escaneo activo."""
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from firebase_admin import firestore

from services.audit_logger import log_audit_event
from services.dns_verifier import (
    check_domain_txt_status,
    generate_verification_token,
    normalize_and_validate_fqdn,
)

VERIFICATION_METHOD_DNS_TXT = "DNS_TXT"
VERIFICATION_METHOD_CONTRACT = "CONTRACT_SIGNED"

CONTRACT_REF_MIN_LEN = 3
CONTRACT_REF_MAX_LEN = 120


def normalize_contract_ref(raw_contract_ref: Any) -> str:
    """Valida que contract_ref sea una cadena no vacía, acotada y libre de caracteres de control."""
    if not isinstance(raw_contract_ref, str):
        raise ValueError("CONTRACT_REF_REQUIRED")

    cleaned = raw_contract_ref.strip()
    if not cleaned:
        raise ValueError("CONTRACT_REF_REQUIRED")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("INVALID_CONTRACT_REF")

    if len(cleaned) < CONTRACT_REF_MIN_LEN or len(cleaned) > CONTRACT_REF_MAX_LEN:
        raise ValueError("INVALID_CONTRACT_REF")

    return cleaned


def is_domain_marked_verified(domain_data: Dict[str, Any]) -> bool:
    """Comprueba de forma retrocompatible si el documento de dominio está marcado como VERIFIED."""
    if not isinstance(domain_data, dict):
        return False
    v_status = str(domain_data.get("verification_status") or "").strip().upper()
    s_status = str(domain_data.get("status") or "").strip().upper()
    return v_status == "VERIFIED" or s_status == "VERIFIED"


def resolve_verification_method(domain_data: Dict[str, Any]) -> Optional[str]:
    """Devuelve 'CONTRACT_SIGNED', 'DNS_TXT' o None (infiriendo 'DNS_TXT' en docs legacy VERIFIED)."""
    if not isinstance(domain_data, dict):
        return None
    raw_method = str(domain_data.get("verification_method") or "").strip().upper()
    if raw_method in (VERIFICATION_METHOD_DNS_TXT, VERIFICATION_METHOD_CONTRACT):
        return raw_method
    if is_domain_marked_verified(domain_data):
        return VERIFICATION_METHOD_DNS_TXT
    return None


def evaluate_active_scan_gate(
    domain_data: Dict[str, Any],
    recheck_dns_txt: bool = True,
) -> Tuple[bool, str]:
    """Compuerta unificada previa a cualquier escaneo activo de solo lectura.

    Reglas:
    - Requiere status/verification_status == 'VERIFIED' y active_scan_enabled is True.
    - Si verification_method == 'CONTRACT_SIGNED': valida contract_ref no vacío y NO exige DNS TXT.
    - Si verification_method == 'DNS_TXT' (o legacy): re-valida el registro DNS TXT en vivo.
      Si DNS responde autoritativamente que el TXT fue eliminado/alterado ('REVOKED'), bloquea el escaneo;
      si el resolver es inaccesible ('UNREACHABLE'), preserva el estado verificado (fail-safe).
    """
    if not is_domain_marked_verified(domain_data) or domain_data.get("active_scan_enabled") is not True:
        return False, "DOMAIN_NOT_VERIFIED_FOR_ACTIVE_SCAN"

    method = resolve_verification_method(domain_data) or VERIFICATION_METHOD_DNS_TXT

    if method == VERIFICATION_METHOD_CONTRACT:
        contract_ref = str(domain_data.get("contract_ref") or "").strip()
        if not contract_ref:
            return False, "CONTRACT_REF_MISSING"
        return True, VERIFICATION_METHOD_CONTRACT

    if method == VERIFICATION_METHOD_DNS_TXT:
        if recheck_dns_txt:
            fqdn = str(domain_data.get("fqdn") or "").strip().lower().rstrip(".")
            expected_token = str(domain_data.get("verification_token") or "").strip()
            if fqdn and expected_token:
                txt_status = check_domain_txt_status(fqdn, expected_token)
                if txt_status == "REVOKED":
                    return False, "DNS_TXT_VERIFICATION_REVOKED"
        return True, VERIFICATION_METHOD_DNS_TXT

    return False, "UNSUPPORTED_VERIFICATION_METHOD"


def verify_domain_by_contract(
    db: Any,
    tenant_id: str,
    domain_id: str,
    contract_ref: str,
    verified_by: str,
    verified_by_uid: Optional[str] = None,
    create_if_missing_fqdn: Optional[str] = None,
) -> Dict[str, Any]:
    """Aprueba un dominio mediante autorización contractual firmada (uso exclusivo Superadmin).

    Escribe status/verification_status='VERIFIED', verification_method='CONTRACT_SIGNED',
    contract_ref, verified_by y verified_at (UTC), y registra el evento inmutable
    DOMAIN_VERIFIED_BY_CONTRACT en tenants/{tenant_id}/audit_logs.
    """
    clean_tenant_id = str(tenant_id or "").strip()
    clean_domain_id = str(domain_id or "").strip()
    if not clean_tenant_id:
        raise ValueError("TENANT_ID_REQUIRED")
    if not clean_domain_id:
        raise ValueError("DOMAIN_ID_REQUIRED")

    clean_contract_ref = normalize_contract_ref(contract_ref)
    clean_actor = str(verified_by or "").strip() or "superadmin@global365"
    clean_uid = str(verified_by_uid).strip() if verified_by_uid else None

    tenant_ref = db.collection("tenants").document(clean_tenant_id)
    doc_ref = tenant_ref.collection("domains").document(clean_domain_id)
    snap = doc_ref.get()

    now_utc = datetime.now(timezone.utc)
    if not snap.exists:
        if not create_if_missing_fqdn:
            raise LookupError("DOMAIN_NOT_FOUND")
        fqdn = normalize_and_validate_fqdn(create_if_missing_fqdn)
        new_doc = {
            "domain_id": clean_domain_id,
            "fqdn": fqdn,
            "verification_token": generate_verification_token(),
            "status": "VERIFIED",
            "verification_status": "VERIFIED",
            "active_scan_enabled": True,
            "verification_method": VERIFICATION_METHOD_CONTRACT,
            "contract_ref": clean_contract_ref,
            "verified_by": clean_actor,
            "verified_by_uid": clean_uid,
            "verified_at": now_utc,
            "created_by": clean_actor,
            "created_at": firestore.SERVER_TIMESTAMP,
        }
        doc_ref.set(new_doc)
    else:
        existing_data = snap.to_dict() or {}
        fqdn = str(existing_data.get("fqdn") or "").strip().lower().rstrip(".")
        if not fqdn and create_if_missing_fqdn:
            fqdn = normalize_and_validate_fqdn(create_if_missing_fqdn)
        updates = {
            "status": "VERIFIED",
            "verification_status": "VERIFIED",
            "active_scan_enabled": True,
            "verification_method": VERIFICATION_METHOD_CONTRACT,
            "contract_ref": clean_contract_ref,
            "verified_by": clean_actor,
            "verified_by_uid": clean_uid,
            "verified_at": now_utc,
        }
        doc_ref.set(updates, merge=True)

    log_audit_event(
        db=db,
        tenant_id=clean_tenant_id,
        event_type="PORTAL_ACTION",
        actor=clean_actor,
        action="DOMAIN_VERIFIED_BY_CONTRACT",
        details={
            "domain_id": clean_domain_id,
            "fqdn": fqdn,
            "verification_method": VERIFICATION_METHOD_CONTRACT,
            "contract_ref": clean_contract_ref,
            "verified_by": clean_actor,
            "verified_by_uid": clean_uid,
        },
    )

    return {
        "tenant_id": clean_tenant_id,
        "domain_id": clean_domain_id,
        "fqdn": fqdn,
        "verified": True,
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_method": VERIFICATION_METHOD_CONTRACT,
        "active_scan_enabled": True,
        "contract_ref": clean_contract_ref,
        "verified_by": clean_actor,
        "verified_at": now_utc.isoformat(),
    }
