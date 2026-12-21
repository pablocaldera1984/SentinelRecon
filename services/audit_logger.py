# services/audit_logger.py
from typing import Any, Dict, Optional

from firebase_admin import firestore

VALID_EVENT_TYPES = frozenset({"PORTAL_ACTION", "PERIMETER_DIFF"})


def log_audit_event(
    db: Any,
    tenant_id: str,
    event_type: str,
    actor: str,
    action: str,
    details: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Escribe un evento inmutable en tenants/{tenant_id}/audit_logs."""
    clean_tenant_id = (tenant_id or "").strip()
    if not clean_tenant_id:
        raise ValueError("tenant_id es obligatorio para registrar un evento de auditoría.")
    if event_type not in VALID_EVENT_TYPES:
        raise ValueError(
            f"event_type inválido: '{event_type}'. Valores permitidos: {sorted(VALID_EVENT_TYPES)}"
        )

    entry: Dict[str, Any] = {
        "type": event_type,
        "actor": (actor or "system").strip(),
        "action": (action or "").strip(),
        "details": details if isinstance(details, dict) else {},
        "timestamp": firestore.SERVER_TIMESTAMP,
    }

    db.collection("tenants").document(clean_tenant_id).collection("audit_logs").add(entry)
    return entry
