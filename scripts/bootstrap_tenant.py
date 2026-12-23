#!/usr/bin/env python3
# scripts/bootstrap_tenant.py
"""CLI de onboarding local para aprovisionar un tenant en Firestore y Custom Claims en Firebase Auth."""
import argparse
import sys
from pathlib import Path
from typing import Any, Dict

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from firebase_admin import auth, firestore
from core.firebase_client import get_firestore_client
from services.deterministic_engine import (
    DEFAULT_COMPLIANCE_PROFILE,
    VALID_COMPLIANCE_PROFILES,
    normalize_compliance_profile,
)


def bootstrap_tenant(
    tenant_id: str,
    name: str,
    email: str,
    tenant_role: str = "admin",
    ai_enabled: bool = False,
    compliance_profile: str = DEFAULT_COMPLIANCE_PROFILE,
) -> Dict[str, Any]:
    clean_tenant_id = tenant_id.strip()
    clean_name = name.strip()
    clean_email = email.strip().lower()
    clean_tenant_role = tenant_role.strip()
    clean_compliance_profile = normalize_compliance_profile(compliance_profile)

    if not clean_tenant_id or "/" in clean_tenant_id:
        raise ValueError("tenant_id inválido: no puede estar vacío ni contener '/'.")
    if not clean_name:
        raise ValueError("name no puede estar vacío.")
    if not clean_email or "@" not in clean_email:
        raise ValueError("email inválido.")
    if not clean_tenant_role:
        raise ValueError("tenant_role no puede estar vacío.")

    db = get_firestore_client()

    tenant_payload = {
        "name": clean_name,
        "ai_enabled": bool(ai_enabled),
        "compliance_profile": clean_compliance_profile,
        "status": "ACTIVE",
        "created_at": firestore.SERVER_TIMESTAMP,
    }
    db.collection("tenants").document(clean_tenant_id).set(tenant_payload, merge=True)

    user = auth.get_user_by_email(clean_email)
    claims = {
        "tenant_id": clean_tenant_id,
        "tenant_role": clean_tenant_role,
    }
    auth.set_custom_user_claims(user.uid, claims)

    return {
        "tenant_id": clean_tenant_id,
        "name": clean_name,
        "ai_enabled": bool(ai_enabled),
        "compliance_profile": clean_compliance_profile,
        "uid": user.uid,
        "email": user.email,
        "claims": claims,
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Crea o actualiza un tenant en Firestore y asigna Custom Claims al usuario en Firebase Auth."
    )
    parser.add_argument("--tenant-id", required=True, help="Identificador único del tenant (ej. agencia_piloto)")
    parser.add_argument("--name", required=True, help="Nombre de la organización/tenant")
    parser.add_argument("--email", required=True, help="Correo del usuario registrado en Firebase Auth")
    parser.add_argument(
        "--tenant-role",
        "--role",
        dest="tenant_role",
        default="admin",
        help="Rol del usuario en SentinelRecon asignado al claim tenant_role (default: admin)",
    )
    parser.add_argument(
        "--ai-enabled",
        action="store_true",
        default=False,
        help="Activa análisis cognitivo con IA para el tenant (default: False)",
    )
    parser.add_argument(
        "--compliance-profile",
        choices=list(VALID_COMPLIANCE_PROFILES),
        default=DEFAULT_COMPLIANCE_PROFILE,
        help="Perfil normativo del tenant: GLOBAL, US_NIST_SOC2 o CL_ANCI (default: GLOBAL)",
    )
    return parser.parse_args()


def main() -> int:
    load_dotenv()
    args = parse_args()
    try:
        result = bootstrap_tenant(
            tenant_id=args.tenant_id,
            name=args.name,
            email=args.email,
            tenant_role=args.tenant_role,
            ai_enabled=args.ai_enabled,
            compliance_profile=args.compliance_profile,
        )
    except auth.UserNotFoundError:
        print(f"[ERROR] Usuario no encontrado en Firebase Auth: {args.email}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] Error durante onboarding del tenant: {exc}", file=sys.stderr)
        return 1

    print("[OK] Tenant aprovisionado correctamente:")
    print(f"  - Documento  : tenants/{result['tenant_id']}")
    print(f"  - Nombre     : {result['name']}")
    print(f"  - AI Enabled : {result['ai_enabled']}")
    print(f"  - Usuario    : {result['email']} (uid={result['uid']})")
    print(f"  - Claims     : {result['claims']}")
    print("  - Nota       : El usuario debe refrescar su ID Token para aplicar los nuevos claims.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
