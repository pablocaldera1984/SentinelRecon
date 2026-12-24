#!/usr/bin/env python3
"""Script CLI operativo (uso exclusivo Superadmin Global365) para verificar un dominio por contrato firmado.

Uso:
    python scripts/verify_domain_by_contract.py \\
        --tenant-id agencia_piloto \\
        --domain ejemplo.cl \\
        --contract-ref CONTRATO-2026-004 \\
        --verified-by superadmin@global365.cl
"""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.firebase_client import get_firestore_client
from services.dns_verifier import normalize_and_validate_fqdn
from services.domain_verification import verify_domain_by_contract


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Aprueba un dominio de un cliente tenant mediante contrato firmado (CONTRACT_SIGNED) "
            "usando Firebase Admin SDK y registrando evento inmutable en audit_logs."
        )
    )
    parser.add_argument(
        "--tenant-id",
        required=True,
        help="Identificador exacto del tenant en Firestore (tenants/{tenant_id}).",
    )
    parser.add_argument(
        "--domain",
        required=True,
        help="FQDN del dominio a verificar (ej. ejemplo.cl).",
    )
    parser.add_argument(
        "--contract-ref",
        required=True,
        help="Referencia obligatoria del contrato firmado (ej. CONTRATO-2026-004).",
    )
    parser.add_argument(
        "--verified-by",
        default="cli-superadmin@global365",
        help="Email o identificador del Superadmin que ejecuta la aprobación (default: cli-superadmin@global365).",
    )
    parser.add_argument(
        "--create-if-missing",
        action="store_true",
        default=False,
        help="Si el dominio aún no existe en tenants/{tenant_id}/domains, crearlo y marcarlo VERIFIED por contrato.",
    )
    return parser


def run_cli(argv: Optional[List[str]] = None, db: Any = None) -> Dict[str, Any]:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    fqdn = normalize_and_validate_fqdn(args.domain)
    domain_id = fqdn.replace(".", "_")
    firestore_db = db if db is not None else get_firestore_client()

    return verify_domain_by_contract(
        db=firestore_db,
        tenant_id=args.tenant_id.strip(),
        domain_id=domain_id,
        contract_ref=args.contract_ref,
        verified_by=args.verified_by.strip(),
        create_if_missing_fqdn=fqdn if args.create_if_missing else None,
    )


def main() -> int:
    try:
        result = run_cli()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except (ValueError, LookupError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"FATAL ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
