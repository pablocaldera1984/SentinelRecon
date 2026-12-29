#!/usr/bin/env python3
"""Script CLI operativo para purgar activos y hallazgos huérfanos en Firestore sin tocar audit_logs.

Ejemplos de uso:
    # Simular purga de astralsalud.cl en global365 (sin borrar)
    python scripts/cleanup_orphaned_domain_data.py --tenant-id global365 --domain astralsalud.cl --dry-run

    # Ejecutar purga real de astralsalud.cl en global365
    python scripts/cleanup_orphaned_domain_data.py --tenant-id global365 --domain astralsalud.cl

    # Detectar y purgar automáticamente todos los huérfanos cuyo dominio ya no exista en tenants/{tenant_id}/domains
    python scripts/cleanup_orphaned_domain_data.py --tenant-id global365 --dry-run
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
from services.domain_cleanup import cleanup_orphaned_domain_data


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Purga activos y hallazgos huérfanos bajo tenants/{tenant_id}/assets y findings "
            "sin modificar tenants/{tenant_id}/audit_logs."
        )
    )
    parser.add_argument(
        "--tenant-id",
        required=True,
        help="Identificador exacto del tenant en Firestore (ej. global365).",
    )
    parser.add_argument(
        "--domain",
        default=None,
        help=(
            "FQDN específico a purgar junto con sus subdominios (ej. astralsalud.cl). "
            "Si se omite, detecta automáticamente todos los documentos cuyo dominio ya no exista."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Solo reporta los documentos que serían eliminados sin ejecutar borrados.",
    )
    return parser


def run_cli(argv: Optional[List[str]] = None, db: Any = None) -> Dict[str, Any]:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    firestore_db = db if db is not None else get_firestore_client()

    return cleanup_orphaned_domain_data(
        db=firestore_db,
        tenant_id=args.tenant_id.strip(),
        target_domain=args.domain.strip() if args.domain else None,
        dry_run=bool(args.dry_run),
    )


def main() -> int:
    try:
        result = run_cli()
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"FATAL ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
