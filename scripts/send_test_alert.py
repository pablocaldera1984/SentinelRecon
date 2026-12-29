#!/usr/bin/env python3
"""Script CLI de prueba segura para despachar un correo Cero Exposición vía Resend.

Ejemplos de uso:
    # Probar envío directo a un correo específico
    RESEND_API_KEY=re_... python scripts/send_test_alert.py --to ciso@empresa.cl

    # Probar resolución automática del correo y dominios prohibidos de un tenant
    RESEND_API_KEY=re_... python scripts/send_test_alert.py --tenant-id global365
"""
import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from core.firebase_client import get_firestore_client
from services.notifier import (
    ALLOWED_SEVERITIES,
    load_tenant_forbidden_domains,
    resolve_tenant_alert_emails,
    send_zero_exposure_alert,
)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Envía un correo de prueba con la plantilla real Cero Exposición de SentinelRecon "
            "pasando obligatoriamente por _assert_zero_exposure()."
        )
    )
    parser.add_argument(
        "--to",
        default=None,
        help="Correo destinatario directo para la prueba (opcional si se pasa --tenant-id).",
    )
    parser.add_argument(
        "--tenant-id",
        default=None,
        help="ID del tenant en Firestore para resolver automáticamente alert_email y dominios prohibidos.",
    )
    parser.add_argument(
        "--severity",
        choices=list(ALLOWED_SEVERITIES),
        default="HIGH",
        help="Severidad máxima simulada para el correo de prueba (default: HIGH).",
    )
    parser.add_argument(
        "--findings",
        type=int,
        default=2,
        help="Cantidad de hallazgos confirmados simulados (default: 2).",
    )
    parser.add_argument(
        "--changes",
        type=int,
        default=1,
        help="Cantidad de cambios de perímetro simulados (default: 1).",
    )
    return parser


async def run_test_alert(
    to_email: Optional[str] = None,
    tenant_id: Optional[str] = None,
    severity: str = "HIGH",
    findings_count: int = 2,
    changes_count: int = 1,
    db: Any = None,
) -> Dict[str, Any]:
    clean_to = (to_email or "").strip().lower()
    clean_tenant = (tenant_id or "").strip()

    if not clean_to and not clean_tenant:
        raise ValueError("Debes especificar --to <email> o --tenant-id <id>.")

    resolved_emails: List[str] = []
    forbidden_domains: List[str] = []

    if clean_tenant:
        firestore_db = db if db is not None else get_firestore_client()
        forbidden_domains = load_tenant_forbidden_domains(firestore_db, clean_tenant)
        if not clean_to:
            resolved_emails = resolve_tenant_alert_emails(firestore_db, clean_tenant)
            if not resolved_emails:
                raise LookupError(f"NO_ALERT_EMAIL_FOUND_FOR_TENANT:{clean_tenant}")

    if clean_to:
        resolved_emails = [clean_to]

    result = await send_zero_exposure_alert(
        tenant_name=clean_tenant or "test",
        severity=severity,
        changes_count=max(findings_count, changes_count),
        recipients={"emails": resolved_emails},
        forbidden_domains=forbidden_domains,
        confirmed_findings_count=findings_count,
        perimeter_changes_count=changes_count,
    )
    return {
        "tenant_id": clean_tenant or None,
        "recipients_count": len(resolved_emails),
        "forbidden_domains_loaded": len(forbidden_domains),
        "result": result,
    }


def main(argv: Optional[List[str]] = None) -> int:
    load_dotenv()
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        output = asyncio.run(
            run_test_alert(
                to_email=args.to,
                tenant_id=args.tenant_id,
                severity=args.severity,
                findings_count=args.findings,
                changes_count=args.changes,
            )
        )
        print(json.dumps(output, ensure_ascii=False, indent=2))
        return 0 if output["result"].get("email_sent") or output["result"].get("email_status") == "SKIPPED" else 1
    except (ValueError, LookupError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"FATAL ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
