# services/notifier.py
"""Despachador de Alertas 'Cero Exposición' (WhatsApp + Email sin fuga de datos técnicos)."""
import os
import re
from typing import Any, Dict, List, Optional

import httpx

DEFAULT_PORTAL_URL = "https://portal.global365.cl"
DEFAULT_WHATSAPP_WEBHOOK = (
    "https://enviar-alerta-sentinel-369266483091.us-central1.run.app/api/notificar-whatsapp"
)
ALLOWED_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FORBIDDEN_TECHNICAL_MARKERS = (
    "POSSIBLE_DANGLING_IP_TAKEOVER",
    "EXTERNAL_REDIRECT_TAKEOVER_RISK",
    "DANGLING_NS",
    "DANGLING_CNAME_TAKEOVER",
    "DANGLING_CNAME_MITIGATED",
    "DANGLING_MX",
    "CLOUD_IP_TAKEOVER",
    "ENV_FILE_EXPOSED",
    "GIT_HEAD_EXPOSED",
    "ACTUATOR_SENSITIVE_EXPOSED",
    "OPENAPI_SPEC_EXPOSED",
    "GRAPHQL_ENDPOINT_EXPOSED",
    "ACTUATOR_HEALTH_EXPOSED",
    "SHADOW_AI_UNAUTH_EXPOSED",
    "DATA_SERVICE_UNAUTH_EXPOSED",
    "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING",
    "EXTERNAL_SCRIPT_MISSING_SRI",
    "AUTH_EXPOSED_OVER_HTTP",
    "HTTP_BASIC_AUTH_EXPOSED",
    "ORIGIN_IP_BYPASS_CONFIRMED",
    "AUTH_LOCAL_NO_WAF_OR_RATELIMIT",
    "GHSA-",
    "MAL-",
)


def _assert_zero_exposure(
    text: str,
    forbidden_tokens: Optional[List[str]] = None,
) -> None:
    """Valida que un mensaje saliente no contenga IPs, CVEs ni tokens sensibles del perímetro.

    Si detecta cualquier potencial fuga de datos, aborta lanzando ValueError('ZERO_EXPOSURE_VIOLATION').
    """
    payload_text = str(text or "")
    if not payload_text:
        return

    if IPV4_PATTERN.search(payload_text):
        raise ValueError("ZERO_EXPOSURE_VIOLATION")

    if CVE_PATTERN.search(payload_text):
        raise ValueError("ZERO_EXPOSURE_VIOLATION")

    upper_text = payload_text.upper()
    for marker in FORBIDDEN_TECHNICAL_MARKERS:
        if marker in upper_text:
            raise ValueError("ZERO_EXPOSURE_VIOLATION")

    lower_text = payload_text.lower()
    for token in forbidden_tokens or []:
        clean_tok = str(token or "").strip().lower()
        if clean_tok and clean_tok in lower_text:
            raise ValueError("ZERO_EXPOSURE_VIOLATION")


def _normalize_alert_severity(severity: str) -> str:
    sev = str(severity or "MEDIUM").strip().upper()
    if sev in ALLOWED_SEVERITIES:
        return sev
    return "MEDIUM"


def _render_zero_exposure_email_html(
    severity: str,
    changes_count: int,
    portal_url: str,
) -> str:
    badge_colors = {
        "CRITICAL": "#b91c1c",
        "HIGH": "#dc2626",
        "MEDIUM": "#d97706",
        "LOW": "#0284c7",
    }
    badge_bg = badge_colors.get(severity, "#0f172a")

    return (
        '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,sans-serif;'
        'max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;">'
        '<div style="background:#041329;color:#ffffff;padding:18px 22px;">'
        '<div style="font-size:11px;letter-spacing:1px;text-transform:uppercase;color:#38bdf8;font-weight:700;">'
        'SentinelRecon EASM — Notificación Protegida'
        '</div>'
        '<h2 style="margin:6px 0 0 0;font-size:18px;font-weight:800;">'
        'Cambios Detectados en su Perímetro Digital'
        '</h2>'
        '</div>'
        '<div style="padding:22px;color:#0f172a;font-size:14px;line-height:1.6;">'
        f'<p style="margin:0 0 12px 0;"><strong>Severidad máxima detectada:</strong> '
        f'<span style="display:inline-block;background:{badge_bg};color:#ffffff;padding:2px 10px;'
        f'border-radius:999px;font-size:12px;font-weight:700;">{severity}</span></p>'
        f'<p style="margin:0 0 18px 0;"><strong>Eventos / cambios registrados:</strong> {changes_count}</p>'
        '<p style="margin:0 0 18px 0;color:#475569;">'
        'Por política de <strong>Cero Exposición</strong>, los detalles técnicos nunca se envían por correo ni WhatsApp. '
        'Para revisar el informe completo, inicie sesión con 2FA en el portal seguro:'
        '</p>'
        f'<p style="margin:0 0 18px 0;">'
        f'<a href="{portal_url}" target="_blank" '
        'style="display:inline-block;background:#0284c7;color:#ffffff;text-decoration:none;'
        'padding:10px 18px;border-radius:6px;font-weight:700;">Abrir Portal Protegido (2FA)</a>'
        '</p>'
        f'<p style="margin:0;font-size:12px;color:#64748b;">Enlace directo: {portal_url}</p>'
        '</div>'
        '</div>'
    )


async def send_zero_exposure_alert(
    tenant_name: str,
    severity: str,
    changes_count: int,
    recipients: Dict[str, Any],
    portal_url: Optional[str] = None,
    forbidden_tokens: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Despacha alerta de Cero Exposición por WhatsApp + Email vía webhook Cloud Run.

    Nunca incluye dominios, subdominios, IPs, puertos, CVEs ni detalles técnicos de hallazgos.
    """
    _ = tenant_name  # Recibido por contrato de interfaz; omitido intencionalmente para garantizar Cero Exposición
    safe_severity = _normalize_alert_severity(severity)
    safe_changes_count = max(0, int(changes_count))
    safe_portal_url = (portal_url or os.getenv("PORTAL_URL") or DEFAULT_PORTAL_URL).strip()

    subject = (
        f"[SentinelRecon] Alerta de Perímetro ({safe_severity}) — "
        f"{safe_changes_count} cambio(s) detectado(s)"
    )
    wa_message = (
        f"🛡️ *SENTINELRECON — ALERTA DE PERÍMETRO*\n"
        f"• *Severidad máxima:* {safe_severity}\n"
        f"• *Eventos detectados:* {safe_changes_count} cambio(s)\n"
        f"• *Portal protegido (2FA):* {safe_portal_url}"
    )
    html_body = _render_zero_exposure_email_html(
        severity=safe_severity,
        changes_count=safe_changes_count,
        portal_url=safe_portal_url,
    )

    # Guardián estricto Cero Exposición antes de despachar
    _assert_zero_exposure(subject, forbidden_tokens=forbidden_tokens)
    _assert_zero_exposure(wa_message, forbidden_tokens=forbidden_tokens)
    _assert_zero_exposure(html_body, forbidden_tokens=forbidden_tokens)

    webhook_url = os.getenv("SENTINEL_WHATSAPP_ENDPOINT", DEFAULT_WHATSAPP_WEBHOOK).strip()
    phone = str(
        (recipients or {}).get("phone")
        or (recipients or {}).get("telefono")
        or os.getenv("ADMIN_WHATSAPP_PHONE", "")
    ).strip()
    email_dest = str(
        (recipients or {}).get("email")
        or (recipients or {}).get("email_destino")
        or ""
    ).strip()

    payload = {
        "telefono": phone,
        "mensaje": wa_message,
        "email_destino": email_dest,
        "asunto_email": subject,
        "html_email": html_body,
        "origen": "SENTINEL_EASM_ZERO_EXPOSURE",
    }

    dispatched = False
    status_code: Optional[int] = None
    error_msg: Optional[str] = None

    try:
        async with httpx.AsyncClient(timeout=25.0) as client:
            resp = await client.post(webhook_url, json=payload)
            status_code = resp.status_code
            dispatched = resp.status_code in (200, 201, 202)
    except Exception as exc:
        error_msg = str(exc)

    return {
        "dispatched": dispatched,
        "status_code": status_code,
        "error": error_msg,
        "severity": safe_severity,
        "changes_count": safe_changes_count,
        "portal_url": safe_portal_url,
        "origen": "SENTINEL_EASM_ZERO_EXPOSURE",
    }
