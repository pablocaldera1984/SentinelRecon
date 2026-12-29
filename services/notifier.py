# services/notifier.py
"""Despachador de Alertas 'Cero Exposición' (Resend HTTP API + WhatsApp opcional sin fuga de datos)."""
import ipaddress
import logging
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

import httpx
from firebase_admin import auth as firebase_auth

from services.audit_logger import log_audit_event

logger = logging.getLogger(__name__)

RESEND_API_URL = "https://api.resend.com/emails"
DEFAULT_ALERT_FROM_EMAIL = "SentinelRecon <alerts@recon.global365.cl>"
DEFAULT_PORTAL_BASE_URL = "https://recon.global365.cl/portal"
DEFAULT_PORTAL_URL = DEFAULT_PORTAL_BASE_URL
LEGACY_PORTAL_URL = "https://portal.global365.cl"
DEFAULT_WHATSAPP_WEBHOOK = (
    "https://enviar-alerta-sentinel-369266483091.us-central1.run.app/api/notificar-whatsapp"
)

ALLOWED_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
ADMIN_ROLES = frozenset({"admin", "owner", "superadmin"})

IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
UTC_TIMESTAMP_PATTERN = re.compile(r"\b\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}\s+UTC\b")
HTML_HREF_PATTERN = re.compile(r"""href\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
HTML_STYLE_BLOCK_PATTERN = re.compile(r"<style\b[^>]*>.*?</style>", re.IGNORECASE | re.DOTALL)
HTML_TAG_PATTERN = re.compile(r"<[^>]+>")

PORT_PROTO_PATTERN = re.compile(r"(?:\b\d{1,5}\s*/\s*(?:tcp|udp)\b|/(?:tcp|udp)\b)", re.IGNORECASE)
PORT_COLON_PATTERN = re.compile(r"(?:[a-z0-9._-]+|\s):(\d{1,5})\b(?![a-z%])", re.IGNORECASE)
PORT_WORD_PATTERN = re.compile(r"\b(?:puerto|port)\s+\d{1,5}\b", re.IGNORECASE)

TECHNICAL_PATH_PATTERN = re.compile(
    r"(?:^|[\s\"'(=])(?:"
    r"/\.env\b|"
    r"/\.git(?:/[a-z0-9._-]+)?|"
    r"/admin(?:/|\b)|"
    r"/wp-login\.php\b|"
    r"/cpanel(?:/|\b)|"
    r"/panel(?:/|\b)|"
    r"/login(?:/|\b)|"
    r"/signin(?:/|\b)|"
    r"/actuator(?:/[a-z0-9._-]+)?|"
    r"/graphql(?:/|\b)|"
    r"/openapi\.json\b|"
    r"/swagger(?:\.json)?\b|"
    r"/v3/api-docs\b|"
    r"/api/tags\b|"
    r"/v1/models\b|"
    r"/api/sessions\b|"
    r"/\.well-known/[a-z0-9._-]+|"
    r"/etc/passwd\b"
    r")",
    re.IGNORECASE,
)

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
    "CRITICAL_DB_PORT_EXPOSED",
    "SSH_PORT_EXPOSED",
    "SPF_MISSING",
    "SPF_PERMISSIVE",
    "DMARC_MISSING",
    "DMARC_POLICY_NONE",
    "CAA_MISSING",
    "DNSSEC_DISABLED",
    "SSL_EXPIRED",
    "SSL_EXPIRING_CRITICAL",
    "SSL_EXPIRING_SOON",
    "SSL_DEPRECATED_TLS",
    "HTTP_SECURITY_HEADERS_MISSING",
    "HTTP_SERVER_BANNER_EXPOSED",
    "DOMAIN_EXPIRING_HIGH",
    "DOMAIN_EXPIRING_MEDIUM",
    "GHSA-",
    "MAL-",
)


def _pluralize_es(count: int, singular: str, plural: str) -> str:
    safe_n = max(0, int(count))
    return f"{safe_n} {singular if safe_n == 1 else plural}"


def _resolve_portal_url(explicit_url: Optional[str] = None) -> str:
    return (
        (explicit_url or "").strip()
        or os.getenv("PORTAL_BASE_URL", "").strip()
        or os.getenv("PORTAL_URL", "").strip()
        or DEFAULT_PORTAL_BASE_URL
    )


def _contains_ipv6(text: str) -> bool:
    for raw_token in re.split(r"[\s,;\"'()<>]+", text or ""):
        candidate = raw_token.strip("[].,;!?")
        if candidate.count(":") < 2:
            continue
        # Excluir esquemas URL como https://...
        if "://" in candidate:
            continue
        # Soportar posible prefijo CIDR en IPv6 (ej. 2001:db8::/32)
        ip_part = candidate.split("/", 1)[0]
        try:
            ipaddress.IPv6Address(ip_part)
            return True
        except ValueError:
            continue
    return False


def _is_valid_email(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    s = value.strip().lower()
    if not s or " " in s or s.count("@") != 1:
        return False
    local, domain = s.split("@", 1)
    return bool(local and "." in domain and not domain.startswith(".") and not domain.endswith("."))


def _extract_valid_emails(raw_value: Any) -> List[str]:
    candidates: List[str] = []
    if isinstance(raw_value, str):
        for chunk in raw_value.split(","):
            if _is_valid_email(chunk):
                candidates.append(chunk.strip().lower())
    elif isinstance(raw_value, (list, tuple, set)):
        for item in raw_value:
            if _is_valid_email(item):
                candidates.append(str(item).strip().lower())

    deduped: List[str] = []
    seen: Set[str] = set()
    for em in candidates:
        if em not in seen:
            seen.add(em)
            deduped.append(em)
    return deduped


def _abort_zero_exposure(category: str) -> None:
    logger.warning("Zero-Exposure guardrail blocked outbound notification (reason=%s).", category)
    raise ValueError("ZERO_EXPOSURE_VIOLATION")


def _assert_zero_exposure(
    text: str,
    forbidden_tokens: Optional[List[str]] = None,
    forbidden_domains: Optional[List[str]] = None,
    allowed_portal_url: Optional[str] = None,
    is_html: bool = False,
) -> None:
    """Valida que un mensaje saliente no filtre IPs, dominios/subdominios, CVEs, puertos, rutas ni reglas.

    Permite únicamente el enlace fijo del portal (allowed_portal_url) y timestamps UTC (YYYY-MM-DD HH:MM UTC).
    Si detecta cualquier potencial fuga, aborta lanzando ValueError('ZERO_EXPOSURE_VIOLATION').
    """
    payload_text = str(text or "")
    if not payload_text:
        return

    allowed_urls: Set[str] = set()
    for raw_url in (
        allowed_portal_url,
        _resolve_portal_url(),
        DEFAULT_PORTAL_BASE_URL,
        LEGACY_PORTAL_URL,
    ):
        clean_u = str(raw_url or "").strip().rstrip("/")
        if clean_u:
            allowed_urls.add(clean_u)

    working_text = payload_text
    if is_html:
        # 1. Validar que todos los enlaces href del HTML apunten exclusivamente a la URL fija del portal
        for href_val in HTML_HREF_PATTERN.findall(payload_text):
            norm_href = href_val.strip().rstrip("/")
            if norm_href not in allowed_urls:
                _abort_zero_exposure("DISALLOWED_HTML_LINK")
        # 2. Extraer el texto visible del HTML (evitando falsos positivos en CSS inline como font-size:12px)
        no_styles = HTML_STYLE_BLOCK_PATTERN.sub(" ", payload_text)
        working_text = HTML_TAG_PATTERN.sub(" ", no_styles)

    # Remover únicamente coincidencias exactas de los enlaces permitidos del portal
    # (sin remover si llevan una ruta técnica extra como /portal/admin)
    for url in sorted(allowed_urls, key=len, reverse=True):
        pattern = re.compile(re.escape(url) + r"/?(?![a-zA-Z0-9._/-])", re.IGNORECASE)
        working_text = pattern.sub(" ", working_text)

    # Remover timestamps UTC explícitos (YYYY-MM-DD HH:MM UTC) antes de validar puertos/IPv6
    working_text = UTC_TIMESTAMP_PATTERN.sub(" ", working_text)

    if IPV4_PATTERN.search(working_text):
        _abort_zero_exposure("IPV4_DETECTED")

    if _contains_ipv6(working_text):
        _abort_zero_exposure("IPV6_DETECTED")

    if CVE_PATTERN.search(working_text):
        _abort_zero_exposure("CVE_DETECTED")

    if PORT_PROTO_PATTERN.search(working_text) or PORT_WORD_PATTERN.search(working_text):
        _abort_zero_exposure("PORT_DETECTED")

    for port_match in PORT_COLON_PATTERN.finditer(working_text):
        port_num = int(port_match.group(1))
        if 1 <= port_num <= 65535:
            _abort_zero_exposure("PORT_DETECTED")

    if TECHNICAL_PATH_PATTERN.search(working_text):
        _abort_zero_exposure("TECHNICAL_PATH_DETECTED")

    upper_text = working_text.upper()
    for marker in FORBIDDEN_TECHNICAL_MARKERS:
        if marker in upper_text:
            _abort_zero_exposure("RULE_CODE_DETECTED")

    lower_text = working_text.lower()
    all_forbidden: List[str] = []
    if forbidden_tokens:
        all_forbidden.extend(forbidden_tokens)
    if forbidden_domains:
        all_forbidden.extend(forbidden_domains)

    for token in all_forbidden:
        clean_tok = str(token or "").strip().lower().rstrip(".")
        if clean_tok and clean_tok in lower_text:
            _abort_zero_exposure("TENANT_DOMAIN_OR_TOKEN_DETECTED")


def resolve_tenant_alert_emails(
    db: Any,
    tenant_id: str,
    tenant_data: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Resuelve los correos destinatarios del tenant desde Firestore o fallback en Firebase Auth.

    Prioridad:
    1. tenants/{tenant_id}.alert_email (o fallback tenant_data['email']).
    2. Usuarios activos en Firebase Auth cuyo Custom Claim tenant_id coincida con tenant_id
       (priorizando roles admin/ADMIN/owner).
    """
    clean_tenant_id = str(tenant_id or "").strip()
    if not clean_tenant_id:
        return []

    data: Dict[str, Any] = dict(tenant_data) if isinstance(tenant_data, dict) else {}
    if not data and db is not None:
        try:
            snap = db.collection("tenants").document(clean_tenant_id).get()
            if snap.exists:
                data = snap.to_dict() or {}
        except Exception:
            data = {}

    configured = _extract_valid_emails(data.get("alert_email"))
    if configured:
        return configured

    fallback_doc_email = _extract_valid_emails(data.get("email"))
    if fallback_doc_email:
        return fallback_doc_email

    # Fallback: consultar usuarios activos en Firebase Auth vinculados a este tenant_id
    admin_emails: List[str] = []
    member_emails: List[str] = []
    try:
        page = firebase_auth.list_users()
        users_iter: Iterable[Any] = page.iterate_all() if hasattr(page, "iterate_all") else page
        for user_rec in users_iter:
            if getattr(user_rec, "disabled", False):
                continue
            claims = getattr(user_rec, "custom_claims", None)
            if not isinstance(claims, dict):
                continue
            if str(claims.get("tenant_id") or "").strip() != clean_tenant_id:
                continue
            raw_email = getattr(user_rec, "email", None)
            if not _is_valid_email(raw_email):
                continue
            clean_email = str(raw_email).strip().lower()
            role_val = str(claims.get("tenant_role") or claims.get("role") or "").strip().lower()
            if role_val in ADMIN_ROLES:
                if clean_email not in admin_emails:
                    admin_emails.append(clean_email)
            else:
                if clean_email not in member_emails:
                    member_emails.append(clean_email)
    except Exception:
        logger.warning("No se pudo resolver correo fallback desde Firebase Auth para tenant=%s.", clean_tenant_id)
        return []

    return sorted(admin_emails) if admin_emails else sorted(member_emails)


def load_tenant_forbidden_domains(db: Any, tenant_id: str) -> List[str]:
    """Carga dinámicamente dominios y subdominios del tenant desde Firestore para _assert_zero_exposure."""
    clean_tenant_id = str(tenant_id or "").strip()
    if not clean_tenant_id or db is None:
        return []

    tokens: Set[str] = set()
    try:
        tenant_ref = db.collection("tenants").document(clean_tenant_id)
        for d_snap in tenant_ref.collection("domains").stream():
            d_data = d_snap.to_dict() or {}
            fqdn = str(d_data.get("fqdn") or "").strip().lower().rstrip(".")
            if fqdn:
                tokens.add(fqdn)
        for a_snap in tenant_ref.collection("assets").stream():
            a_data = a_snap.to_dict() or {}
            for field in ("subdomain", "root_domain"):
                val = str(a_data.get(field) or "").strip().lower().rstrip(".")
                if val:
                    tokens.add(val)
    except Exception:
        pass

    return sorted(tokens)


def _normalize_alert_severity(severity: str) -> str:
    sev = str(severity or "MEDIUM").strip().upper()
    if sev in ALLOWED_SEVERITIES:
        return sev
    return "MEDIUM"


def _build_alert_subject(
    severity: str,
    confirmed_findings_count: int,
    perimeter_changes_count: int,
) -> str:
    if confirmed_findings_count > 0:
        findings_phrase = _pluralize_es(confirmed_findings_count, "nuevo hallazgo", "nuevos hallazgos")
        return f"[SentinelRecon] Alerta de seguridad: {findings_phrase} {severity}"
    changes_phrase = _pluralize_es(perimeter_changes_count, "cambio detectado", "cambios detectados")
    return f"[SentinelRecon] Alerta de seguridad: {changes_phrase} en el perímetro ({severity})"


def _render_zero_exposure_email_text(
    severity: str,
    confirmed_findings_count: int,
    perimeter_changes_count: int,
    timestamp_utc_str: str,
    portal_url: str,
) -> str:
    return "\n".join(
        [
            "SENTINELRECON — ALERTA DE SEGURIDAD (CERO EXPOSICIÓN)",
            "",
            "Se han detectado eventos confirmados en su perímetro digital:",
            f"- Severidad máxima: {severity}",
            f"- Nuevos hallazgos confirmados: {confirmed_findings_count}",
            f"- Cambios en el perímetro: {perimeter_changes_count}",
            f"- Fecha y hora (UTC): {timestamp_utc_str}",
            "",
            "Política de Cero Exposición: por seguridad, este correo no incluye dominios,",
            "subdominios, direcciones IP, puertos, CVEs ni detalles técnicos de los hallazgos.",
            "",
            f"Revise el detalle completo iniciando sesión con 2FA en: {portal_url}",
        ]
    )


def _render_zero_exposure_email_html(
    severity: str,
    confirmed_findings_count: int,
    perimeter_changes_count: int,
    timestamp_utc_str: str,
    portal_url: str,
) -> str:
    badge_colors = {
        "CRITICAL": "#DC2626",
        "HIGH": "#D97706",
        "MEDIUM": "#2563EB",
        "LOW": "#4B5563",
    }
    badge_bg = badge_colors.get(severity, "#4B5563")

    return (
        '<div style="background:#F3F4F6;padding:32px 16px;font-family:-apple-system,BlinkMacSystemFont,'
        '\'Segoe UI\',Roboto,sans-serif;color:#374151;">'
        '<div style="max-width:580px;margin:0 auto;background:#FFFFFF;border:1px solid #E5E7EB;'
        'border-radius:12px;overflow:hidden;">'
        '<div style="padding:24px 28px;border-bottom:1px solid #E5E7EB;background:#FFFFFF;">'
        '<div style="font-size:11px;letter-spacing:1.4px;text-transform:uppercase;color:#0F766E;font-weight:700;">'
        'SentinelRecon · Notificación Protegida'
        '</div>'
        '<h2 style="margin:6px 0 0 0;font-size:18px;font-weight:700;color:#111827;">'
        'Cambios Confirmados en su Perímetro Digital'
        '</h2>'
        '</div>'
        '<div style="padding:24px 28px;font-size:14px;line-height:1.6;color:#374151;">'
        '<table role="presentation" style="width:100%;border-collapse:separate;border-spacing:0;margin-bottom:20px;">'
        '<tr>'
        '<td style="padding:12px 14px;background:#F9FAFB;border:1px solid #E5E7EB;border-radius:8px;">'
        '<div style="font-size:11px;color:#6B7280;text-transform:uppercase;font-weight:600;">Severidad máxima</div>'
        f'<div style="margin-top:6px;"><span style="display:inline-block;background:{badge_bg};color:#FFFFFF;'
        f'padding:3px 10px;border-radius:6px;font-size:12px;font-weight:700;">{severity}</span></div>'
        '</td>'
        '<td style="width:10px;"></td>'
        '<td style="padding:12px 14px;background:#F9FAFB;border:1px solid #E5E7EB;border-radius:8px;">'
        '<div style="font-size:11px;color:#6B7280;text-transform:uppercase;font-weight:600;">Hallazgos confirmados</div>'
        f'<div style="margin-top:4px;font-size:20px;font-weight:700;color:#111827;">{confirmed_findings_count}</div>'
        '</td>'
        '<td style="width:10px;"></td>'
        '<td style="padding:12px 14px;background:#F9FAFB;border:1px solid #E5E7EB;border-radius:8px;">'
        '<div style="font-size:11px;color:#6B7280;text-transform:uppercase;font-weight:600;">Cambios de perímetro</div>'
        f'<div style="margin-top:4px;font-size:20px;font-weight:700;color:#111827;">{perimeter_changes_count}</div>'
        '</td>'
        '</tr>'
        '</table>'
        f'<p style="margin:0 0 14px 0;font-size:13px;color:#374151;">Fecha y hora de detección: '
        f'<strong style="color:#111827;">{timestamp_utc_str}</strong></p>'
        '<p style="margin:0 0 22px 0;font-size:13px;color:#374151;">'
        'Por política de <strong style="color:#111827;">Cero Exposición</strong>, los detalles técnicos nunca se '
        'envían por correo electrónico. Inicie sesión con autenticación 2FA para revisar el informe completo:'
        '</p>'
        '<p style="margin:0 0 18px 0;">'
        f'<a href="{portal_url}" target="_blank" '
        'style="display:inline-block;background:#0F172A;color:#FFFFFF;text-decoration:none;'
        'padding:11px 22px;border-radius:8px;font-size:13px;font-weight:700;">Abrir Portal Protegido (2FA)</a>'
        '</p>'
        '<p style="margin:0;font-size:12px;color:#6B7280;">Enlace directo: '
        f'<a href="{portal_url}" target="_blank" style="color:#0284C7;text-decoration:underline;">{portal_url}</a>'
        '</p>'
        '</div>'
        '</div>'
        '</div>'
    )


def record_alert_email_audit(
    db: Any,
    tenant_id: str,
    alert_result: Dict[str, Any],
    actor: str = "cloud-scheduler",
) -> None:
    """Registra evento inmutable ALERT_EMAIL_SENT en audit_logs sin PII ni correo en texto plano."""
    if db is None or not str(tenant_id or "").strip():
        return
    try:
        details: Dict[str, Any] = {
            "status": str(alert_result.get("email_status") or "SKIPPED"),
            "confirmed_findings_count": int(alert_result.get("confirmed_findings_count") or 0),
            "perimeter_changes_count": int(alert_result.get("perimeter_changes_count") or 0),
            "max_severity": str(alert_result.get("severity") or "MEDIUM"),
            "channel": "resend",
        }
        if alert_result.get("email_reason"):
            details["reason"] = str(alert_result["email_reason"])
        log_audit_event(
            db=db,
            tenant_id=tenant_id,
            event_type="PORTAL_ACTION",
            actor=actor,
            action="ALERT_EMAIL_SENT",
            details=details,
        )
    except Exception:
        logger.warning("No se pudo registrar evento ALERT_EMAIL_SENT en audit_logs para tenant=%s.", tenant_id)


async def send_zero_exposure_alert(
    tenant_name: str,
    severity: str,
    changes_count: int,
    recipients: Dict[str, Any],
    portal_url: Optional[str] = None,
    forbidden_tokens: Optional[List[str]] = None,
    forbidden_domains: Optional[List[str]] = None,
    confirmed_findings_count: Optional[int] = None,
    perimeter_changes_count: Optional[int] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Despacha alerta consolidada 'Cero Exposición' vía Resend HTTP API y/o webhook WhatsApp opcional.

    Nunca incluye dominios, subdominios, IPs, puertos, CVEs, rutas ni códigos de regla.
    """
    _ = tenant_name  # Omitido intencionalmente para garantizar Cero Exposición
    safe_severity = _normalize_alert_severity(severity)
    safe_changes_count = max(0, int(changes_count))
    safe_confirmed_count = (
        max(0, int(confirmed_findings_count))
        if confirmed_findings_count is not None
        else safe_changes_count
    )
    safe_perimeter_count = (
        max(0, int(perimeter_changes_count))
        if perimeter_changes_count is not None
        else safe_changes_count
    )
    safe_portal_url = _resolve_portal_url(portal_url)
    ts_dt = (
        now_utc.astimezone(timezone.utc)
        if isinstance(now_utc, datetime) and now_utc.tzinfo is not None
        else (
            now_utc.replace(tzinfo=timezone.utc)
            if isinstance(now_utc, datetime)
            else datetime.now(timezone.utc)
        )
    )
    timestamp_utc_str = ts_dt.strftime("%Y-%m-%d %H:%M UTC")

    subject = _build_alert_subject(
        severity=safe_severity,
        confirmed_findings_count=safe_confirmed_count,
        perimeter_changes_count=safe_perimeter_count,
    )
    text_body = _render_zero_exposure_email_text(
        severity=safe_severity,
        confirmed_findings_count=safe_confirmed_count,
        perimeter_changes_count=safe_perimeter_count,
        timestamp_utc_str=timestamp_utc_str,
        portal_url=safe_portal_url,
    )
    html_body = _render_zero_exposure_email_html(
        severity=safe_severity,
        confirmed_findings_count=safe_confirmed_count,
        perimeter_changes_count=safe_perimeter_count,
        timestamp_utc_str=timestamp_utc_str,
        portal_url=safe_portal_url,
    )
    wa_message = (
        f"🛡️ *SENTINELRECON — ALERTA DE SEGURIDAD*\n"
        f"• *Severidad máxima:* {safe_severity}\n"
        f"• *Hallazgos confirmados:* {safe_confirmed_count}\n"
        f"• *Cambios en el perímetro:* {_pluralize_es(safe_perimeter_count, 'cambio', 'cambios')}\n"
        f"• *Fecha:* {timestamp_utc_str}\n"
        f"• *Portal protegido (2FA):* {safe_portal_url}"
    )

    # Guardián estricto Cero Exposición ANTES de cualquier llamada HTTP saliente
    _assert_zero_exposure(
        subject,
        forbidden_tokens=forbidden_tokens,
        forbidden_domains=forbidden_domains,
        allowed_portal_url=safe_portal_url,
    )
    _assert_zero_exposure(
        text_body,
        forbidden_tokens=forbidden_tokens,
        forbidden_domains=forbidden_domains,
        allowed_portal_url=safe_portal_url,
    )
    _assert_zero_exposure(
        html_body,
        forbidden_tokens=forbidden_tokens,
        forbidden_domains=forbidden_domains,
        allowed_portal_url=safe_portal_url,
        is_html=True,
    )
    _assert_zero_exposure(
        wa_message,
        forbidden_tokens=forbidden_tokens,
        forbidden_domains=forbidden_domains,
        allowed_portal_url=safe_portal_url,
    )

    rec = recipients if isinstance(recipients, dict) else {}
    recipient_emails = _extract_valid_emails(
        rec.get("emails") or rec.get("email") or rec.get("email_destino")
    )
    phone = str(
        rec.get("phone")
        or rec.get("telefono")
        or os.getenv("ADMIN_WHATSAPP_PHONE", "")
    ).strip()

    # =====================================================================
    # Canal 1: Resend HTTP API (Correo transaccional Cero Exposición)
    # =====================================================================
    resend_api_key = os.getenv("RESEND_API_KEY", "").strip()
    alert_from_email = os.getenv("ALERT_FROM_EMAIL", DEFAULT_ALERT_FROM_EMAIL).strip() or DEFAULT_ALERT_FROM_EMAIL

    email_sent = False
    email_status = "SKIPPED"
    email_reason: Optional[str] = None
    resend_id: Optional[str] = None
    email_status_code: Optional[int] = None
    email_error: Optional[str] = None

    if not resend_api_key:
        logger.warning("RESEND_API_KEY no configurada; se omite el envío de correo transaccional.")
        email_status = "SKIPPED"
        email_reason = "RESEND_API_KEY_NOT_CONFIGURED"
    elif not recipient_emails:
        logger.warning("No hay correo destinatario válido para el tenant; se omite envío por Resend.")
        email_status = "SKIPPED"
        email_reason = "NO_RECIPIENT_EMAIL"
    else:
        resend_payload = {
            "from": alert_from_email,
            "to": recipient_emails,
            "subject": subject,
            "text": text_body,
            "html": html_body,
        }
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    RESEND_API_URL,
                    headers={
                        "Authorization": f"Bearer {resend_api_key}",
                        "Content-Type": "application/json",
                    },
                    json=resend_payload,
                )
                email_status_code = resp.status_code
                if resp.status_code in (200, 201, 202):
                    email_sent = True
                    email_status = "SENT"
                    try:
                        body_json = resp.json()
                        if isinstance(body_json, dict) and body_json.get("id"):
                            resend_id = str(body_json["id"])
                    except Exception:
                        pass
                else:
                    email_status = "FAILED"
                    email_reason = f"RESEND_HTTP_{resp.status_code}"
                    email_error = f"Resend returned HTTP {resp.status_code}"
                    logger.warning("Resend API respondió HTTP %s al enviar alerta.", resp.status_code)
        except Exception as exc:
            email_status = "FAILED"
            email_reason = "RESEND_REQUEST_ERROR"
            email_error = str(exc)
            logger.warning("Fallo al contactar Resend API: %s", type(exc).__name__)

    # =====================================================================
    # Canal 2: Webhook WhatsApp opcional (independiente, nunca bloquea Resend)
    # =====================================================================
    raw_wa_env = os.getenv("SENTINEL_WHATSAPP_ENDPOINT")
    wa_endpoint: Optional[str] = None
    if raw_wa_env is not None:
        if raw_wa_env.strip():
            wa_endpoint = raw_wa_env.strip()
    elif not resend_api_key and phone:
        # Retrocompatibilidad con despliegues/tests previos que solo usan webhook WhatsApp
        wa_endpoint = DEFAULT_WHATSAPP_WEBHOOK

    whatsapp_sent = False
    wa_status_code: Optional[int] = None
    wa_error: Optional[str] = None

    if wa_endpoint:
        wa_payload = {
            "telefono": phone,
            "mensaje": wa_message,
            "email_destino": recipient_emails[0] if recipient_emails else "",
            "asunto_email": subject,
            "html_email": html_body,
            "origen": "SENTINEL_EASM_ZERO_EXPOSURE",
        }
        try:
            async with httpx.AsyncClient(timeout=25.0) as client:
                wa_resp = await client.post(wa_endpoint, json=wa_payload)
                wa_status_code = wa_resp.status_code
                whatsapp_sent = wa_resp.status_code in (200, 201, 202)
        except Exception as exc:
            wa_error = str(exc)
            logger.warning("Fallo en webhook WhatsApp opcional: %s", type(exc).__name__)

    dispatched = bool(email_sent or whatsapp_sent)

    return {
        "dispatched": dispatched,
        "email_sent": email_sent,
        "email_status": email_status,
        "email_reason": email_reason,
        "resend_id": resend_id,
        "whatsapp_sent": whatsapp_sent,
        "status_code": email_status_code if email_status_code is not None else wa_status_code,
        "error": email_error or wa_error,
        "severity": safe_severity,
        "changes_count": safe_changes_count,
        "confirmed_findings_count": safe_confirmed_count,
        "perimeter_changes_count": safe_perimeter_count,
        "timestamp_utc": timestamp_utc_str,
        "portal_url": safe_portal_url,
        "origen": "SENTINEL_EASM_ZERO_EXPOSURE",
    }
