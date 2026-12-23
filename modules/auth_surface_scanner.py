# modules/auth_surface_scanner.py
"""Fase A: Escáner 100% determinista de Superficie de Autenticación, WAF/Rate-Limit y Origin IP Bypass.

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo stdlib + httpx).
- Solo Lectura Estricta: exclusivamente HTTP GET sin cuerpo, <= 5 RPS por host,
  timeout <= 8s, lectura streaming <= 256 KB y circuit breaker inmediato en 429/503.
- Exclusión Wildcard: 0 peticiones HTTP si is_wildcard == True.
- Cero retención de secretos ni PII: evidencia redactada (KEY=[REDACTED]) y acotada a <= 4 KB.
"""
import asyncio
import hashlib
import ipaddress
import json
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import httpx

USER_AGENT = "SentinelRecon-AuthSurfaceAudit/2.6"

SOFT404_PATH = "/sentinelrecon-soft404-check-9f4c2a1b"
AUTH_PROBE_PATHS: Tuple[str, ...] = (
    "/",
    "/login",
    "/admin",
    "/wp-login.php",
    "/signin",
    "/panel",
    "/cpanel",
)

MAX_RPS_PER_HOST = 5.0
MIN_HOST_INTERVAL_SEC = 1.0 / MAX_RPS_PER_HOST  # 0.2s -> <= 5 RPS
HTTP_TIMEOUT_SEC = 8.0
MAX_BODY_BYTES = 256 * 1024  # 256 KB hard read limit
MAX_EVIDENCE_BYTES = 4 * 1024  # 4 KB max stored evidence
MAX_ORIGIN_BYPASS_IPS = 3

RATE_LIMIT_POSTURE_NOTE = (
    "La ausencia de cabeceras declarativas de rate limiting es una señal de postura "
    "y no prueba concluyente de inexistencia de controles en capa de red o WAF."
)

# Cabeceras IETF y heredadas de Rate Limiting
IETF_RATELIMIT_HEADERS = frozenset({"ratelimit", "ratelimit-policy", "ratelimit-partition"})
LEGACY_RATELIMIT_HEADERS = frozenset(
    {
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "x-rate-limit-limit",
        "x-rate-limit-remaining",
        "x-rate-limit-reset",
        "retry-after",
    }
)

# Rangos IPv4 públicos conocidos de CDNs (excluidos como candidatos de Origin IP Bypass)
KNOWN_CDN_IPV4_CIDRS: Tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # Cloudflare
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        # Fastly
        "151.101.0.0/16",
        "199.232.0.0/16",
        # Sucuri
        "192.88.134.0/23",
        "185.93.228.0/22",
        # Imperva / Incapsula
        "199.83.128.0/21",
        "198.143.32.0/19",
        "149.126.72.0/21",
        "45.64.64.0/22",
        "107.154.0.0/16",
    )
)
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

# Patrones de redacción de secretos y PII en memoria (Invariant #4)
SECRET_KV_REGEX = re.compile(
    r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|authorization|session[_-]?id|cookie|client[_-]?secret)"
    r"\s*([=:])\s*([^\s,;\"'&>]+)"
)
JWT_REGEX = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
EMAIL_PII_REGEX = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


# =====================================================================
# 1. Sanitización / Redacción en Memoria (<= 4 KB, KEY=[REDACTED])
# =====================================================================

def redact_sensitive_text(text: str, max_len: int = 512) -> str:
    """Redacta secretos, JWTs y PII en memoria y corta longitud máxima."""
    if not text:
        return ""
    s = str(text)
    s = SECRET_KV_REGEX.sub(lambda m: f"{m.group(1).upper()}=[REDACTED]", s)
    s = JWT_REGEX.sub("JWT=[REDACTED]", s)
    s = EMAIL_PII_REGEX.sub("EMAIL=[REDACTED]", s)
    if len(s) > max_len:
        s = s[:max_len] + "...[TRUNCATED]"
    return s


def _redact_recursive(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_sensitive_text(obj)
    if isinstance(obj, list):
        return [_redact_recursive(item) for item in obj[:25]]
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            key_low = key_str.lower()
            if any(sec in key_low for sec in ("password", "secret", "token", "cookie_value", "authorization")):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = _redact_recursive(v)
        return cleaned
    return obj


def sanitize_evidence_payload(payload: Dict[str, Any], max_bytes: int = MAX_EVIDENCE_BYTES) -> Dict[str, Any]:
    """Garantiza redacción en memoria y tope duro de 4 KB para evidencia persistida."""
    redacted = _redact_recursive(payload or {})
    encoded = json.dumps(redacted, ensure_ascii=False, sort_keys=True).encode("utf-8")
    if len(encoded) <= max_bytes:
        return redacted

    # Recorte determinista si supera 4 KB
    compact: Dict[str, Any] = {}
    for k, v in redacted.items():
        candidate = {**compact, k: v}
        if len(json.dumps(candidate, ensure_ascii=False, sort_keys=True).encode("utf-8")) <= max_bytes - 48:
            compact[k] = v
        else:
            compact["evidence_truncated"] = True
            break
    return compact


# =====================================================================
# 2. Parser HTML Estricto (stdlib HTMLParser, ignora comments/script/style)
# =====================================================================

class _AuthHTMLParser(HTMLParser):
    """Detecta <input type="password">, <title>, enlaces y formularios ignorando script/style/comentarios."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._ignored_tag_depth = 0
        self._in_title = False
        self.title_parts: List[str] = []
        self.password_inputs_count = 0
        self.links: List[str] = []
        self.form_actions: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            self._ignored_tag_depth += 1
            return

        if self._ignored_tag_depth > 0:
            return

        if t == "title":
            self._in_title = True
            return

        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if t == "input":
            if attr_map.get("type", "").lower() == "password":
                self.password_inputs_count += 1
        elif t == "a":
            href = attr_map.get("href", "")
            if href and len(self.links) < 100:
                self.links.append(href)
        elif t == "form":
            action = attr_map.get("action", "")
            if action and len(self.form_actions) < 30:
                self.form_actions.append(action)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in ("script", "style"):
            return
        if self._ignored_tag_depth > 0:
            return
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style") and self._ignored_tag_depth > 0:
            self._ignored_tag_depth -= 1
            return
        if t == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._ignored_tag_depth > 0:
            return
        if self._in_title and data:
            self.title_parts.append(data)

    def handle_comment(self, data: str) -> None:
        # Comentarios HTML ignorados deliberadamente para evitar falsos positivos
        return

    @property
    def title(self) -> str:
        return " ".join("".join(self.title_parts).split()).strip()


def parse_html_auth_signals(html_text: str) -> Dict[str, Any]:
    parser = _AuthHTMLParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    return {
        "title": parser.title[:200],
        "has_password_input": parser.password_inputs_count > 0,
        "password_inputs_count": parser.password_inputs_count,
        "links": parser.links,
        "form_actions": parser.form_actions,
    }


# =====================================================================
# 3. Parser RFC 7617 / RFC 9110 para WWW-Authenticate (sin split(",") ingenuo)
# =====================================================================

def _split_top_level_commas(raw: str) -> List[str]:
    """Divide por comas respetando cadenas entre comillas y escapes backslash (RFC 9110)."""
    parts: List[str] = []
    buf: List[str] = []
    in_quotes = False
    escaped = False

    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_quotes:
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            continue
        if ch == "," and not in_quotes:
            segment = "".join(buf).strip()
            if segment:
                parts.append(segment)
            buf = []
            continue
        buf.append(ch)

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_auth_param(segment: str) -> Optional[Tuple[str, str]]:
    """Parsea key=value o key=\"quoted value\" sin romper comillas escapadas."""
    m = re.match(r"^([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s*=\s*(.*)$", segment.strip())
    if not m:
        return None
    key = m.group(1).lower()
    raw_val = m.group(2).strip()
    if len(raw_val) >= 2 and raw_val.startswith('"') and raw_val.endswith('"'):
        inner = raw_val[1:-1]
        val = re.sub(r'\\(.)', r'\1', inner)
    else:
        val = raw_val
    return key, val


def parse_www_authenticate_challenges(header_values: List[str]) -> List[Dict[str, Any]]:
    """Parsea una o más cabeceras WWW-Authenticate conforme a RFC 7617 / RFC 9110.

    Soporta múltiples desafíos en una misma línea, parámetros con comas dentro de comillas
    y esquemas case-insensitive.
    """
    challenges: List[Dict[str, Any]] = []
    token_re = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

    for raw_header in header_values or []:
        if not raw_header or not isinstance(raw_header, str):
            continue
        segments = _split_top_level_commas(raw_header)
        current: Optional[Dict[str, Any]] = None

        for seg in segments:
            # Caso 1: auth-param del desafío actual (empieza por key=val sin espacio antes de '=')
            first_token_has_eq = "=" in seg.split(None, 1)[0]
            if first_token_has_eq:
                param = _parse_auth_param(seg)
                if param and current is not None:
                    current["params"][param[0]] = param[1]
                continue

            # Caso 2: nuevo auth-scheme (ej. "Basic", "Basic realm=...", "Digest realm=...")
            tokens = seg.split(None, 1)
            scheme_raw = tokens[0].strip()
            if not token_re.fullmatch(scheme_raw):
                continue

            current = {"scheme": scheme_raw.lower(), "params": {}}
            challenges.append(current)

            if len(tokens) > 1:
                rest = tokens[1].strip()
                param = _parse_auth_param(rest)
                if param:
                    current["params"][param[0]] = param[1]
                elif rest:
                    current["token68"] = rest

    return challenges


# =====================================================================
# 4. Firmas Pasivas: 6 Paneles, 7 WAF/CDNs, Rate-Limit, HSTS RFC 6797, SSO
# =====================================================================

def _extract_cookie_names(headers: httpx.Headers) -> Set[str]:
    """Extrae únicamente los NOMBRES de cookies Set-Cookie (nunca valores)."""
    names: Set[str] = set()
    try:
        cookie_headers = headers.get_list("set-cookie")
    except Exception:
        raw = headers.get("set-cookie")
        cookie_headers = [raw] if raw else []

    for raw_cookie in cookie_headers:
        if not raw_cookie:
            continue
        first_part = raw_cookie.split(";", 1)[0]
        if "=" in first_part:
            name = first_part.split("=", 1)[0].strip().lower()
            if name:
                names.add(name)
    return names


def detect_admin_panels(
    title: str,
    headers_lower: Dict[str, str],
    cookie_names: Set[str],
    body_text: str,
) -> List[str]:
    """Identifica de forma 100% pasiva los 6 paneles soportados."""
    detected: List[str] = []
    t_low = (title or "").lower()
    b_low = (body_text or "").lower()
    server_low = headers_lower.get("server", "").lower()

    # 1. phpMyAdmin
    if (
        "phpmyadmin" in t_low
        or any(c == "phpmyadmin" or c.startswith("pma_") for c in cookie_names)
        or "pma_navigation" in b_low
        or "pma_username" in b_low
        or "phpmyadmin" in b_low
    ):
        detected.append("phpMyAdmin")

    # 2. Grafana
    if (
        "grafana" in t_low
        or any(k.startswith("x-grafana") for k in headers_lower)
        or "grafana_session" in cookie_names
        or "window.grafanabootdata" in b_low
        or "grafana-app" in b_low
    ):
        detected.append("Grafana")

    # 3. Jenkins
    if (
        "x-jenkins" in headers_lower
        or "x-hudson" in headers_lower
        or "[jenkins]" in t_low
        or "j_acegi_security_check" in b_low
        or "jenkins-head-icon" in b_low
    ):
        detected.append("Jenkins")

    # 4. Portainer
    if (
        "portainer" in t_low
        or any("portainer" in c for c in cookie_names)
        or "portainer-app" in b_low
        or 'ng-app="portainer"' in b_low
        or "portainer.io" in b_low
    ):
        detected.append("Portainer")

    # 5. Roundcube
    if (
        "roundcube" in t_low
        or any(c.startswith("roundcube_sess") for c in cookie_names)
        or "rcmail.init" in b_low
        or "roundcube webmail" in b_low
    ):
        detected.append("Roundcube")

    # 6. cPanel
    if (
        "cpsrvd" in server_low
        or "cpanel" in t_low
        or "whm login" in t_low
        or any(c in ("cprelogin", "cpsession") for c in cookie_names)
        or "cpanel_login" in b_low
        or "/cpanelwebcall" in b_low
    ):
        detected.append("cPanel")

    return detected


def detect_waf_cdn(
    headers_lower: Dict[str, str],
    cookie_names: Set[str],
) -> Dict[str, Any]:
    """Fingerprinting 100% pasivo de 7 proveedores WAF/CDN."""
    providers: List[str] = []
    signals: List[str] = []
    server_low = headers_lower.get("server", "").lower()
    via_low = headers_lower.get("via", "").lower()
    x_cdn_low = headers_lower.get("x-cdn", "").lower()
    x_served_by = headers_lower.get("x-served-by", "").lower()

    # 1. Cloudflare
    if (
        "cf-ray" in headers_lower
        or "cf-cache-status" in headers_lower
        or "cloudflare" in server_low
        or any(c in ("__cf_bm", "cf_clearance") for c in cookie_names)
    ):
        providers.append("Cloudflare")
        signals.append("cloudflare_headers")

    # 2. AWS CloudFront/WAF
    if (
        "x-amz-cf-id" in headers_lower
        or "x-amz-cf-pop" in headers_lower
        or any(k.startswith("x-amzn-waf") for k in headers_lower)
        or "cloudfront" in server_low
        or "cloudfront" in via_low
    ):
        providers.append("AWS CloudFront/WAF")
        signals.append("aws_cloudfront_waf_headers")

    # 3. Akamai
    if (
        "akamai-grn" in headers_lower
        or "akamai-origin-hop" in headers_lower
        or any(k.startswith("x-akamai") for k in headers_lower)
        or "akamaighost" in server_low
        or "x-check-cacheable" in headers_lower
    ):
        providers.append("Akamai")
        signals.append("akamai_headers")

    # 4. Sucuri
    if (
        "x-sucuri-id" in headers_lower
        or "x-sucuri-cache" in headers_lower
        or "sucuri" in server_low
    ):
        providers.append("Sucuri")
        signals.append("sucuri_headers")

    # 5. Imperva
    if (
        "x-iinfo" in headers_lower
        or "imperva" in x_cdn_low
        or "incapsula" in x_cdn_low
        or any(c.startswith("incap_ses_") or c.startswith("visid_incap_") for c in cookie_names)
    ):
        providers.append("Imperva")
        signals.append("imperva_headers")

    # 6. Azure Front Door
    if (
        "x-azure-ref" in headers_lower
        or "x-fd-healthprobe" in headers_lower
        or "x-msedge-ref" in headers_lower
    ):
        providers.append("Azure Front Door")
        signals.append("azure_front_door_headers")

    # 7. Fastly
    if (
        "x-fastly-request-id" in headers_lower
        or "fastly-restarts" in headers_lower
        or (x_served_by.startswith("cache-") and "varnish" in via_low)
    ):
        providers.append("Fastly")
        signals.append("fastly_headers")

    if not providers:
        return {
            "detected": False,
            "provider": None,
            "providers": [],
            "status": "sin WAF/CDN visible",
            "signals": [],
        }

    return {
        "detected": True,
        "provider": providers[0],
        "providers": providers,
        "status": providers[0],
        "signals": signals,
    }


def detect_rate_limit_headers(headers_lower: Dict[str, str]) -> Dict[str, Any]:
    """Detecta cabeceras IETF y heredadas declarativas de Rate Limiting."""
    ietf_found = sorted([h for h in IETF_RATELIMIT_HEADERS if h in headers_lower])
    legacy_found = sorted([h for h in LEGACY_RATELIMIT_HEADERS if h in headers_lower])
    all_found = sorted(list(set(ietf_found + legacy_found)))
    return {
        "present": len(all_found) > 0,
        "ietf_headers": ietf_found,
        "legacy_headers": legacy_found,
        "headers_found": all_found,
        "posture_note": RATE_LIMIT_POSTURE_NOTE,
    }


def parse_hsts_rfc6797(header_value: Optional[str], scheme: str) -> Dict[str, Any]:
    """Evalúa HSTS según RFC 6797: solo válido sobre HTTPS y con max-age > 0."""
    if scheme.lower() != "https" or not header_value:
        return {
            "enabled": False,
            "max_age": None,
            "include_subdomains": False,
            "preload": False,
        }

    m_age = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?', header_value, re.IGNORECASE)
    if not m_age:
        return {
            "enabled": False,
            "max_age": None,
            "include_subdomains": False,
            "preload": False,
        }

    max_age = int(m_age.group(1))
    low = header_value.lower()
    return {
        "enabled": max_age > 0,
        "max_age": max_age,
        "include_subdomains": "includesubdomains" in low,
        "preload": "preload" in low,
    }


def detect_sso_signals(
    location_header: str,
    links: List[str],
    form_actions: List[str],
    body_text: str,
) -> List[str]:
    """Detecta proveedores e indicadores SSO (Google, Entra, Okta, Auth0, Cognito, SAML/OIDC)."""
    blob_parts = [location_header or ""] + list(links or []) + list(form_actions or [])
    urls_blob = " ".join(blob_parts).lower()
    body_low = (body_text or "").lower()
    combined = f"{urls_blob} {body_low}"

    providers: List[str] = []
    checks = (
        ("Google", ("accounts.google.com/o/oauth2", "accounts.google.com/signin", "accounts.google.com/gsi")),
        ("Microsoft Entra", ("login.microsoftonline.com", "login.windows.net", "login.live.com/oauth20")),
        ("Okta", (".okta.com", ".oktapreview.com", "okta-signin")),
        ("Auth0", (".auth0.com", "auth0-lock")),
        ("AWS Cognito", (".amazoncognito.com", "cognito-idp")),
    )
    for label, markers in checks:
        if any(marker in combined for marker in markers):
            providers.append(label)

    # SAML / OIDC genéricos en Location, enlaces o formularios
    if re.search(
        r"(/saml\b|/saml2\b|/sso\b|/oauth2?/authorize|/oidc\b|samlrequest=|openid-connect|sign in with sso|iniciar sesi[oó]n con sso)",
        combined,
        re.IGNORECASE,
    ):
        if "SAML/OIDC" not in providers:
            providers.append("SAML/OIDC")

    return providers


def classify_auth_type(
    basic_auth_detected: bool,
    has_local_password_form: bool,
    sso_providers: List[str],
    detected_panels: List[str],
) -> str:
    """Clasifica superficie en basic_auth, sso_only, hybrid, local_only o none."""
    if basic_auth_detected:
        return "basic_auth"
    has_sso = len(sso_providers) > 0
    has_local = has_local_password_form or (len(detected_panels) > 0 and not has_sso)
    if has_sso and has_local:
        return "hybrid"
    if has_sso:
        return "sso_only"
    if has_local:
        return "local_only"
    return "none"


# =====================================================================
# 5. Selección Pasiva de IPs para Origin IP Bypass (anti-SSRF y anti-CDN)
# =====================================================================

def extract_spf_ipv4_hosts(spf_record: Optional[str]) -> List[str]:
    """Extrae IPs individuales ip4:<ip> o ip4:<ip>/32 desde un registro SPF (sin expandir rangos)."""
    if not spf_record:
        return []
    found: List[str] = []
    for match in re.finditer(r"\bip4:([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/(\d{1,2}))?\b", spf_record, re.IGNORECASE):
        ip_str = match.group(1)
        prefix = match.group(2)
        if prefix is not None and prefix != "32":
            continue
        if ip_str not in found:
            found.append(ip_str)
    return found


def is_valid_origin_candidate_ip(ip_str: str, edge_ips: Optional[Set[str]] = None) -> bool:
    """Valida que una IP sea pública, global, no privada/reservada, no CDN y distinta a la IP edge."""
    clean = (ip_str or "").strip()
    if not clean:
        return False
    if edge_ips and clean in edge_ips:
        return False
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return False

    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in CGNAT_NETWORK:
            return False
        for cdn_net in KNOWN_CDN_IPV4_CIDRS:
            if ip_obj in cdn_net:
                return False

    return True


def collect_origin_candidate_ips(
    tenant_candidate_ips: Optional[List[str]] = None,
    spf_record: Optional[str] = None,
    historical_ips: Optional[List[str]] = None,
    edge_ips: Optional[Set[str]] = None,
    max_candidates: int = MAX_ORIGIN_BYPASS_IPS,
) -> List[str]:
    """Recolecta pasivamente hasta 3 IPs públicas candidatas del mismo tenant."""
    ordered_raw: List[str] = []
    for source_list in (
        tenant_candidate_ips or [],
        extract_spf_ipv4_hosts(spf_record),
        historical_ips or [],
    ):
        for ip in source_list:
            if ip and ip not in ordered_raw:
                ordered_raw.append(ip)

    valid: List[str] = []
    for ip in ordered_raw:
        if is_valid_origin_candidate_ip(ip, edge_ips=edge_ips):
            valid.append(ip)
            if len(valid) >= max_candidates:
                break
    return valid


# =====================================================================
# 6. Guardián de Tráfico por Host (<= 5 RPS, 8s, 256 KB, Circuit Breaker)
# =====================================================================

class _HostTrafficGuard:
    """Impone <= 5 RPS por host, lectura <= 256 KB, solo GET y circuit breaker en 429/503."""

    def __init__(
        self,
        min_interval: float = MIN_HOST_INTERVAL_SEC,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.min_interval = float(min_interval)
        self.clock_fn = clock_fn
        self.sleep_fn = sleep_fn
        self.last_request_ts: Dict[str, float] = {}
        self.tripped_hosts: Dict[str, int] = {}
        self.requests_sent = 0
        self.bytes_read_total = 0

    def is_tripped(self, host: str) -> bool:
        return host in self.tripped_hosts

    def wait_for_slot(self, host: str) -> None:
        now = self.clock_fn()
        last = self.last_request_ts.get(host)
        if last is not None:
            elapsed = now - last
            if elapsed < self.min_interval:
                self.sleep_fn(self.min_interval - elapsed)
        self.last_request_ts[host] = self.clock_fn()

    def safe_get(
        self,
        client: httpx.Client,
        host_key: str,
        url: str,
        extra_headers: Optional[Dict[str, str]] = None,
        extensions: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Ejecuta estrictamente un GET sin cuerpo con streaming acotado a 256 KB."""
        if self.is_tripped(host_key):
            return None

        self.wait_for_slot(host_key)
        self.requests_sent += 1

        req_headers = {"User-Agent": USER_AGENT}
        if extra_headers:
            req_headers.update(extra_headers)

        try:
            with client.stream(
                "GET",
                url,
                headers=req_headers,
                extensions=extensions or None,
            ) as resp:
                chunks: List[bytes] = []
                total_read = 0
                truncated = False
                for chunk in resp.iter_bytes(chunk_size=16384):
                    if not chunk:
                        continue
                    remaining = MAX_BODY_BYTES - total_read
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_read += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)

                raw_bytes = b"".join(chunks)
                self.bytes_read_total += total_read

                if resp.status_code in (429, 503):
                    self.tripped_hosts[host_key] = resp.status_code

                headers_lower = {k.lower(): v.strip() for k, v in resp.headers.items()}
                try:
                    www_auth_values = resp.headers.get_list("www-authenticate")
                except Exception:
                    raw_wa = resp.headers.get("www-authenticate")
                    www_auth_values = [raw_wa] if raw_wa else []

                cookie_names = _extract_cookie_names(resp.headers)
                text_body = raw_bytes.decode("utf-8", errors="replace")

                return {
                    "url": url,
                    "status_code": resp.status_code,
                    "headers_lower": headers_lower,
                    "www_authenticate_raw": www_auth_values,
                    "cookie_names": cookie_names,
                    "body_text": text_body,
                    "body_len": total_read,
                    "body_truncated": truncated,
                }
        except Exception:
            return None


def _normalized_body_hash(body_text: str, probed_path: str) -> str:
    """Calcula hash normalizado eliminando el path sondeado y espacios variables."""
    cleaned = (body_text or "").replace(probed_path, "")
    cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
    return hashlib.sha256(cleaned.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _is_soft404_response(
    resp: Dict[str, Any],
    html_signals: Dict[str, Any],
    probed_path: str,
    baseline: Optional[Dict[str, Any]],
) -> bool:
    """Descarta 404/410 reales y falsos positivos Soft-404 / modales globales SPA."""
    status = resp["status_code"]
    if status in (404, 410):
        return True

    if not baseline:
        return False

    base_status = baseline["status_code"]
    if base_status in (404, 410):
        return False

    if status != base_status:
        return False

    curr_hash = _normalized_body_hash(resp["body_text"], probed_path)
    if curr_hash == baseline["norm_hash"]:
        return True

    base_len = baseline["body_len"]
    curr_len = resp["body_len"]
    if base_len > 0:
        rel_diff = abs(curr_len - base_len) / float(base_len)
        if (
            rel_diff <= 0.05
            and html_signals["title"] == baseline["title"]
            and html_signals["has_password_input"] == baseline["has_password_input"]
        ):
            return True

    return False


# =====================================================================
# 7. Orquestador de Escaneo por Activo (scan_auth_surface)
# =====================================================================

def scan_auth_surface(
    subdomain: str,
    is_wildcard: bool = False,
    tenant_candidate_ips: Optional[List[str]] = None,
    spf_record: Optional[str] = None,
    historical_ips: Optional[List[str]] = None,
    edge_ips: Optional[Set[str]] = None,
    transport: Optional[httpx.BaseTransport] = None,
    min_interval: float = MIN_HOST_INTERVAL_SEC,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Audita de forma estrictamente solo lectura (GET) la superficie de autenticación de un activo."""
    clean_sub = (subdomain or "").strip().lower().rstrip(".")
    checked_at = datetime.now(timezone.utc).isoformat()

    # Invariante #3: 0 peticiones HTTP en activos Wildcard DNS
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "requests_sent": 0,
            "auth_surface_detected": False,
            "auth_type": "none",
            "basic_auth_detected": False,
            "exposed_over_http": False,
            "enforces_https": False,
            "hsts_enabled": False,
            "waf_cdn_detected": False,
            "waf_cdn_provider": None,
            "waf_cdn_status": "sin WAF/CDN visible",
            "rate_limit_headers_present": False,
            "rate_limit_headers_found": [],
            "rate_limit_posture_note": RATE_LIMIT_POSTURE_NOTE,
            "detected_panels": [],
            "sso_providers": [],
            "origin_ip_bypass": {"checked": False, "confirmed": False, "origin_ip": None},
            "checked_at": checked_at,
        }

    guard = _HostTrafficGuard(min_interval=min_interval, clock_fn=clock_fn, sleep_fn=sleep_fn)

    all_waf_providers: List[str] = []
    all_ratelimit_ietf: Set[str] = set()
    all_ratelimit_legacy: Set[str] = set()
    detected_panels: Set[str] = set()
    sso_providers: Set[str] = set()
    http_auth_paths: List[str] = []
    https_auth_paths: List[str] = []
    basic_auth_paths: List[str] = []
    basic_auth_challenges: List[Dict[str, Any]] = []

    has_local_password_form = False
    basic_auth_detected = False
    exposed_over_http = False
    http_reachable = False
    https_reachable = False
    http_redirects_to_https = False
    hsts_info: Dict[str, Any] = {
        "enabled": False,
        "max_age": None,
        "include_subdomains": False,
        "preload": False,
    }

    https_root_fingerprint: Optional[Dict[str, Any]] = None
    oidc_discovered = False

    client_kwargs: Dict[str, Any] = {
        "verify": False,
        "follow_redirects": False,
        "timeout": HTTP_TIMEOUT_SEC,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    with httpx.Client(**client_kwargs) as client:
        for scheme in ("https", "http"):
            if guard.is_tripped(clean_sub):
                break

            # Paso 1: Calibración Soft-404 (1 GET por esquema)
            cal_url = f"{scheme}://{clean_sub}{SOFT404_PATH}"
            cal_resp = guard.safe_get(client, clean_sub, cal_url)
            if cal_resp is None:
                continue

            if scheme == "https":
                https_reachable = True
            else:
                http_reachable = True

            # Extraer señales perimetrales pasivas de la calibración
            waf_cal = detect_waf_cdn(cal_resp["headers_lower"], cal_resp["cookie_names"])
            for p in waf_cal["providers"]:
                if p not in all_waf_providers:
                    all_waf_providers.append(p)
            rl_cal = detect_rate_limit_headers(cal_resp["headers_lower"])
            all_ratelimit_ietf.update(rl_cal["ietf_headers"])
            all_ratelimit_legacy.update(rl_cal["legacy_headers"])

            if scheme == "https" and not hsts_info["enabled"]:
                hsts_candidate = parse_hsts_rfc6797(
                    cal_resp["headers_lower"].get("strict-transport-security"),
                    "https",
                )
                if hsts_candidate["enabled"]:
                    hsts_info = hsts_candidate

            # Si http:// redirige a https:// en la sonda inicial, verificar solo "/" en http para confirmar
            if scheme == "http" and 300 <= cal_resp["status_code"] < 400:
                loc = cal_resp["headers_lower"].get("location", "")
                if loc.lower().startswith("https://"):
                    http_redirects_to_https = True

            cal_html = parse_html_auth_signals(cal_resp["body_text"])
            baseline = {
                "status_code": cal_resp["status_code"],
                "norm_hash": _normalized_body_hash(cal_resp["body_text"], SOFT404_PATH),
                "body_len": cal_resp["body_len"],
                "title": cal_html["title"],
                "has_password_input": cal_html["has_password_input"],
            }

            if guard.is_tripped(clean_sub):
                break

            # Paso 2: Sondeo de las 7 rutas acotadas
            paths_to_probe = ("/",) if (scheme == "http" and http_redirects_to_https) else AUTH_PROBE_PATHS
            for path in paths_to_probe:
                if guard.is_tripped(clean_sub):
                    break

                url = f"{scheme}://{clean_sub}{path}"
                resp = guard.safe_get(client, clean_sub, url)
                if resp is None:
                    continue

                headers_low = resp["headers_lower"]
                status_code = resp["status_code"]
                location = headers_low.get("location", "")

                # Señales WAF/CDN y Rate-Limit en cada respuesta
                waf_r = detect_waf_cdn(headers_low, resp["cookie_names"])
                for p in waf_r["providers"]:
                    if p not in all_waf_providers:
                        all_waf_providers.append(p)
                rl_r = detect_rate_limit_headers(headers_low)
                all_ratelimit_ietf.update(rl_r["ietf_headers"])
                all_ratelimit_legacy.update(rl_r["legacy_headers"])

                # HSTS (RFC 6797: solo en HTTPS con max-age > 0)
                if scheme == "https" and not hsts_info["enabled"]:
                    hsts_cand = parse_hsts_rfc6797(headers_low.get("strict-transport-security"), "https")
                    if hsts_cand["enabled"]:
                        hsts_info = hsts_cand

                # Redirección HTTP -> HTTPS
                if scheme == "http" and 300 <= status_code < 400 and location.lower().startswith("https://"):
                    http_redirects_to_https = True
                    continue

                html_sig = parse_html_auth_signals(resp["body_text"])

                # Guardar huella de HTTPS "/" para comparación de Origin IP Bypass
                if scheme == "https" and path == "/" and https_root_fingerprint is None:
                    https_root_fingerprint = {
                        "status_code": status_code,
                        "title": html_sig["title"],
                        "norm_hash": _normalized_body_hash(resp["body_text"], "/"),
                        "has_password_input": html_sig["has_password_input"],
                        "panels": detect_admin_panels(
                            html_sig["title"],
                            headers_low,
                            resp["cookie_names"],
                            resp["body_text"],
                        ),
                    }

                # Detección de 401 WWW-Authenticate: Basic (RFC 7617 / 9110)
                path_has_basic = False
                if status_code == 401 and resp["www_authenticate_raw"]:
                    challenges = parse_www_authenticate_challenges(resp["www_authenticate_raw"])
                    for ch in challenges:
                        if ch["scheme"] == "basic":
                            path_has_basic = True
                            basic_auth_detected = True
                            if path not in basic_auth_paths:
                                basic_auth_paths.append(path)
                            safe_realm = redact_sensitive_text(ch["params"].get("realm", ""), max_len=80)
                            basic_auth_challenges.append(
                                {
                                    "scheme": "basic",
                                    "path": path,
                                    "scheme_proto": scheme,
                                    "realm": safe_realm,
                                    "note": "HTTP Basic Auth sin soporte nativo de 2FA",
                                }
                            )

                # Detección SSO en redirecciones 3xx (antes de descartar por Soft-404)
                sso_found = detect_sso_signals(
                    location_header=location,
                    links=html_sig["links"],
                    form_actions=html_sig["form_actions"],
                    body_text=resp["body_text"],
                )

                # Descartar 404/410 y Soft-404 (salvo que haya 401 Basic Auth o redirección SSO real)
                if not path_has_basic and not (300 <= status_code < 400 and sso_found):
                    if _is_soft404_response(resp, html_sig, path, baseline):
                        continue

                panels_here = detect_admin_panels(
                    html_sig["title"],
                    headers_low,
                    resp["cookie_names"],
                    resp["body_text"],
                )
                detected_panels.update(panels_here)
                sso_providers.update(sso_found)

                path_is_auth = (
                    path_has_basic
                    or html_sig["has_password_input"]
                    or len(panels_here) > 0
                    or len(sso_found) > 0
                )

                if html_sig["has_password_input"]:
                    has_local_password_form = True

                if path_is_auth:
                    if scheme == "http":
                        exposed_over_http = True
                        if path not in http_auth_paths:
                            http_auth_paths.append(path)
                    else:
                        if path not in https_auth_paths:
                            https_auth_paths.append(path)

        # Paso 3: Sonda pasiva OIDC (/.well-known/openid-configuration) sobre HTTPS si no está cortado
        if https_reachable and not guard.is_tripped(clean_sub):
            oidc_url = f"https://{clean_sub}/.well-known/openid-configuration"
            oidc_resp = guard.safe_get(client, clean_sub, oidc_url)
            if oidc_resp and oidc_resp["status_code"] == 200:
                try:
                    oidc_json = json.loads(oidc_resp["body_text"])
                    if isinstance(oidc_json, dict) and (
                        oidc_json.get("authorization_endpoint") or oidc_json.get("issuer")
                    ):
                        oidc_discovered = True
                        sso_providers.add("SAML/OIDC")
                        issuer_str = str(oidc_json.get("issuer") or "")
                        for prov in detect_sso_signals(issuer_str, [], [], issuer_str):
                            sso_providers.add(prov)
                except Exception:
                    pass

        # Paso 4: Origin IP Bypass (EXCLUSIVAMENTE cuando hay WAF/CDN detectado)
        waf_cdn_detected = len(all_waf_providers) > 0
        origin_bypass_result: Dict[str, Any] = {
            "checked": False,
            "confirmed": False,
            "origin_ip": None,
            "candidates_checked": [],
            "status_code": None,
            "match_reason": None,
        }

        if waf_cdn_detected:
            candidate_ips = collect_origin_candidate_ips(
                tenant_candidate_ips=tenant_candidate_ips,
                spf_record=spf_record,
                historical_ips=historical_ips,
                edge_ips=edge_ips,
                max_candidates=MAX_ORIGIN_BYPASS_IPS,
            )
            if candidate_ips:
                origin_bypass_result["checked"] = True
                for cand_ip in candidate_ips:
                    if guard.is_tripped(cand_ip):
                        continue
                    origin_bypass_result["candidates_checked"].append(cand_ip)
                    direct_url = f"https://{cand_ip}/"
                    direct_resp = guard.safe_get(
                        client,
                        cand_ip,
                        direct_url,
                        extra_headers={"Host": clean_sub},
                        extensions={"sni_hostname": clean_sub},
                    )
                    if not direct_resp:
                        continue

                    if direct_resp["status_code"] not in (200, 301, 302, 303, 307, 308, 401):
                        continue

                    # Debe responder SIN las cabeceras del WAF/CDN (confirmando evasión del edge)
                    direct_waf = detect_waf_cdn(direct_resp["headers_lower"], direct_resp["cookie_names"])
                    if direct_waf["detected"]:
                        continue

                    direct_html = parse_html_auth_signals(direct_resp["body_text"])
                    direct_hash = _normalized_body_hash(direct_resp["body_text"], "/")
                    direct_panels = detect_admin_panels(
                        direct_html["title"],
                        direct_resp["headers_lower"],
                        direct_resp["cookie_names"],
                        direct_resp["body_text"],
                    )

                    match_reason: Optional[str] = None
                    if https_root_fingerprint:
                        if direct_hash == https_root_fingerprint["norm_hash"]:
                            match_reason = "body_hash_match"
                        elif (
                            direct_html["title"]
                            and https_root_fingerprint["title"]
                            and direct_html["title"] == https_root_fingerprint["title"]
                        ):
                            match_reason = "html_title_match"
                        elif direct_panels and set(direct_panels).intersection(set(https_root_fingerprint["panels"])):
                            match_reason = "admin_panel_match"
                        elif direct_resp["status_code"] == 401 and https_root_fingerprint["status_code"] == 401:
                            match_reason = "http_401_match"
                        elif direct_html["has_password_input"] and https_root_fingerprint["has_password_input"]:
                            match_reason = "password_form_match"

                    if match_reason:
                        origin_bypass_result.update(
                            {
                                "confirmed": True,
                                "origin_ip": cand_ip,
                                "status_code": direct_resp["status_code"],
                                "match_reason": match_reason,
                            }
                        )
                        break

    sorted_panels = sorted(detected_panels)
    sorted_sso = sorted(sso_providers)
    auth_type = classify_auth_type(
        basic_auth_detected=basic_auth_detected,
        has_local_password_form=has_local_password_form,
        sso_providers=sorted_sso,
        detected_panels=sorted_panels,
    )
    auth_surface_detected = (
        auth_type != "none"
        or len(sorted_panels) > 0
        or len(http_auth_paths) > 0
        or len(https_auth_paths) > 0
        or basic_auth_detected
    )
    enforces_https = bool(
        https_reachable and (not http_reachable or (http_redirects_to_https and not exposed_over_http))
    )

    all_rl_headers = sorted(list(all_ratelimit_ietf | all_ratelimit_legacy))
    waf_provider_primary = all_waf_providers[0] if all_waf_providers else None

    result: Dict[str, Any] = {
        "subdomain": clean_sub,
        "status": "CIRCUIT_BREAKER_TRIPPED" if guard.is_tripped(clean_sub) else "OK",
        "circuit_breaker_tripped": guard.is_tripped(clean_sub),
        "circuit_breaker_status": guard.tripped_hosts.get(clean_sub),
        "requests_sent": guard.requests_sent,
        "auth_surface_detected": auth_surface_detected,
        "auth_type": auth_type,
        "has_local_password_form": has_local_password_form,
        "basic_auth_detected": basic_auth_detected,
        "basic_auth_note": "HTTP Basic Auth sin soporte nativo de 2FA" if basic_auth_detected else None,
        "basic_auth_challenges": basic_auth_challenges[:5],
        "detected_panels": sorted_panels,
        "sso_providers": sorted_sso,
        "oidc_discovered": oidc_discovered,
        "http_auth_paths": http_auth_paths,
        "https_auth_paths": https_auth_paths,
        "basic_auth_paths": basic_auth_paths,
        "exposed_over_http": exposed_over_http,
        "enforces_https": enforces_https,
        "hsts_enabled": bool(hsts_info["enabled"]),
        "hsts_max_age": hsts_info["max_age"],
        "waf_cdn_detected": len(all_waf_providers) > 0,
        "waf_cdn_provider": waf_provider_primary,
        "waf_cdn_providers": all_waf_providers,
        "waf_cdn_status": waf_provider_primary if waf_provider_primary else "sin WAF/CDN visible",
        "rate_limit_headers_present": len(all_rl_headers) > 0,
        "rate_limit_ietf_headers": sorted(list(all_ratelimit_ietf)),
        "rate_limit_legacy_headers": sorted(list(all_ratelimit_legacy)),
        "rate_limit_headers_found": all_rl_headers,
        "rate_limit_posture_note": RATE_LIMIT_POSTURE_NOTE,
        "origin_ip_bypass": origin_bypass_result,
        "checked_at": checked_at,
    }
    return sanitize_evidence_payload(result, max_bytes=MAX_EVIDENCE_BYTES)


async def scan_auth_surface_batch(
    non_wildcard_assets: List[Dict[str, Any]],
    spf_record: Optional[str] = None,
    transport: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Dict[str, Any]]:
    """Ejecuta scan_auth_surface de forma acotada sobre activos no-wildcard de un tenant."""
    # Recolectar pool pasivo de IPs públicas del mismo tenant para posible Origin IP Bypass
    tenant_ips: List[str] = []
    for asset in non_wildcard_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        for ip in asset.get("ips") or []:
            clean_ip = str(ip or "").strip()
            if clean_ip and clean_ip not in tenant_ips:
                tenant_ips.append(clean_ip)

    sem = asyncio.Semaphore(4)

    async def _probe_asset(asset: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        sub = str(asset.get("subdomain") or "").strip().lower().rstrip(".")
        is_wc = asset.get("is_wildcard") is True
        asset_edge_ips = {str(ip).strip() for ip in (asset.get("ips") or []) if str(ip).strip()}
        hist_ips = [str(ip).strip() for ip in (asset.get("historical_ips") or []) if str(ip).strip()]
        async with sem:
            res = await asyncio.to_thread(
                scan_auth_surface,
                sub,
                is_wc,
                tenant_ips,
                spf_record,
                hist_ips,
                asset_edge_ips,
                transport,
            )
            return sub, res

    valid_assets = [
        a for a in (non_wildcard_assets or [])
        if str(a.get("subdomain") or "").strip()
    ]
    pairs = await asyncio.gather(*[_probe_asset(a) for a in valid_assets])
    return {sub: res for sub, res in pairs if sub}
