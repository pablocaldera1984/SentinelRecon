# modules/supply_chain_sri_scanner.py
"""Fase E: Escáner Determinista de Cadena de Suministro Frontend (Subresource Integrity — SRI).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo Python stdlib html.parser + httpx GET + dnspython).
- Solo Lectura Estricta: exclusivamente GET sin cuerpo, <= 5 RPS por host, timeout <= 8s,
  lectura máxima 256 KB y circuit breaker en 429/503.
- Exclusión Wildcard DNS: 0 peticiones HTTP y 0 consultas DNS si is_wildcard == True.
- Cero retención de secretos ni PII: evidencia redactada <= 4 KB.
"""
import asyncio
import re
import time
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from modules.auth_surface_scanner import MAX_EVIDENCE_BYTES, sanitize_evidence_payload
from modules.dangling_dns_scanner import DNSLookupAdapter

USER_AGENT = "SentinelRecon-SupplyChainSRIAudit/2.9"

MAX_RPS_PER_HOST = 5.0
MIN_HOST_INTERVAL_SEC = 1.0 / MAX_RPS_PER_HOST  # 0.2s -> <= 5 RPS
HTTP_TIMEOUT_SEC = 8.0
MAX_BODY_BYTES = 256 * 1024  # 256 KB

# Validación estricta de digests SRI W3C (sha256 / sha384 / sha512 en base64)
SRI_TOKEN_RE = re.compile(r"^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$")
SRI_MIN_B64_LEN = {
    "sha256": 43,
    "sha384": 64,
    "sha512": 86,
}


# =====================================================================
# 1. Parser HTML de <script src="..."> y Parser CSP script-src (Stdlib)
# =====================================================================

class _ExternalScriptHTMLParser(HTMLParser):
    """Extrae etiquetas <script src=...> con atributos integrity y crossorigin."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: List[Dict[str, Any]] = []
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t == "script":
            self._in_script = True
            attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs}
            src = (attr_map.get("src") or "").strip()
            if src and len(self.scripts) < 100:
                self.scripts.append(
                    {
                        "src": src,
                        "integrity": (attr_map.get("integrity") or "").strip(),
                        "has_crossorigin": "crossorigin" in attr_map,
                        "crossorigin": (attr_map.get("crossorigin") or "").strip(),
                    }
                )

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "script":
            self.handle_starttag(tag, attrs)
            self._in_script = False

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self._in_script = False

    def handle_comment(self, data: str) -> None:
        return


def parse_script_tags_from_html(html_text: str) -> List[Dict[str, Any]]:
    parser = _ExternalScriptHTMLParser()
    try:
        parser.feed(html_text or "")
        parser.close()
    except Exception:
        pass
    return parser.scripts


def extract_csp_script_src_domains(csp_header: Optional[str]) -> List[str]:
    """Extrae los dominios/orígenes permitidos en la directiva script-src de Content-Security-Policy."""
    if not csp_header or not isinstance(csp_header, str):
        return []

    script_src_tokens: List[str] = []
    default_src_tokens: List[str] = []

    for directive in csp_header.split(";"):
        parts = directive.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name == "script-src":
            script_src_tokens = parts[1:]
            break
        if name == "default-src" and not default_src_tokens:
            default_src_tokens = parts[1:]

    tokens = script_src_tokens or default_src_tokens
    domains: List[str] = []
    for tok in tokens:
        clean = tok.strip()
        if not clean or clean.startswith("'") or clean.endswith(":"):
            continue
        if clean == "*":
            if "*" not in domains:
                domains.append("*")
            continue
        parsed = urlparse(clean if "://" in clean else f"https://{clean}")
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if host and host not in domains:
            domains.append(host)

    return domains[:30]


def validate_sri_integrity(integrity_value: Optional[str], has_crossorigin: bool) -> Dict[str, Any]:
    """Evalúa si un script cumple SRI válido (sha256-/sha384-/sha512- + crossorigin)."""
    raw = (integrity_value or "").strip()
    valid_hashes: List[str] = []
    if raw:
        for token in raw.split():
            m = SRI_TOKEN_RE.match(token.strip())
            if not m:
                continue
            alg, b64_part = m.group(1), m.group(2)
            if len(b64_part) >= SRI_MIN_B64_LEN[alg]:
                valid_hashes.append(alg)

    has_valid_integrity = len(valid_hashes) > 0
    sri_valid = bool(has_valid_integrity and has_crossorigin)
    return {
        "has_valid_integrity": has_valid_integrity,
        "has_crossorigin": bool(has_crossorigin),
        "algorithms": sorted(set(valid_hashes)),
        "sri_valid": sri_valid,
    }


def _extract_external_scripts(page_url: str, page_host: str, script_tags: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    clean_origin_host = page_host.strip().lower().rstrip(".")
    external: List[Dict[str, Any]] = []
    seen_urls: Set[str] = set()

    for tag in script_tags:
        raw_src = (tag.get("src") or "").strip()
        if not raw_src or raw_src.lower().startswith(("javascript:", "data:", "blob:")):
            continue
        resolved_url = urljoin(page_url, raw_src)
        parsed = urlparse(resolved_url)
        if parsed.scheme not in ("http", "https"):
            continue
        script_host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not script_host or script_host == clean_origin_host:
            continue

        # Eliminar query/fragment al almacenar evidencia para evitar PII o tokens en URLs
        sanitized_url = f"{parsed.scheme}://{script_host}{parsed.path}"
        if sanitized_url in seen_urls:
            continue
        seen_urls.add(sanitized_url)

        sri_eval = validate_sri_integrity(tag.get("integrity"), bool(tag.get("has_crossorigin")))
        external.append(
            {
                "script_url": sanitized_url,
                "script_domain": script_host,
                **sri_eval,
            }
        )
    return external


# =====================================================================
# 2. Resolución DNS Solo Lectura del Dominio Externo
# =====================================================================

def _check_external_domain_dns_status(domain: str, dns_adapter: DNSLookupAdapter) -> str:
    """Retorna 'NXDOMAIN', 'RESOLVED' o 'OTHER' sin reclamar ni expandir wildcards."""
    clean = (domain or "").strip().lower().rstrip(".")
    if not clean or clean.startswith("*."):
        return "OTHER"

    a_status, a_vals = dns_adapter.resolve_records(clean, "A")
    if a_vals:
        return "RESOLVED"
    aaaa_status, aaaa_vals = dns_adapter.resolve_records(clean, "AAAA")
    if aaaa_vals:
        return "RESOLVED"

    if a_status == "NXDOMAIN" or aaaa_status == "NXDOMAIN":
        return "NXDOMAIN"

    # Revisar si CNAME apunta a un destino NXDOMAIN
    c_status, c_vals = dns_adapter.resolve_records(clean, "CNAME")
    if c_status == "OK" and c_vals:
        target = str(c_vals[0]).strip().lower().rstrip(".")
        if target and target != clean:
            ta_status, ta_vals = dns_adapter.resolve_records(target, "A")
            taaaa_status, taaaa_vals = dns_adapter.resolve_records(target, "AAAA")
            if ta_vals or taaaa_vals:
                return "RESOLVED"
            if ta_status == "NXDOMAIN" or taaaa_status == "NXDOMAIN":
                return "NXDOMAIN"

    return "OTHER"


# =====================================================================
# 3. Escáner Principal por Activo y Batch Async
# =====================================================================

def scan_supply_chain_sri(
    subdomain: str,
    is_wildcard: bool = False,
    transport: Optional[httpx.BaseTransport] = None,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    min_interval: float = MIN_HOST_INTERVAL_SEC,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Audita scripts externos, SRI (integrity+crossorigin), CSP script-src y dominios muertos (NXDOMAIN)."""
    clean_sub = (subdomain or "").strip().lower().rstrip(".")
    checked_at = datetime.now(timezone.utc).isoformat()

    # Invariante #3: exclusión estricta Wildcard DNS (0 peticiones HTTP / 0 DNS)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "requests_sent": 0,
            "external_scripts_count": 0,
            "csp_script_src_domains": [],
            "findings": [],
            "checked_at": checked_at,
        }

    adapter = dns_adapter or DNSLookupAdapter()
    requests_sent = 0
    last_ts: Optional[float] = None
    tripped = False
    html_body: Optional[str] = None
    page_url: Optional[str] = None
    csp_header: Optional[str] = None

    client_kwargs: Dict[str, Any] = {
        "verify": False,
        "follow_redirects": False,
        "timeout": HTTP_TIMEOUT_SEC,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    with httpx.Client(**client_kwargs) as client:
        for scheme in ("https", "http"):
            if tripped:
                break
            now = clock_fn()
            if last_ts is not None and (now - last_ts) < min_interval:
                sleep_fn(min_interval - (now - last_ts))
            last_ts = clock_fn()
            requests_sent += 1

            url = f"{scheme}://{clean_sub}/"
            try:
                with client.stream("GET", url, headers={"User-Agent": USER_AGENT}) as resp:
                    if resp.status_code in (429, 503):
                        tripped = True
                        break
                    if resp.status_code != 200:
                        continue

                    chunks: List[bytes] = []
                    total_read = 0
                    for chunk in resp.iter_bytes(chunk_size=16384):
                        if not chunk:
                            continue
                        remaining = MAX_BODY_BYTES - total_read
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total_read += remaining
                            break
                        chunks.append(chunk)
                        total_read += len(chunk)

                    headers_lower = {k.lower(): v.strip() for k, v in resp.headers.items()}
                    csp_header = headers_lower.get("content-security-policy")
                    html_body = b"".join(chunks).decode("utf-8", errors="replace")
                    page_url = url
                    break
            except Exception:
                continue

    if tripped:
        return {
            "subdomain": clean_sub,
            "status": "CIRCUIT_BREAKER_TRIPPED",
            "requests_sent": requests_sent,
            "external_scripts_count": 0,
            "csp_script_src_domains": [],
            "findings": [],
            "checked_at": checked_at,
        }

    if html_body is None or page_url is None:
        return {
            "subdomain": clean_sub,
            "status": "UNREACHABLE",
            "requests_sent": requests_sent,
            "external_scripts_count": 0,
            "csp_script_src_domains": [],
            "findings": [],
            "checked_at": checked_at,
        }

    csp_domains = extract_csp_script_src_domains(csp_header)
    script_tags = parse_script_tags_from_html(html_body)
    external_scripts = _extract_external_scripts(page_url, clean_sub, script_tags)

    dns_cache: Dict[str, str] = {}
    dead_scripts_by_domain: Dict[str, List[str]] = {}
    active_missing_sri: List[Dict[str, Any]] = []

    for script in external_scripts:
        if script["sri_valid"]:
            continue

        ext_domain = script["script_domain"]
        if ext_domain not in dns_cache:
            dns_cache[ext_domain] = _check_external_domain_dns_status(ext_domain, adapter)
        dns_status = dns_cache[ext_domain]

        if dns_status == "NXDOMAIN":
            dead_scripts_by_domain.setdefault(ext_domain, []).append(script["script_url"])
        else:
            active_missing_sri.append(
                {
                    "script_domain": ext_domain,
                    "script_url": script["script_url"],
                    "has_valid_integrity": script["has_valid_integrity"],
                    "has_crossorigin": script["has_crossorigin"],
                }
            )

    findings: List[Dict[str, Any]] = []

    # 1. CRITICAL: Script externo sin SRI apuntando a dominio NXDOMAIN / expirado
    for dead_domain, urls in sorted(dead_scripts_by_domain.items()):
        findings.append(
            {
                "code": "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING",
                "severity": "CRITICAL",
                "subdomain": clean_sub,
                "evidence": sanitize_evidence_payload(
                    {
                        "subdomain": clean_sub,
                        "page_url": page_url,
                        "script_domain": dead_domain,
                        "script_urls": urls[:10],
                        "dns_status": "NXDOMAIN",
                        "sri_valid": False,
                        "csp_script_src_domains": csp_domains[:15],
                    },
                    max_bytes=MAX_EVIDENCE_BYTES,
                ),
                "summary": (
                    f"La página '{clean_sub}' carga scripts externos sin SRI desde el dominio inexistente "
                    f"'{dead_domain}' (NXDOMAIN), exponiendo el frontend a secuestro de cadena de suministro."
                ),
            }
        )

    # 2. LOW: Scripts externos activos sin SRI (consolidado por activo como postura)
    if active_missing_sri:
        missing_domains = sorted({item["script_domain"] for item in active_missing_sri})
        findings.append(
            {
                "code": "EXTERNAL_SCRIPT_MISSING_SRI",
                "severity": "LOW",
                "subdomain": clean_sub,
                "evidence": sanitize_evidence_payload(
                    {
                        "subdomain": clean_sub,
                        "page_url": page_url,
                        "missing_sri_count": len(active_missing_sri),
                        "script_domains": missing_domains[:15],
                        "sample_scripts": [item["script_url"] for item in active_missing_sri[:10]],
                        "csp_script_src_domains": csp_domains[:15],
                    },
                    max_bytes=MAX_EVIDENCE_BYTES,
                ),
                "summary": (
                    f"El activo '{clean_sub}' carga {len(active_missing_sri)} script(s) externo(s) activo(s) "
                    f"sin integridad SRI válida ({', '.join(missing_domains[:5])})."
                ),
            }
        )

    return {
        "subdomain": clean_sub,
        "status": "ALERT" if findings else "OK",
        "requests_sent": requests_sent,
        "external_scripts_count": len(external_scripts),
        "csp_script_src_domains": csp_domains,
        "findings": findings,
        "checked_at": checked_at,
    }


async def scan_supply_chain_sri_batch(
    non_wildcard_assets: List[Dict[str, Any]],
    transport: Optional[httpx.BaseTransport] = None,
    dns_adapter: Optional[DNSLookupAdapter] = None,
) -> Dict[str, Any]:
    """Ejecuta auditoría de cadena de suministro SRI en paralelo sobre activos no-wildcard."""
    sem = asyncio.Semaphore(4)

    async def _run_one(asset: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        sub = (asset.get("subdomain") or "").strip().lower().rstrip(".")
        is_wc = asset.get("is_wildcard") is True
        async with sem:
            res = await asyncio.to_thread(
                scan_supply_chain_sri,
                sub,
                is_wc,
                transport,
                dns_adapter,
            )
            return sub, res

    valid_assets = [a for a in (non_wildcard_assets or []) if str(a.get("subdomain") or "").strip()]
    pairs = await asyncio.gather(*[_run_one(a) for a in valid_assets])

    by_subdomain: Dict[str, Dict[str, Any]] = {}
    raw_findings: List[Dict[str, Any]] = []
    for sub, res in pairs:
        by_subdomain[sub] = {k: v for k, v in res.items() if k != "findings"}
        raw_findings.extend(res.get("findings") or [])

    return {
        "by_subdomain": by_subdomain,
        "raw_findings": raw_findings,
    }
