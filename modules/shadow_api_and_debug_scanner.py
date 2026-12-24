# modules/shadow_api_and_debug_scanner.py
"""Fase D: Auditoría determinista de Shadow APIs y Endpoints de Depuración (Anti-Soft-404 SimHash 64-bit).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo Python stdlib + httpx).
- Solo Lectura Estricta: <= 5 RPS por host, timeout <= 8s, lectura streaming <= 256 KB
  (128 bytes para /.git/HEAD, 4096 bytes para /.env, HEAD 0 bytes para /actuator/heapdump)
  y circuit breaker inmediato en 429/503.
- Exclusión Wildcard DNS: 0 peticiones HTTP cuando is_wildcard == True.
- Cero retención de secretos ni PII: redacción obligatoria en memoria (KEY=[REDACTED])
  y evidencia serializada acotada a <= 4 KB.
"""
import asyncio
import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import httpx

from modules.auth_surface_scanner import MAX_EVIDENCE_BYTES, sanitize_evidence_payload

USER_AGENT = "SentinelRecon-ShadowApiAudit/2.8"

MAX_RPS_PER_HOST = 5.0
MIN_HOST_INTERVAL_SEC = 1.0 / MAX_RPS_PER_HOST  # 0.2s -> <= 5 RPS
HTTP_TIMEOUT_SEC = 8.0
DEFAULT_MAX_BODY_BYTES = 256 * 1024  # 256 KB
GIT_HEAD_MAX_BYTES = 128
ENV_FILE_MAX_BYTES = 4096  # 4 KB

SIMHASH_HAMMING_THRESHOLD = 4

OPENAPI_PATHS: Tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
)
GRAPHQL_PATH = "/graphql"
GRAPHQL_TYPENAME_BODY = '{"query":"query{__typename}"}'
GRAPHQL_INTROSPECTION_BODY = '{"query":"query{__schema{queryType{name}}}"}'

ACTUATOR_HEALTH_PATH = "/actuator/health"
ACTUATOR_JSON_SENSITIVE_PATHS: Tuple[str, ...] = (
    "/actuator/env",
    "/actuator/configprops",
    "/actuator/mappings",
)
ACTUATOR_HEAPDUMP_PATH = "/actuator/heapdump"
GIT_HEAD_PATH = "/.git/HEAD"
ENV_FILE_PATH = "/.env"

GIT_HEAD_STRICT_RE = re.compile(r"^ref:\s+refs/heads/[A-Za-z0-9._/-]+")
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]{1,63})\s*=\s*(.+)$")
YAML_SPEC_KEY_RE = re.compile(r"^(?:openapi|swagger)\s*:\s*['\"]?(\d+\.\d+(?:\.\d+)?)['\"]?", re.MULTILINE)
YAML_PATHS_KEY_RE = re.compile(r"^paths\s*:", re.MULTILINE)
SIMHASH_TOKEN_RE = re.compile(r"[a-z0-9_./:-]{2,}")

HTML_CONTENT_TYPES = ("text/html", "application/xhtml+xml")
HEAPDUMP_BINARY_HINTS = (
    "application/octet-stream",
    "application/x-gzip",
    "application/gzip",
    "application/x-hprof",
    "binary/octet-stream",
)


# =====================================================================
# 1. SimHash 64-bit Determinista en Python Puro y Distancia de Hamming
# =====================================================================

def _normalize_text_for_simhash(text: str, strip_tokens: Optional[List[str]] = None) -> str:
    cleaned = (text or "").lower()
    for tok in strip_tokens or []:
        t = (tok or "").strip().lower()
        if t:
            cleaned = cleaned.replace(t, " ")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _extract_simhash_features(normalized_text: str) -> List[str]:
    if not normalized_text:
        return []
    tokens = SIMHASH_TOKEN_RE.findall(normalized_text)
    if len(tokens) >= 6:
        return tokens[:2000]
    # Respaldo de 4-gramas de caracteres para cuerpos muy cortos
    shingles = list(tokens)
    compact = normalized_text[:1024]
    for i in range(max(0, len(compact) - 3)):
        shingles.append(compact[i : i + 4])
    return shingles[:2000]


def compute_simhash64(text: str, strip_tokens: Optional[List[str]] = None) -> int:
    """Calcula huella SimHash determinista de 64 bits usando blake2b (stdlib, sin dependencias)."""
    normalized = _normalize_text_for_simhash(text, strip_tokens=strip_tokens)
    features = _extract_simhash_features(normalized)
    if not features:
        return 0

    weights = [0] * 64
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8", errors="ignore"), digest_size=8).digest()
        h_val = int.from_bytes(digest, "big")
        for bit_idx in range(64):
            if (h_val >> bit_idx) & 1:
                weights[bit_idx] += 1
            else:
                weights[bit_idx] -= 1

    fingerprint = 0
    for bit_idx in range(64):
        if weights[bit_idx] >= 0:
            fingerprint |= 1 << bit_idx
    return fingerprint


def hamming_distance64(hash_a: int, hash_b: int) -> int:
    """Distancia de Hamming entre dos enteros de 64 bits (compatible con Python 3.9+)."""
    xor_val = (int(hash_a) ^ int(hash_b)) & ((1 << 64) - 1)
    return bin(xor_val).count("1")


def _is_html_content_type(headers_lower: Dict[str, str]) -> bool:
    ct = (headers_lower.get("content-type") or "").lower()
    return any(marker in ct for marker in HTML_CONTENT_TYPES)


def _matches_canary_soft404(
    body_text: str,
    probed_path: str,
    canary_hashes: List[int],
    threshold: int = SIMHASH_HAMMING_THRESHOLD,
) -> bool:
    if not body_text or not body_text.strip() or not canary_hashes:
        return False
    target_hash = compute_simhash64(body_text, strip_tokens=[probed_path])
    for canary_hash in canary_hashes:
        if hamming_distance64(target_hash, canary_hash) <= threshold:
            return True
    return False


# =====================================================================
# 2. Guardián de Tráfico por Host (<= 5 RPS, 8s, streaming acotado, 429/503)
# =====================================================================

class _DebugHostTrafficGuard:
    """Impone <= 5 RPS por host, lectura streaming acotada y circuit breaker en 429/503."""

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

    def safe_request(
        self,
        client: httpx.Client,
        host_key: str,
        method: str,
        url: str,
        max_bytes: int = DEFAULT_MAX_BODY_BYTES,
        extra_headers: Optional[Dict[str, str]] = None,
        content: Optional[bytes] = None,
    ) -> Optional[Dict[str, Any]]:
        """Ejecuta petición acotada en streaming (GET, HEAD o POST GraphQL de solo lectura)."""
        if self.is_tripped(host_key):
            return None

        upper_method = method.upper()
        if upper_method not in ("GET", "HEAD", "POST"):
            raise ValueError(f"Método HTTP no permitido: {upper_method}")

        self.wait_for_slot(host_key)
        self.requests_sent += 1

        req_headers = {"User-Agent": USER_AGENT}
        if extra_headers:
            req_headers.update(extra_headers)

        stream_kwargs: Dict[str, Any] = {"headers": req_headers}
        if upper_method == "POST" and content is not None:
            stream_kwargs["content"] = content

        try:
            with client.stream(upper_method, url, **stream_kwargs) as resp:
                total_read = 0
                truncated = False
                raw_bytes = b""

                if upper_method != "HEAD" and max_bytes > 0:
                    chunks: List[bytes] = []
                    chunk_sz = min(16384, max(64, max_bytes))
                    for chunk in resp.iter_bytes(chunk_size=chunk_sz):
                        if not chunk:
                            continue
                        remaining = max_bytes - total_read
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total_read += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total_read += len(chunk)
                        if total_read >= max_bytes:
                            truncated = True
                            break
                    raw_bytes = b"".join(chunks)

                if resp.status_code in (429, 503):
                    self.tripped_hosts[host_key] = resp.status_code

                headers_lower = {k.lower(): v.strip() for k, v in resp.headers.items()}
                body_text = raw_bytes.decode("utf-8", errors="replace") if raw_bytes else ""

                return {
                    "url": url,
                    "method": upper_method,
                    "status_code": resp.status_code,
                    "headers_lower": headers_lower,
                    "body_text": body_text,
                    "bytes_read": total_read,
                    "truncated": truncated,
                }
        except Exception:
            return None


# =====================================================================
# 3. Validadores Sintácticos Positivos (Puros y 100% Deterministas)
# =====================================================================

def validate_openapi_document(body_text: str) -> Optional[Dict[str, Any]]:
    """Confirma OpenAPI/Swagger únicamente si contiene openapi/swagger Y paths en raíz."""
    if not body_text or not body_text.strip():
        return None
    stripped = body_text.lstrip()
    if stripped.startswith("<"):
        return None

    # 1. Intentar JSON estricto
    try:
        parsed = json.loads(body_text)
        if isinstance(parsed, dict):
            spec_version = parsed.get("openapi") or parsed.get("swagger")
            paths_obj = parsed.get("paths")
            if spec_version and isinstance(paths_obj, dict):
                return {
                    "format": "json",
                    "spec_version": str(spec_version)[:32],
                    "paths_count": len(paths_obj),
                }
        return None
    except Exception:
        pass

    # 2. Respaldo YAML determinista (claves raíz openapi/swagger y paths)
    m_ver = YAML_SPEC_KEY_RE.search(body_text)
    if m_ver and YAML_PATHS_KEY_RE.search(body_text):
        return {
            "format": "yaml",
            "spec_version": m_ver.group(1)[:32],
            "paths_count": None,
        }
    return None


def validate_graphql_response(body_text: str) -> Optional[Dict[str, Any]]:
    """Confirma GraphQL si responde JSON válido con data.__typename o errors estructurados."""
    if not body_text or not body_text.strip():
        return None
    try:
        parsed = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None

    data_obj = parsed.get("data")
    if isinstance(data_obj, dict) and "__typename" in data_obj:
        typename_val = str(data_obj.get("__typename") or "")[:64]
        return {"confirmed_via": "data.__typename", "root_typename": typename_val}

    errors_obj = parsed.get("errors")
    if (
        isinstance(errors_obj, list)
        and len(errors_obj) > 0
        and isinstance(errors_obj[0], dict)
        and isinstance(errors_obj[0].get("message"), str)
    ):
        return {"confirmed_via": "structured_errors", "errors_count": len(errors_obj)}

    return None


def validate_actuator_json(path: str, body_text: str) -> Optional[Dict[str, Any]]:
    """Valida estructura JSON de Spring Boot Actuator sin retener valores de propiedades."""
    if not body_text or not body_text.strip():
        return None
    try:
        parsed = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None

    if path == ACTUATOR_HEALTH_PATH:
        status_val = parsed.get("status")
        if isinstance(status_val, str) and status_val.strip():
            return {"endpoint_type": "health", "actuator_status": status_val.strip()[:32]}
        return None

    if path == "/actuator/env":
        has_sources = isinstance(parsed.get("propertySources"), list)
        has_profiles = isinstance(parsed.get("activeProfiles"), list)
        if has_sources or has_profiles:
            return {
                "endpoint_type": "env",
                "property_sources_count": len(parsed.get("propertySources") or []) if has_sources else 0,
                "active_profiles_count": len(parsed.get("activeProfiles") or []) if has_profiles else 0,
            }
        return None

    if path in ("/actuator/configprops", "/actuator/mappings"):
        contexts = parsed.get("contexts")
        if isinstance(contexts, dict) and len(contexts) > 0:
            return {
                "endpoint_type": path.rsplit("/", 1)[-1],
                "contexts_count": len(contexts),
            }
        return None

    return None


def validate_heapdump_head_response(status_code: int, headers_lower: Dict[str, str]) -> Optional[Dict[str, Any]]:
    """Confirma HEAD /actuator/heapdump solo si HTTP 200, binario/no-HTML y Content-Length > 0."""
    if status_code != 200:
        return None
    if _is_html_content_type(headers_lower):
        return None

    raw_len = headers_lower.get("content-length", "")
    try:
        content_length = int(raw_len)
    except Exception:
        content_length = 0
    if content_length <= 0:
        return None

    ct = (headers_lower.get("content-type") or "").lower()
    cd = (headers_lower.get("content-disposition") or "").lower()
    is_binary = any(hint in ct for hint in HEAPDUMP_BINARY_HINTS) or ("heapdump" in cd) or (".hprof" in cd)
    if not is_binary:
        return None

    return {
        "endpoint_type": "heapdump",
        "method_used": "HEAD",
        "bytes_downloaded": 0,
        "content_type": ct[:80],
        "content_length": content_length,
    }


def validate_git_head(body_text: str) -> Optional[Dict[str, Any]]:
    """Confirma /.git/HEAD estrictamente con patrón ^ref:\\s+refs/heads/."""
    if not body_text:
        return None
    first_line = body_text.splitlines()[0].strip() if body_text.splitlines() else ""
    if GIT_HEAD_STRICT_RE.match(first_line):
        return {
            "branch_ref_detected": True,
            "ref_prefix": "ref: refs/heads/",
        }
    return None


def parse_and_redact_env_file(body_text: str) -> Optional[Dict[str, Any]]:
    """Valida /.env (>= 2 líneas KEY=VALUE en mayúsculas) y redacta TODO valor a [REDACTED] en memoria.

    Jamás retorna ni almacena ningún valor crudo del archivo .env.
    """
    if not body_text or not body_text.strip():
        return None

    lowered = body_text.lower()
    # Descartar respuestas HTML o JavaScript disfrazadas
    if any(
        marker in lowered
        for marker in ("<!doctype", "<html", "<head", "<body", "<script", "function(", "window.", "module.exports")
    ):
        return None

    detected_keys: List[str] = []
    seen_keys: Set[str] = set()

    for raw_line in body_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = ENV_LINE_RE.match(line)
        if not match:
            continue
        key_name = match.group(1).strip()
        raw_val = match.group(2).strip()
        if not raw_val:
            continue
        if key_name not in seen_keys:
            seen_keys.add(key_name)
            detected_keys.append(key_name)

    if len(detected_keys) < 2:
        return None

    redacted_entries = [f"{k}=[REDACTED]" for k in detected_keys[:30]]
    return {
        "detected_keys_count": len(detected_keys),
        "redacted_entries": redacted_entries,
    }


# =====================================================================
# 4. Escáner Principal por Activo (scan_shadow_apis_and_debug)
# =====================================================================

def scan_shadow_apis_and_debug(
    subdomain: str,
    is_wildcard: bool = False,
    allow_graphql_introspection: bool = False,
    transport: Optional[httpx.BaseTransport] = None,
    min_interval: float = MIN_HOST_INTERVAL_SEC,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    canary_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Audita Shadow APIs y endpoints de depuración con calibración canaria SimHash 64-bit."""
    clean_sub = (subdomain or "").strip().lower().rstrip(".")
    checked_at = datetime.now(timezone.utc).isoformat()

    # Invariante #3: exclusión estricta de Wildcard DNS (0 peticiones HTTP)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "requests_sent": 0,
            "canary_hashes": [],
            "findings": [],
            "checked_at": checked_at,
        }

    guard = _DebugHostTrafficGuard(min_interval=min_interval, clock_fn=clock_fn, sleep_fn=sleep_fn)
    cid = (canary_token or uuid.uuid4().hex[:12]).strip()
    canary_paths: Tuple[str, ...] = (
        f"/sr-canary-{cid}",
        f"/sr-canary-{cid}.json",
        f"/sr-canary-{cid}.env",
    )

    findings: List[Dict[str, Any]] = []
    canary_hashes_used: List[int] = []
    scheme_used: Optional[str] = None

    client_kwargs: Dict[str, Any] = {
        "verify": False,
        "follow_redirects": False,
        "timeout": HTTP_TIMEOUT_SEC,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    with httpx.Client(**client_kwargs) as client:
        # Paso 1: Calibración canaria por origen (preferir HTTPS; fallback a HTTP solo si HTTPS no conecta)
        for scheme in ("https", "http"):
            if guard.is_tripped(clean_sub):
                break

            origin = f"{scheme}://{clean_sub}"
            origin_reachable = False
            scheme_canary_hashes: List[int] = []

            for c_path in canary_paths:
                if guard.is_tripped(clean_sub):
                    break
                c_resp = guard.safe_request(
                    client,
                    clean_sub,
                    "GET",
                    f"{origin}{c_path}",
                    max_bytes=DEFAULT_MAX_BODY_BYTES,
                )
                if c_resp is None:
                    # Si la primera sonda no conecta, evitar sondas redundantes en este esquema
                    if not origin_reachable:
                        break
                    continue
                origin_reachable = True
                if c_resp["body_text"] and c_resp["body_text"].strip():
                    c_hash = compute_simhash64(c_resp["body_text"], strip_tokens=[c_path, cid])
                    scheme_canary_hashes.append(c_hash)

            if not origin_reachable:
                continue

            scheme_used = scheme
            canary_hashes_used = scheme_canary_hashes
            break

        if not scheme_used or guard.is_tripped(clean_sub):
            return {
                "subdomain": clean_sub,
                "status": "CIRCUIT_BREAKER_TRIPPED" if guard.is_tripped(clean_sub) else "UNREACHABLE",
                "circuit_breaker_tripped": guard.is_tripped(clean_sub),
                "requests_sent": guard.requests_sent,
                "canary_hashes": canary_hashes_used,
                "findings": [],
                "checked_at": checked_at,
            }

        base_url = f"{scheme_used}://{clean_sub}"

        def _is_soft404(resp_obj: Dict[str, Any], path: str) -> bool:
            if _is_html_content_type(resp_obj["headers_lower"]):
                return True
            return _matches_canary_soft404(resp_obj["body_text"], path, canary_hashes_used)

        # Paso 2: OpenAPI / Swagger (GET)
        for spec_path in OPENAPI_PATHS:
            if guard.is_tripped(clean_sub):
                break
            resp = guard.safe_request(client, clean_sub, "GET", f"{base_url}{spec_path}", max_bytes=DEFAULT_MAX_BODY_BYTES)
            if not resp or resp["status_code"] != 200 or _is_soft404(resp, spec_path):
                continue
            spec_meta = validate_openapi_document(resp["body_text"])
            if spec_meta:
                evidence = sanitize_evidence_payload(
                    {
                        "subdomain": clean_sub,
                        "path": spec_path,
                        "scheme": scheme_used,
                        "spec_format": spec_meta["format"],
                        "spec_version": spec_meta["spec_version"],
                        "paths_count": spec_meta["paths_count"],
                    },
                    max_bytes=MAX_EVIDENCE_BYTES,
                )
                findings.append(
                    {
                        "code": "OPENAPI_SPEC_EXPOSED",
                        "severity": "MEDIUM",
                        "subdomain": clean_sub,
                        "evidence": evidence,
                        "summary": (
                            f"Especificación OpenAPI/Swagger ({spec_meta['spec_version']}) expuesta públicamente "
                            f"en '{base_url}{spec_path}'."
                        ),
                    }
                )
                break  # 1 especificación confirmada por origen basta

        # Paso 3: GraphQL (POST solo lectura __typename; introspección solo bajo opt-in)
        if not guard.is_tripped(clean_sub):
            gql_resp = guard.safe_request(
                client,
                clean_sub,
                "POST",
                f"{base_url}{GRAPHQL_PATH}",
                max_bytes=DEFAULT_MAX_BODY_BYTES,
                extra_headers={"Content-Type": "application/json"},
                content=GRAPHQL_TYPENAME_BODY.encode("utf-8"),
            )
            if gql_resp and gql_resp["status_code"] in (200, 400) and not _is_soft404(gql_resp, GRAPHQL_PATH):
                gql_meta = validate_graphql_response(gql_resp["body_text"])
                if gql_meta:
                    introspection_enabled = False
                    if allow_graphql_introspection and not guard.is_tripped(clean_sub):
                        intro_resp = guard.safe_request(
                            client,
                            clean_sub,
                            "POST",
                            f"{base_url}{GRAPHQL_PATH}",
                            max_bytes=DEFAULT_MAX_BODY_BYTES,
                            extra_headers={"Content-Type": "application/json"},
                            content=GRAPHQL_INTROSPECTION_BODY.encode("utf-8"),
                        )
                        if intro_resp and intro_resp["status_code"] == 200 and not _is_soft404(intro_resp, GRAPHQL_PATH):
                            try:
                                intro_json = json.loads(intro_resp["body_text"])
                                if isinstance(intro_json, dict) and isinstance((intro_json.get("data") or {}).get("__schema"), dict):
                                    introspection_enabled = True
                            except Exception:
                                pass

                    gql_sev = "HIGH" if introspection_enabled else "MEDIUM"
                    evidence = sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "path": GRAPHQL_PATH,
                            "scheme": scheme_used,
                            "confirmed_via": gql_meta["confirmed_via"],
                            "introspection_checked": bool(allow_graphql_introspection),
                            "introspection_enabled": introspection_enabled,
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    )
                    findings.append(
                        {
                            "code": "GRAPHQL_ENDPOINT_EXPOSED",
                            "severity": gql_sev,
                            "subdomain": clean_sub,
                            "evidence": evidence,
                            "summary": (
                                f"Endpoint GraphQL expuesto en '{base_url}{GRAPHQL_PATH}' "
                                f"(introspección __schema {'habilitada' if introspection_enabled else 'no habilitada/no solicitada'})."
                            ),
                        }
                    )

        # Paso 4a: Spring Boot Actuator /actuator/health (INFO)
        if not guard.is_tripped(clean_sub):
            h_resp = guard.safe_request(
                client,
                clean_sub,
                "GET",
                f"{base_url}{ACTUATOR_HEALTH_PATH}",
                max_bytes=DEFAULT_MAX_BODY_BYTES,
            )
            if h_resp and h_resp["status_code"] == 200 and not _is_soft404(h_resp, ACTUATOR_HEALTH_PATH):
                h_meta = validate_actuator_json(ACTUATOR_HEALTH_PATH, h_resp["body_text"])
                if h_meta:
                    evidence = sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "path": ACTUATOR_HEALTH_PATH,
                            "scheme": scheme_used,
                            "actuator_status": h_meta["actuator_status"],
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    )
                    findings.append(
                        {
                            "code": "ACTUATOR_HEALTH_EXPOSED",
                            "severity": "INFO",
                            "subdomain": clean_sub,
                            "evidence": evidence,
                            "summary": (
                                f"Endpoint Spring Boot Actuator '{ACTUATOR_HEALTH_PATH}' accesible públicamente "
                                f"en '{clean_sub}' (status: {h_meta['actuator_status']})."
                            ),
                        }
                    )

        # Paso 4b: Spring Boot Actuator sensibles JSON (/env, /configprops, /mappings -> CRITICAL)
        for act_path in ACTUATOR_JSON_SENSITIVE_PATHS:
            if guard.is_tripped(clean_sub):
                break
            a_resp = guard.safe_request(
                client,
                clean_sub,
                "GET",
                f"{base_url}{act_path}",
                max_bytes=DEFAULT_MAX_BODY_BYTES,
            )
            if not a_resp or a_resp["status_code"] != 200 or _is_soft404(a_resp, act_path):
                continue
            a_meta = validate_actuator_json(act_path, a_resp["body_text"])
            if a_meta:
                evidence = sanitize_evidence_payload(
                    {
                        "subdomain": clean_sub,
                        "path": act_path,
                        "scheme": scheme_used,
                        "endpoint_type": a_meta["endpoint_type"],
                        "values_redacted": True,
                        **{k: v for k, v in a_meta.items() if k != "endpoint_type"},
                    },
                    max_bytes=MAX_EVIDENCE_BYTES,
                )
                findings.append(
                    {
                        "code": "ACTUATOR_SENSITIVE_EXPOSED",
                        "severity": "CRITICAL",
                        "subdomain": clean_sub,
                        "evidence": evidence,
                        "summary": (
                            f"Endpoint sensible de Spring Boot Actuator '{act_path}' expuesto sin autenticación "
                            f"en '{clean_sub}' (estructura JSON confirmada; valores no retenidos)."
                        ),
                    }
                )

        # Paso 4c: Spring Boot Actuator /actuator/heapdump (EXCLUSIVAMENTE HEAD, 0 bytes descargados)
        if not guard.is_tripped(clean_sub):
            hd_resp = guard.safe_request(
                client,
                clean_sub,
                "HEAD",
                f"{base_url}{ACTUATOR_HEAPDUMP_PATH}",
                max_bytes=0,
            )
            if hd_resp:
                hd_meta = validate_heapdump_head_response(hd_resp["status_code"], hd_resp["headers_lower"])
                if hd_meta:
                    evidence = sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "path": ACTUATOR_HEAPDUMP_PATH,
                            "scheme": scheme_used,
                            **hd_meta,
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    )
                    findings.append(
                        {
                            "code": "ACTUATOR_SENSITIVE_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": evidence,
                            "summary": (
                                f"Endpoint crítico '{ACTUATOR_HEAPDUMP_PATH}' responde HTTP 200 en '{clean_sub}' "
                                f"(verificado vía HEAD con 0 bytes descargados; Content-Length: {hd_meta['content_length']})."
                            ),
                        }
                    )

        # Paso 5: /.git/HEAD (GET, lectura máxima estricta 128 bytes)
        if not guard.is_tripped(clean_sub):
            git_resp = guard.safe_request(
                client,
                clean_sub,
                "GET",
                f"{base_url}{GIT_HEAD_PATH}",
                max_bytes=GIT_HEAD_MAX_BYTES,
            )
            if git_resp and git_resp["status_code"] == 200 and not _is_soft404(git_resp, GIT_HEAD_PATH):
                git_meta = validate_git_head(git_resp["body_text"])
                if git_meta:
                    evidence = sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "path": GIT_HEAD_PATH,
                            "scheme": scheme_used,
                            "bytes_read": git_resp["bytes_read"],
                            "branch_ref_detected": True,
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    )
                    findings.append(
                        {
                            "code": "GIT_HEAD_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": evidence,
                            "summary": (
                                f"Metadatos de repositorio Git ('{GIT_HEAD_PATH}') accesibles públicamente "
                                f"en '{clean_sub}' (lectura acotada a {git_resp['bytes_read']} bytes)."
                            ),
                        }
                    )

        # Paso 6: /.env (GET, lectura máxima 4 KB + redacción obligatoria en memoria KEY=[REDACTED])
        if not guard.is_tripped(clean_sub):
            env_resp = guard.safe_request(
                client,
                clean_sub,
                "GET",
                f"{base_url}{ENV_FILE_PATH}",
                max_bytes=ENV_FILE_MAX_BYTES,
            )
            if env_resp and env_resp["status_code"] == 200 and not _is_soft404(env_resp, ENV_FILE_PATH):
                env_meta = parse_and_redact_env_file(env_resp["body_text"])
                if env_meta:
                    evidence = sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "path": ENV_FILE_PATH,
                            "scheme": scheme_used,
                            "bytes_read": env_resp["bytes_read"],
                            "detected_keys_count": env_meta["detected_keys_count"],
                            "redacted_entries": env_meta["redacted_entries"],
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    )
                    findings.append(
                        {
                            "code": "ENV_FILE_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": evidence,
                            "summary": (
                                f"Archivo de variables de entorno '{ENV_FILE_PATH}' expuesto públicamente "
                                f"en '{clean_sub}' ({env_meta['detected_keys_count']} claves detectadas; "
                                "todos los valores redactados en memoria)."
                            ),
                        }
                    )

    return {
        "subdomain": clean_sub,
        "status": "CIRCUIT_BREAKER_TRIPPED" if guard.is_tripped(clean_sub) else ("ALERT" if findings else "OK"),
        "circuit_breaker_tripped": guard.is_tripped(clean_sub),
        "circuit_breaker_status": guard.tripped_hosts.get(clean_sub),
        "scheme": scheme_used,
        "requests_sent": guard.requests_sent,
        "canary_hashes_count": len(canary_hashes_used),
        "findings": findings,
        "checked_at": checked_at,
    }


async def scan_shadow_apis_and_debug_batch(
    non_wildcard_assets: List[Dict[str, Any]],
    allow_graphql_introspection: bool = False,
    transport: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Any]:
    """Ejecuta el escaneo de Fase D de forma acotada sobre activos no-wildcard."""
    sem = asyncio.Semaphore(4)

    async def _probe_one(asset: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        sub = (asset.get("subdomain") or "").strip().lower().rstrip(".")
        is_wc = asset.get("is_wildcard") is True
        async with sem:
            res = await asyncio.to_thread(
                scan_shadow_apis_and_debug,
                sub,
                is_wc,
                allow_graphql_introspection,
                transport,
            )
            return sub, res

    valid_assets = [
        a for a in (non_wildcard_assets or [])
        if str(a.get("subdomain") or "").strip()
    ]
    pairs = await asyncio.gather(*[_probe_one(a) for a in valid_assets])

    by_subdomain: Dict[str, Dict[str, Any]] = {}
    raw_findings: List[Dict[str, Any]] = []
    for sub, res in pairs:
        by_subdomain[sub] = {k: v for k, v in res.items() if k != "findings"}
        raw_findings.extend(res.get("findings") or [])

    return {
        "by_subdomain": by_subdomain,
        "raw_findings": raw_findings,
    }
