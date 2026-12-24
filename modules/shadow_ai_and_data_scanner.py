# modules/shadow_ai_and_data_scanner.py
"""Fase E: Escáner 100% determinista de Shadow AI y Servicios de Datos Sin Autenticación.

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo Python stdlib + httpx).
- Solo Lectura Estricta vía TCP CONNECT estándar (sin CAP_NET_RAW):
  - <= 5 RPS por host, timeout <= 8s, lectura streaming HTTP <= 256 KB, circuit breaker 429/503.
  - Shadow AI (Ollama, vLLM, MLflow, Jupyter): únicamente GET sin cuerpo, cero prompts/inferencias.
  - Redis: exclusivamente comando PING (*1\\r\\n$4\\r\\nPING\\r\\n); prohibido CONFIG/EVAL/KEYS/INFO.
  - MongoDB: exclusivamente OP_MSG hello + listDatabases(nameOnly=True); prohibido leer colecciones/documentos.
  - Buckets S3/GCS: exclusivamente GET <url>?max-keys=1 en referencias del activo/DNS; cero descarga de objetos.
- Exclusión Wildcard DNS: 0 conexiones TCP y 0 peticiones HTTP si is_wildcard == True.
- Cero retención de datos de usuario ni PII: evidencia redactada <= 4 KB.
"""
import asyncio
import json
import re
import socket
import struct
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import httpx

from modules.auth_surface_scanner import MAX_EVIDENCE_BYTES, sanitize_evidence_payload

USER_AGENT = "SentinelRecon-ShadowAIDataAudit/2.9"

MAX_RPS_PER_HOST = 5.0
MIN_HOST_INTERVAL_SEC = 1.0 / MAX_RPS_PER_HOST  # 0.2s -> <= 5 RPS
HTTP_TIMEOUT_SEC = 8.0
TCP_TIMEOUT_SEC = 2.0
MAX_BODY_BYTES = 256 * 1024  # 256 KB
MAX_TCP_FRAME_BYTES = 64 * 1024  # 64 KB cap for binary wire replies

REDIS_PING_PAYLOAD = b"*1\r\n$4\r\nPING\r\n"
MONGO_OP_MSG = 2013

OLLAMA_PORT = 11434
VLLM_PORT = 8000
MLFLOW_PORT = 5000
JUPYTER_PORT = 8888
ELASTICSEARCH_PORT = 9200
REDIS_PORT = 6379
MONGODB_PORT = 27017

JUPYTER_TREE_MARKERS = (
    "jupyter-config-data",
    "data-notebook-path",
    "nbextensions",
    "jupyterlab",
    "jupyter notebook",
)
JUPYTER_LOGIN_MARKERS = (
    'type="password"',
    "type='password'",
    "password or token",
    "/login?",
    'action="/login',
)

S3_HOST_RE = re.compile(r"^[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$", re.IGNORECASE)
GCS_HOST_RE = re.compile(r"^(?:storage\.googleapis\.com|[a-z0-9.-]+\.storage\.googleapis\.com)$", re.IGNORECASE)


# =====================================================================
# 1. Guardián de Tráfico HTTP por Host (<= 5 RPS, 8s, 256 KB, 429/503)
# =====================================================================

class _ReadOnlyHostGuard:
    """Impone estrictamente GET sin cuerpo, <= 5 RPS, lectura <= 256 KB y circuit breaker 429/503."""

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

    def safe_get(
        self,
        client: httpx.Client,
        host_key: str,
        url: str,
        max_bytes: int = MAX_BODY_BYTES,
    ) -> Optional[Dict[str, Any]]:
        if self.is_tripped(host_key):
            return None

        self.wait_for_slot(host_key)
        self.requests_sent += 1

        try:
            with client.stream("GET", url, headers={"User-Agent": USER_AGENT}) as resp:
                chunks: List[bytes] = []
                total_read = 0
                for chunk in resp.iter_bytes(chunk_size=16384):
                    if not chunk:
                        continue
                    remaining = max_bytes - total_read
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_read += remaining
                        break
                    chunks.append(chunk)
                    total_read += len(chunk)

                if resp.status_code in (429, 503):
                    self.tripped_hosts[host_key] = resp.status_code

                headers_lower = {k.lower(): v.strip() for k, v in resp.headers.items()}
                body_text = b"".join(chunks).decode("utf-8", errors="replace")
                return {
                    "url": url,
                    "status_code": resp.status_code,
                    "headers_lower": headers_lower,
                    "body_text": body_text,
                    "bytes_read": total_read,
                }
        except Exception:
            return None


def _tcp_port_is_open(host: str, port: int, timeout: float = TCP_TIMEOUT_SEC) -> bool:
    bounded = min(float(timeout), HTTP_TIMEOUT_SEC)
    try:
        with socket.create_connection((host, port), timeout=bounded):
            return True
    except Exception:
        return False


# =====================================================================
# 2. BSON y MongoDB OP_MSG Mínimos en Python Stdlib (Solo Lectura)
# =====================================================================

def encode_bson_document(doc: Dict[str, Any]) -> bytes:
    """Codificador BSON mínimo en stdlib puro para comandos de lectura (hello / listDatabases)."""
    parts: List[bytes] = []
    for key, val in doc.items():
        k_bytes = str(key).encode("utf-8") + b"\x00"
        if isinstance(val, bool):
            parts.append(b"\x08" + k_bytes + (b"\x01" if val else b"\x00"))
        elif isinstance(val, int):
            parts.append(b"\x10" + k_bytes + struct.pack("<i", val))
        elif isinstance(val, float):
            parts.append(b"\x01" + k_bytes + struct.pack("<d", val))
        elif isinstance(val, str):
            s_bytes = val.encode("utf-8") + b"\x00"
            parts.append(b"\x02" + k_bytes + struct.pack("<i", len(s_bytes)) + s_bytes)
        elif isinstance(val, dict):
            parts.append(b"\x03" + k_bytes + encode_bson_document(val))
        elif isinstance(val, list):
            arr_doc = {str(i): item for i, item in enumerate(val)}
            parts.append(b"\x04" + k_bytes + encode_bson_document(arr_doc))
        elif val is None:
            parts.append(b"\x0a" + k_bytes)

    body = b"".join(parts) + b"\x00"
    return struct.pack("<i", len(body) + 4) + body


def decode_bson_document(data: bytes, offset: int = 0) -> Tuple[Dict[str, Any], int]:
    """Decodificador BSON mínimo en stdlib puro para inspeccionar respuestas de MongoDB."""
    if len(data) - offset < 5:
        return {}, len(data)
    doc_len = struct.unpack_from("<i", data, offset)[0]
    if doc_len < 5 or offset + doc_len > len(data):
        return {}, len(data)

    end = offset + doc_len
    pos = offset + 4
    result: Dict[str, Any] = {}

    while pos < end - 1:
        etype = data[pos]
        pos += 1
        if etype == 0:
            break
        nul = data.find(b"\x00", pos, end)
        if nul == -1:
            break
        key = data[pos:nul].decode("utf-8", errors="replace")
        pos = nul + 1

        if etype == 0x01:  # double
            val = struct.unpack_from("<d", data, pos)[0]
            pos += 8
        elif etype == 0x02:  # utf8 string
            slen = struct.unpack_from("<i", data, pos)[0]
            pos += 4
            val = data[pos : pos + max(0, slen - 1)].decode("utf-8", errors="replace")
            pos += max(0, slen)
        elif etype == 0x03:  # embedded document
            val, pos = decode_bson_document(data, pos)
        elif etype == 0x04:  # array
            sub_doc, pos = decode_bson_document(data, pos)
            val = [sub_doc[k] for k in sorted(sub_doc.keys(), key=lambda x: int(x) if x.isdigit() else 0)]
        elif etype == 0x05:  # binary
            blen = struct.unpack_from("<i", data, pos)[0]
            pos += 5 + max(0, blen)
            val = "<binary>"
        elif etype == 0x07:  # ObjectId
            pos += 12
            val = "<oid>"
        elif etype == 0x08:  # boolean
            val = data[pos] != 0
            pos += 1
        elif etype == 0x09:  # UTC datetime
            val = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        elif etype == 0x0a:  # null
            val = None
        elif etype == 0x10:  # int32
            val = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif etype == 0x11:  # timestamp
            val = struct.unpack_from("<Q", data, pos)[0]
            pos += 8
        elif etype == 0x12:  # int64
            val = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        else:
            break

        result[key] = val

    return result, end


def build_mongodb_op_msg(command_doc: Dict[str, Any], request_id: int = 1) -> bytes:
    """Construye un paquete MongoDB OP_MSG (opcode 2013) estrictamente de solo lectura."""
    bson_body = encode_bson_document(command_doc)
    payload = struct.pack("<I", 0) + b"\x00" + bson_body
    total_len = 16 + len(payload)
    header = struct.pack("<iiii", total_len, int(request_id), 0, MONGO_OP_MSG)
    return header + payload


def parse_mongodb_op_msg(raw_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Extrae el documento BSON de sección 0 desde una respuesta MongoDB OP_MSG."""
    if not raw_bytes or len(raw_bytes) < 22:
        return None
    msg_len, _req_id, _resp_to, opcode = struct.unpack_from("<iiii", raw_bytes, 0)
    if opcode != MONGO_OP_MSG or msg_len > len(raw_bytes):
        return None
    # Offset 16..20: flagBits, offset 20: section kind (0 == body document)
    if raw_bytes[20] != 0:
        return None
    doc, _ = decode_bson_document(raw_bytes, 21)
    return doc


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _default_redis_tcp_exchange(host: str, port: int, payload: bytes, timeout: float) -> Optional[bytes]:
    bounded = min(float(timeout), HTTP_TIMEOUT_SEC)
    try:
        with socket.create_connection((host, port), timeout=bounded) as sock:
            sock.settimeout(bounded)
            sock.sendall(payload)
            return sock.recv(256)
    except Exception:
        return None


def _default_mongo_tcp_exchange(host: str, port: int, frames: List[bytes], timeout: float) -> List[bytes]:
    bounded = min(float(timeout), HTTP_TIMEOUT_SEC)
    replies: List[bytes] = []
    try:
        with socket.create_connection((host, port), timeout=bounded) as sock:
            sock.settimeout(bounded)
            for frame in frames:
                sock.sendall(frame)
                hdr = _recv_exact(sock, 4)
                if len(hdr) < 4:
                    break
                msg_len = struct.unpack("<i", hdr)[0]
                if msg_len < 16 or msg_len > MAX_TCP_FRAME_BYTES:
                    break
                rest = _recv_exact(sock, msg_len - 4)
                if len(rest) < msg_len - 4:
                    break
                replies.append(hdr + rest)
    except Exception:
        pass
    return replies


# =====================================================================
# 3. Validadores Positivos (Shadow AI y Servicios de Datos)
# =====================================================================

def validate_ollama_tags(body_text: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
        return None
    names = [
        str(m.get("name") or m.get("model") or "").strip()[:64]
        for m in data["models"][:10]
        if isinstance(m, dict) and (m.get("name") or m.get("model"))
    ]
    return {"models_count": len(data["models"]), "model_names": names}


def validate_vllm_models(body_text: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    if data.get("object") != "list" or not isinstance(data.get("data"), list):
        return None
    model_ids = [
        str(item.get("id") or "").strip()[:64]
        for item in data["data"][:10]
        if isinstance(item, dict) and item.get("id")
    ]
    return {"models_count": len(data["data"]), "model_ids": model_ids}


def validate_mlflow_experiments(body_text: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(data, dict) or not isinstance(data.get("experiments"), list):
        return None
    return {"experiments_returned_count": len(data["experiments"])}


def validate_jupyter_unauth(path: str, status_code: int, headers_lower: Dict[str, str], body_text: str) -> Optional[Dict[str, Any]]:
    # Exigir estrictamente 200 OK sin redirección a /login
    if status_code != 200:
        return None
    location = (headers_lower.get("location") or "").lower()
    if "/login" in location:
        return None

    if path == "/api/sessions":
        try:
            parsed = json.loads(body_text)
        except Exception:
            return None
        if isinstance(parsed, list) and all(isinstance(x, dict) for x in parsed):
            return {"endpoint_confirmed": "/api/sessions", "sessions_count": len(parsed)}
        return None

    if path == "/tree":
        low = (body_text or "").lower()
        if any(login_m in low for login_m in JUPYTER_LOGIN_MARKERS):
            return None
        if any(tree_m in low for tree_m in JUPYTER_TREE_MARKERS):
            return {"endpoint_confirmed": "/tree"}
        return None

    return None


def validate_elasticsearch_root(body_text: str) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(body_text)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    cluster_name = data.get("cluster_name")
    version_obj = data.get("version")
    if not isinstance(cluster_name, str) or not cluster_name.strip():
        return None
    if not isinstance(version_obj, (dict, str)) or not version_obj:
        return None
    ver_number = str(version_obj.get("number") or "")[:32] if isinstance(version_obj, dict) else str(version_obj)[:32]
    return {
        "cluster_name": cluster_name.strip()[:64],
        "version": ver_number,
    }


def validate_s3_gcs_list_bucket_xml(body_text: str) -> bool:
    """Confirma XML <ListBucketResult> válido rechazando declaraciones XXE (<!DOCTYPE / <!ENTITY)."""
    if not body_text or not body_text.strip():
        return False
    upper = body_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return False
    try:
        root = ET.fromstring(body_text.strip())
    except Exception:
        return False
    tag_name = root.tag.rsplit("}", 1)[-1] if "}" in root.tag else root.tag
    return tag_name == "ListBucketResult"


def extract_referenced_bucket_urls(asset: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Extrae únicamente URLs de buckets S3/GCS referenciados en CNAME o metadatos del activo."""
    candidates: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    def _add(provider: str, url: str) -> None:
        clean_url = url.strip().rstrip("/")
        if clean_url and clean_url not in seen:
            seen.add(clean_url)
            candidates.append((provider, clean_url))

    cname = str(asset.get("cname") or "").strip().lower().rstrip(".")
    if cname:
        if S3_HOST_RE.match(cname):
            _add("AWS S3", f"https://{cname}")
        elif GCS_HOST_RE.match(cname):
            _add("Google Cloud Storage", f"https://{cname}")

    for raw_ref in asset.get("bucket_urls") or []:
        url_str = str(raw_ref or "").strip()
        if not url_str:
            continue
        parsed = urlparse(url_str)
        host = (parsed.hostname or "").lower()
        if S3_HOST_RE.match(host):
            _add("AWS S3", f"{parsed.scheme or 'https'}://{host}{parsed.path}")
        elif GCS_HOST_RE.match(host):
            _add("Google Cloud Storage", f"{parsed.scheme or 'https'}://{host}{parsed.path}")

    return candidates


# =====================================================================
# 4. Sondas Dedicadas TCP Solo Lectura (Redis PING-only & MongoDB OP_MSG)
# =====================================================================

def probe_redis_ping(
    host: str,
    port: int = REDIS_PORT,
    timeout: float = TCP_TIMEOUT_SEC,
    tcp_exchange: Optional[Callable[[str, int, bytes, float], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Envía EXCLUSIVAMENTE *1\\r\\n$4\\r\\nPING\\r\\n y confirma solo si responde +PONG."""
    exchange = tcp_exchange if tcp_exchange is not None else _default_redis_tcp_exchange
    reply = exchange(host, port, REDIS_PING_PAYLOAD, min(float(timeout), HTTP_TIMEOUT_SEC))
    if not reply:
        return {"exposed": False, "auth_required": False, "reply_prefix": None}

    if reply.startswith(b"+PONG"):
        return {"exposed": True, "auth_required": False, "reply_prefix": "+PONG"}
    if reply.startswith(b"-NOAUTH") or reply.startswith(b"-ERR"):
        return {"exposed": False, "auth_required": True, "reply_prefix": reply[:16].decode("ascii", errors="ignore")}
    return {"exposed": False, "auth_required": False, "reply_prefix": None}


def probe_mongodb_readonly(
    host: str,
    port: int = MONGODB_PORT,
    timeout: float = TCP_TIMEOUT_SEC,
    tcp_exchange: Optional[Callable[[str, int, List[bytes], float], List[bytes]]] = None,
) -> Dict[str, Any]:
    """Envía exclusivamente OP_MSG hello y listDatabases(nameOnly=True) sin consultar colecciones."""
    hello_frame = build_mongodb_op_msg({"hello": 1, "$db": "admin"}, request_id=1)
    list_dbs_frame = build_mongodb_op_msg(
        {"listDatabases": 1, "nameOnly": True, "$db": "admin"},
        request_id=2,
    )
    exchange = tcp_exchange if tcp_exchange is not None else _default_mongo_tcp_exchange
    replies = exchange(host, port, [hello_frame, list_dbs_frame], min(float(timeout), HTTP_TIMEOUT_SEC))
    if not replies:
        return {"exposed": False, "hello_ok": False, "databases_count": 0}

    hello_doc = parse_mongodb_op_msg(replies[0]) or {}
    hello_ok = bool(hello_doc.get("ok") in (1, 1.0, True))
    if not hello_ok or len(replies) < 2:
        return {"exposed": False, "hello_ok": hello_ok, "databases_count": 0}

    list_doc = parse_mongodb_op_msg(replies[1]) or {}
    list_ok = bool(list_doc.get("ok") in (1, 1.0, True))
    auth_error = list_doc.get("code") == 13 or str(list_doc.get("codeName") or "").lower() == "unauthorized"
    databases = list_doc.get("databases")

    if list_ok and not auth_error and isinstance(databases, list):
        return {
            "exposed": True,
            "hello_ok": True,
            "databases_count": len(databases),
        }

    return {
        "exposed": False,
        "hello_ok": hello_ok,
        "auth_required": auth_error,
        "databases_count": 0,
    }


# =====================================================================
# 5. Orquestador de Escaneo por Activo y Batch Async
# =====================================================================

def scan_shadow_ai_and_data(
    subdomain: str,
    resolved_ips: Optional[List[str]] = None,
    cname: Optional[str] = None,
    bucket_urls: Optional[List[str]] = None,
    is_wildcard: bool = False,
    transport: Optional[httpx.BaseTransport] = None,
    tcp_port_checker: Optional[Callable[[str, int, float], bool]] = None,
    redis_exchange: Optional[Callable[[str, int, bytes, float], Optional[bytes]]] = None,
    mongo_exchange: Optional[Callable[[str, int, List[bytes], float], List[bytes]]] = None,
    min_interval: float = MIN_HOST_INTERVAL_SEC,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Audita Shadow AI (Ollama, vLLM, MLflow, Jupyter) y servicios de datos sin auth en modo solo lectura."""
    clean_sub = (subdomain or "").strip().lower().rstrip(".")
    checked_at = datetime.now(timezone.utc).isoformat()

    # Invariante #3: exclusión estricta Wildcard DNS (0 TCP / 0 HTTP)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "requests_sent": 0,
            "findings": [],
            "checked_at": checked_at,
        }

    guard = _ReadOnlyHostGuard(min_interval=min_interval, clock_fn=clock_fn, sleep_fn=sleep_fn)
    port_checker = tcp_port_checker if tcp_port_checker is not None else _tcp_port_is_open
    # Si hay transport mockeado en pruebas y no se pasó tcp_port_checker, evitar abrir sockets reales
    skip_tcp_precheck = transport is not None and tcp_port_checker is None

    findings: List[Dict[str, Any]] = []
    target_hosts = list(dict.fromkeys([clean_sub] + [str(ip).strip() for ip in (resolved_ips or []) if str(ip).strip()]))
    primary_tcp_target = (resolved_ips[0].strip() if resolved_ips and str(resolved_ips[0]).strip() else clean_sub)

    client_kwargs: Dict[str, Any] = {
        "verify": False,
        "follow_redirects": False,
        "timeout": HTTP_TIMEOUT_SEC,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    def _port_reachable(host: str, port: int) -> bool:
        if skip_tcp_precheck:
            return True
        return port_checker(host, port, TCP_TIMEOUT_SEC)

    with httpx.Client(**client_kwargs) as client:
        # 1. Ollama (:11434 GET /api/tags)
        if not guard.is_tripped(clean_sub) and _port_reachable(primary_tcp_target, OLLAMA_PORT):
            resp = guard.safe_get(client, clean_sub, f"http://{clean_sub}:{OLLAMA_PORT}/api/tags")
            if resp and resp["status_code"] == 200:
                meta = validate_ollama_tags(resp["body_text"])
                if meta:
                    findings.append(
                        {
                            "code": "SHADOW_AI_UNAUTH_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": sanitize_evidence_payload(
                                {
                                    "subdomain": clean_sub,
                                    "service": "Ollama",
                                    "port": OLLAMA_PORT,
                                    "path": "/api/tags",
                                    "models_count": meta["models_count"],
                                    "model_names": meta["model_names"],
                                },
                                max_bytes=MAX_EVIDENCE_BYTES,
                            ),
                            "summary": (
                                f"Instancia Ollama (Shadow AI) expuesta sin autenticación en '{clean_sub}:{OLLAMA_PORT}' "
                                f"({meta['models_count']} modelos listados)."
                            ),
                        }
                    )

        # 2. vLLM (:8000 y HTTPS/HTTP GET /v1/models)
        vllm_targets: List[Tuple[str, int]] = []
        if _port_reachable(primary_tcp_target, VLLM_PORT):
            vllm_targets.append((f"http://{clean_sub}:{VLLM_PORT}/v1/models", VLLM_PORT))
        if _port_reachable(primary_tcp_target, 443):
            vllm_targets.append((f"https://{clean_sub}/v1/models", 443))

        for url, port_num in vllm_targets:
            if guard.is_tripped(clean_sub):
                break
            resp = guard.safe_get(client, clean_sub, url)
            if resp and resp["status_code"] == 200:
                meta = validate_vllm_models(resp["body_text"])
                if meta:
                    findings.append(
                        {
                            "code": "SHADOW_AI_UNAUTH_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": sanitize_evidence_payload(
                                {
                                    "subdomain": clean_sub,
                                    "service": "vLLM",
                                    "port": port_num,
                                    "path": "/v1/models",
                                    "models_count": meta["models_count"],
                                    "model_ids": meta["model_ids"],
                                },
                                max_bytes=MAX_EVIDENCE_BYTES,
                            ),
                            "summary": (
                                f"Servidor de inferencia vLLM (Shadow AI) expuesto sin autenticación en '{clean_sub}:{port_num}' "
                                f"({meta['models_count']} modelos listados)."
                            ),
                        }
                    )
                    break

        # 3. MLflow (:5000 y HTTPS GET /api/2.0/mlflow/experiments/search?max_results=1)
        mlflow_path = "/api/2.0/mlflow/experiments/search?max_results=1"
        mlflow_targets: List[Tuple[str, int]] = []
        if _port_reachable(primary_tcp_target, MLFLOW_PORT):
            mlflow_targets.append((f"http://{clean_sub}:{MLFLOW_PORT}{mlflow_path}", MLFLOW_PORT))
        if _port_reachable(primary_tcp_target, 443):
            mlflow_targets.append((f"https://{clean_sub}{mlflow_path}", 443))

        for url, port_num in mlflow_targets:
            if guard.is_tripped(clean_sub):
                break
            resp = guard.safe_get(client, clean_sub, url)
            if resp and resp["status_code"] == 200:
                meta = validate_mlflow_experiments(resp["body_text"])
                if meta:
                    findings.append(
                        {
                            "code": "SHADOW_AI_UNAUTH_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": sanitize_evidence_payload(
                                {
                                    "subdomain": clean_sub,
                                    "service": "MLflow",
                                    "port": port_num,
                                    "path": mlflow_path,
                                    "experiments_returned_count": meta["experiments_returned_count"],
                                },
                                max_bytes=MAX_EVIDENCE_BYTES,
                            ),
                            "summary": (
                                f"Servidor MLflow (Shadow AI) expuesto sin autenticación en '{clean_sub}:{port_num}'."
                            ),
                        }
                    )
                    break

        # 4. Jupyter Notebook / Lab (:8888 GET /api/sessions y GET /tree sin redirect a /login)
        if not guard.is_tripped(clean_sub) and _port_reachable(primary_tcp_target, JUPYTER_PORT):
            for j_path in ("/api/sessions", "/tree"):
                if guard.is_tripped(clean_sub):
                    break
                resp = guard.safe_get(client, clean_sub, f"http://{clean_sub}:{JUPYTER_PORT}{j_path}")
                if not resp:
                    continue
                meta = validate_jupyter_unauth(j_path, resp["status_code"], resp["headers_lower"], resp["body_text"])
                if meta:
                    findings.append(
                        {
                            "code": "SHADOW_AI_UNAUTH_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": sanitize_evidence_payload(
                                {
                                    "subdomain": clean_sub,
                                    "service": "Jupyter",
                                    "port": JUPYTER_PORT,
                                    **meta,
                                },
                                max_bytes=MAX_EVIDENCE_BYTES,
                            ),
                            "summary": (
                                f"Instancia Jupyter Notebook/Lab expuesta sin autenticación en '{clean_sub}:{JUPYTER_PORT}' "
                                f"(confirmado en '{meta['endpoint_confirmed']}' sin redirección a login)."
                            ),
                        }
                    )
                    break

        # 5. Elasticsearch (:9200 GET /)
        if not guard.is_tripped(clean_sub) and _port_reachable(primary_tcp_target, ELASTICSEARCH_PORT):
            resp = guard.safe_get(client, clean_sub, f"http://{clean_sub}:{ELASTICSEARCH_PORT}/")
            if resp and resp["status_code"] == 200:
                meta = validate_elasticsearch_root(resp["body_text"])
                if meta:
                    findings.append(
                        {
                            "code": "DATA_SERVICE_UNAUTH_EXPOSED",
                            "severity": "CRITICAL",
                            "subdomain": clean_sub,
                            "evidence": sanitize_evidence_payload(
                                {
                                    "subdomain": clean_sub,
                                    "service": "Elasticsearch",
                                    "port": ELASTICSEARCH_PORT,
                                    "cluster_name": meta["cluster_name"],
                                    "version": meta["version"],
                                },
                                max_bytes=MAX_EVIDENCE_BYTES,
                            ),
                            "summary": (
                                f"Clúster Elasticsearch ('{meta['cluster_name']}') expuesto sin autenticación "
                                f"en '{clean_sub}:{ELASTICSEARCH_PORT}'."
                            ),
                        }
                    )

        # 6. Buckets S3 / GCS públicos referenciados (GET <bucket_url>?max-keys=1)
        bucket_refs = extract_referenced_bucket_urls({"cname": cname, "bucket_urls": bucket_urls})
        for provider, b_url in bucket_refs:
            if guard.is_tripped(clean_sub):
                break
            sep = "&" if "?" in b_url else "?"
            probe_url = f"{b_url}{sep}max-keys=1"
            resp = guard.safe_get(client, clean_sub, probe_url)
            if resp and resp["status_code"] == 200 and validate_s3_gcs_list_bucket_xml(resp["body_text"]):
                findings.append(
                    {
                        "code": "DATA_SERVICE_UNAUTH_EXPOSED",
                        "severity": "CRITICAL",
                        "subdomain": clean_sub,
                        "evidence": sanitize_evidence_payload(
                            {
                                "subdomain": clean_sub,
                                "service": provider,
                                "bucket_url": b_url,
                                "port": 443,
                                "public_listing_confirmed": True,
                            },
                            max_bytes=MAX_EVIDENCE_BYTES,
                        ),
                        "summary": (
                            f"Bucket público {provider} ('{b_url}') referenciado por '{clean_sub}' permite "
                            "listado sin autenticación (<ListBucketResult>)."
                        ),
                    }
                )

    # 7. Redis (:6379 PING-only vía TCP CONNECT)
    if (redis_exchange is not None) or (not skip_tcp_precheck and _port_reachable(primary_tcp_target, REDIS_PORT)):
        redis_res = probe_redis_ping(primary_tcp_target, port=REDIS_PORT, tcp_exchange=redis_exchange)
        if redis_res["exposed"]:
            findings.append(
                {
                    "code": "DATA_SERVICE_UNAUTH_EXPOSED",
                    "severity": "CRITICAL",
                    "subdomain": clean_sub,
                    "evidence": sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "ip": primary_tcp_target,
                            "service": "Redis",
                            "port": REDIS_PORT,
                            "command_sent": "PING",
                            "reply": "+PONG",
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    ),
                    "summary": (
                        f"Instancia Redis expuesta sin autenticación en '{primary_tcp_target}:{REDIS_PORT}' "
                        "(respondió +PONG a sonda PING de solo lectura)."
                    ),
                }
            )

    # 8. MongoDB (:27017 OP_MSG hello + listDatabases nameOnly=True vía TCP CONNECT)
    if (mongo_exchange is not None) or (not skip_tcp_precheck and _port_reachable(primary_tcp_target, MONGODB_PORT)):
        mongo_res = probe_mongodb_readonly(primary_tcp_target, port=MONGODB_PORT, tcp_exchange=mongo_exchange)
        if mongo_res["exposed"]:
            findings.append(
                {
                    "code": "DATA_SERVICE_UNAUTH_EXPOSED",
                    "severity": "CRITICAL",
                    "subdomain": clean_sub,
                    "evidence": sanitize_evidence_payload(
                        {
                            "subdomain": clean_sub,
                            "ip": primary_tcp_target,
                            "service": "MongoDB",
                            "port": MONGODB_PORT,
                            "name_only": True,
                            "databases_count": mongo_res["databases_count"],
                        },
                        max_bytes=MAX_EVIDENCE_BYTES,
                    ),
                    "summary": (
                        f"Instancia MongoDB expuesta sin autenticación en '{primary_tcp_target}:{MONGODB_PORT}' "
                        f"(listDatabases nameOnly=true retornó {mongo_res['databases_count']} bases)."
                    ),
                }
            )

    return {
        "subdomain": clean_sub,
        "status": "CIRCUIT_BREAKER_TRIPPED" if guard.is_tripped(clean_sub) else ("ALERT" if findings else "OK"),
        "requests_sent": guard.requests_sent,
        "targets_evaluated": target_hosts[:4],
        "findings": findings,
        "checked_at": checked_at,
    }


async def scan_shadow_ai_and_data_batch(
    non_wildcard_assets: List[Dict[str, Any]],
    transport: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Any]:
    """Ejecuta auditoría de Shadow AI y Servicios de Datos sobre activos no-wildcard."""
    sem = asyncio.Semaphore(4)

    async def _run_one(asset: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        sub = (asset.get("subdomain") or "").strip().lower().rstrip(".")
        is_wc = asset.get("is_wildcard") is True
        ips = [str(ip).strip() for ip in (asset.get("ips") or []) if str(ip).strip()]
        cname = asset.get("cname")
        b_urls = asset.get("bucket_urls")
        async with sem:
            res = await asyncio.to_thread(
                scan_shadow_ai_and_data,
                sub,
                ips,
                cname,
                b_urls,
                is_wc,
                transport,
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
