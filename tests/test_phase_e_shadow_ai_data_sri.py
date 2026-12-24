# tests/test_phase_e_shadow_ai_data_sri.py
"""Suite 100% offline para Fase E:
- Shadow AI (Ollama, vLLM, MLflow, Jupyter) solo lectura GET sin prompts
- Servicios de datos sin auth (Elasticsearch, Redis PING-only, MongoDB OP_MSG nameOnly:true, S3/GCS ?max-keys=1)
- Cadena de suministro Frontend SRI (HTMLParser, CSP script-src, NXDOMAIN CRITICAL vs activo LOW)
- Exclusión Wildcard DNS, compliance_profile, deduplicación canónica, histéresis 2-de-2 y Cero IA
"""
import asyncio
import datetime as dt
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, patch

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.dangling_dns_scanner import DNSLookupAdapter
from modules.shadow_ai_and_data_scanner import (
    REDIS_PING_PAYLOAD,
    build_mongodb_op_msg,
    parse_mongodb_op_msg,
    probe_mongodb_readonly,
    probe_redis_ping,
    scan_shadow_ai_and_data,
    validate_s3_gcs_list_bucket_xml,
)
from modules.supply_chain_sri_scanner import (
    extract_csp_script_src_domains,
    scan_supply_chain_sri,
    validate_sri_integrity,
)
from services.deterministic_engine import build_deterministic_finding
from services.diff_engine import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_PENDING,
    build_finding_key_from_dict,
)
from services.notifier import _assert_zero_exposure
from services.orchestrator import reverify_pending_findings, run_active_readonly_scan


# =====================================================================
# Guardarraíles Offline (GET estricto, Fake DNS, Clock Instantáneo, Fake Firestore)
# =====================================================================

class StrictGetGuardTransport(httpx.BaseTransport):
    """Asegura que el 100% de las peticiones HTTP sean GET con cuerpo vacío (sin prompts ni mutaciones)."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler
        self.requests: List[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        assert request.method == "GET", f"Solo se permite GET en Fase E, recibió {request.method}"
        body = request.read()
        assert body in (b"", None), f"Cuerpo GET debe estar vacío (prohibido prompts): {body!r}"
        self.requests.append(request)
        return self._handler(request)


def _instant_clock() -> Tuple[Callable[[], float], Callable[[float], None]]:
    state = {"t": 0.0}

    def clock() -> float:
        return state["t"]

    def sleeper(dt_sec: float) -> None:
        state["t"] += max(0.0, float(dt_sec))

    return clock, sleeper


class FakeDNSAdapter(DNSLookupAdapter):
    def __init__(self, table: Dict[Tuple[str, str], Tuple[str, List[Any]]]) -> None:
        super().__init__()
        self._table = {(q.lower().rstrip("."), r.upper()): v for (q, r), v in table.items()}
        self.queries: List[Tuple[str, str]] = []

    def resolve_records(self, qname: str, rdtype: str) -> Tuple[str, List[Any]]:
        key = (qname.lower().rstrip("."), rdtype.upper())
        self.queries.append(key)
        return self._table.get(key, ("NO_ANSWER", []))


class FakeSnapshot:
    def __init__(self, doc_id: str, data: Optional[Dict[str, Any]]):
        self.id = doc_id
        self._data = dict(data) if data is not None else None

    @property
    def exists(self) -> bool:
        return self._data is not None

    def to_dict(self) -> Optional[Dict[str, Any]]:
        return dict(self._data) if self._data is not None else None


class FakeDocumentRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], path: str, doc_id: str):
        self._store = store
        self._path = path
        self.id = doc_id

    def get(self) -> FakeSnapshot:
        return FakeSnapshot(self.id, self._store.get(self._path))

    def set(self, data: Dict[str, Any], merge: bool = False) -> None:
        if merge and self._path in self._store:
            merged = dict(self._store[self._path])
            merged.update(data)
            self._store[self._path] = merged
        else:
            self._store[self._path] = dict(data)

    def collection(self, name: str) -> "FakeCollectionRef":
        return FakeCollectionRef(self._store, f"{self._path}/{name}")


class FakeCollectionRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], prefix: str):
        self._store = store
        self._prefix = prefix

    def document(self, doc_id: Optional[str] = None) -> FakeDocumentRef:
        final_id = doc_id or uuid.uuid4().hex
        return FakeDocumentRef(self._store, f"{self._prefix}/{final_id}", final_id)

    def add(self, data: Dict[str, Any]):
        doc_ref = self.document()
        doc_ref.set(data)
        return (None, doc_ref)

    def stream(self) -> List[FakeSnapshot]:
        prefix_slash = f"{self._prefix}/"
        snaps: List[FakeSnapshot] = []
        for path, doc in list(self._store.items()):
            if path.startswith(prefix_slash):
                remainder = path[len(prefix_slash):]
                if "/" not in remainder:
                    snaps.append(FakeSnapshot(remainder, doc))
        return snaps


class FakeFirestore:
    def __init__(self) -> None:
        self.store: Dict[str, Dict[str, Any]] = {}

    def collection(self, name: str) -> FakeCollectionRef:
        return FakeCollectionRef(self.store, name)


# =====================================================================
# 1. Guardarraíles de Solo Lectura: Redis PING-only, MongoDB OP_MSG, Wildcard 0 Tráfico
# =====================================================================

def test_redis_ping_only_guardrail_and_noauth_negative():
    sent_payloads: List[bytes] = []

    def fake_redis_open(host: str, port: int, payload: bytes, timeout: float) -> bytes:
        sent_payloads.append(payload)
        assert payload == REDIS_PING_PAYLOAD == b"*1\r\n$4\r\nPING\r\n"
        for forbidden in (b"CONFIG", b"EVAL", b"KEYS", b"INFO", b"GET", b"SET"):
            assert forbidden not in payload.upper()
        return b"+PONG\r\n"

    res_open = probe_redis_ping("203.0.113.10", tcp_exchange=fake_redis_open)
    assert res_open["exposed"] is True
    assert res_open["reply_prefix"] == "+PONG"
    assert sent_payloads == [b"*1\r\n$4\r\nPING\r\n"]

    # Negativo: Redis con autenticación (-NOAUTH) -> NO expuesto
    def fake_redis_auth(host: str, port: int, payload: bytes, timeout: float) -> bytes:
        assert payload == REDIS_PING_PAYLOAD
        return b"-NOAUTH Authentication required.\r\n"

    res_auth = probe_redis_ping("203.0.113.10", tcp_exchange=fake_redis_auth)
    assert res_auth["exposed"] is False
    assert res_auth["auth_required"] is True


def test_mongodb_op_msg_readonly_name_only_guardrail_and_unauthorized_negative():
    decoded_commands: List[Dict[str, Any]] = []

    def fake_mongo_open(host: str, port: int, frames: List[bytes], timeout: float) -> List[bytes]:
        assert len(frames) == 2
        for frame in frames:
            cmd = parse_mongodb_op_msg(frame)
            assert cmd is not None
            decoded_commands.append(cmd)
        # Verificar estrictamente solo hello + listDatabases(nameOnly=True)
        assert decoded_commands[0].get("hello") == 1
        assert decoded_commands[1].get("listDatabases") == 1
        assert decoded_commands[1].get("nameOnly") is True
        assert "find" not in decoded_commands[1] and "listCollections" not in decoded_commands[1]

        reply_hello = build_mongodb_op_msg({"ok": 1, "isWritablePrimary": True}, request_id=10)
        reply_list = build_mongodb_op_msg(
            {"ok": 1, "databases": [{"name": "admin"}, {"name": "prod_app"}]},
            request_id=11,
        )
        return [reply_hello, reply_list]

    res_open = probe_mongodb_readonly("203.0.113.10", tcp_exchange=fake_mongo_open)
    assert res_open["exposed"] is True
    assert res_open["databases_count"] == 2

    # Negativo: MongoDB exige autenticación (code 13 Unauthorized) -> NO expuesto
    def fake_mongo_auth(host: str, port: int, frames: List[bytes], timeout: float) -> List[bytes]:
        reply_hello = build_mongodb_op_msg({"ok": 1}, request_id=20)
        reply_unauth = build_mongodb_op_msg(
            {"ok": 0, "code": 13, "codeName": "Unauthorized", "errmsg": "Command listDatabases requires authentication"},
            request_id=21,
        )
        return [reply_hello, reply_unauth]

    res_unauth = probe_mongodb_readonly("203.0.113.10", tcp_exchange=fake_mongo_auth)
    assert res_unauth["exposed"] is False
    assert res_unauth["auth_required"] is True


def test_wildcard_assets_send_zero_http_and_zero_tcp_in_both_phase_e_scanners():
    def fail_http(req: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Wildcard no debe emitir HTTP: {req.url}")

    def fail_tcp(*args, **kwargs):
        raise AssertionError("Wildcard no debe abrir sockets TCP")

    guard = StrictGetGuardTransport(fail_http)
    spy_dns = FakeDNSAdapter({})

    res_ai = scan_shadow_ai_and_data(
        "pr-9.dev.example.com",
        resolved_ips=["203.0.113.10"],
        cname="bucket.s3.amazonaws.com",
        is_wildcard=True,
        transport=guard,
        tcp_port_checker=fail_tcp,
        redis_exchange=fail_tcp,
        mongo_exchange=fail_tcp,
    )
    assert res_ai["status"] == "SKIPPED_WILDCARD"
    assert res_ai["requests_sent"] == 0

    res_sri = scan_supply_chain_sri(
        "pr-9.dev.example.com",
        is_wildcard=True,
        transport=guard,
        dns_adapter=spy_dns,
    )
    assert res_sri["status"] == "SKIPPED_WILDCARD"
    assert res_sri["requests_sent"] == 0
    assert guard.requests == []
    assert spy_dns.queries == []


# =====================================================================
# 2. Detección Positiva y Negativa: Shadow AI (4) + Servicios de Datos (4)
# =====================================================================

def test_shadow_ai_and_data_services_positive_and_negative_detection():
    s3_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        "<Name>corp-public-assets</Name>"
        "<Contents><Key>do_not_leak_filename.csv</Key></Contents>"
        "</ListBucketResult>"
    )

    def handler_all_exposed(req: httpx.Request) -> httpx.Response:
        url_str = str(req.url)
        port = req.url.port
        path = req.url.path

        if port == 11434 and path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "llama3:8b"}, {"name": "mistral:7b"}]})
        if port == 8000 and path == "/v1/models":
            return httpx.Response(200, json={"object": "list", "data": [{"id": "meta-llama/Llama-3"}]})
        if port == 5000 and path == "/api/2.0/mlflow/experiments/search":
            assert req.url.params.get("max_results") == "1"
            return httpx.Response(200, json={"experiments": [{"experiment_id": "0"}]})
        if port == 8888 and path == "/api/sessions":
            return httpx.Response(200, json=[{"id": "sess-1"}])
        if port == 9200 and path == "/":
            return httpx.Response(200, json={"cluster_name": "prod-es", "version": {"number": "8.13.0"}})
        if "corp-public-assets.s3.amazonaws.com" in url_str:
            assert req.url.params.get("max-keys") == "1"
            return httpx.Response(200, headers={"Content-Type": "application/xml"}, text=s3_xml)
        return httpx.Response(404, text="Not Found")

    guard = StrictGetGuardTransport(handler_all_exposed)
    clock, sleeper = _instant_clock()

    res = scan_shadow_ai_and_data(
        subdomain="ml.example.com",
        resolved_ips=["203.0.113.50"],
        cname="corp-public-assets.s3.amazonaws.com",
        is_wildcard=False,
        transport=guard,
        redis_exchange=lambda h, p, payload, t: b"+PONG\r\n",
        mongo_exchange=lambda h, p, frames, t: [
            build_mongodb_op_msg({"ok": 1}, 1),
            build_mongodb_op_msg({"ok": 1, "databases": [{"name": "admin"}]}, 2),
        ],
        clock_fn=clock,
        sleep_fn=sleeper,
    )

    found_services = {(f["code"], f["evidence"]["service"]): f for f in res["findings"]}
    expected_pairs = {
        ("SHADOW_AI_UNAUTH_EXPOSED", "Ollama"),
        ("SHADOW_AI_UNAUTH_EXPOSED", "vLLM"),
        ("SHADOW_AI_UNAUTH_EXPOSED", "MLflow"),
        ("SHADOW_AI_UNAUTH_EXPOSED", "Jupyter"),
        ("DATA_SERVICE_UNAUTH_EXPOSED", "Elasticsearch"),
        ("DATA_SERVICE_UNAUTH_EXPOSED", "AWS S3"),
        ("DATA_SERVICE_UNAUTH_EXPOSED", "Redis"),
        ("DATA_SERVICE_UNAUTH_EXPOSED", "MongoDB"),
    }
    assert set(found_services.keys()) == expected_pairs
    assert all(f["severity"] == "CRITICAL" for f in res["findings"])

    # Jamás almacenar contenido o nombres de objetos de S3
    assert "do_not_leak_filename.csv" not in json.dumps(res)

    # Anti-XXE en validación XML de bucket
    assert validate_s3_gcs_list_bucket_xml('<!DOCTYPE foo [<!ENTITY x "y">]><ListBucketResult/>') is False

    # Caso negativo: Jupyter redirigiendo a /login y S3 devolviendo 403 AccessDenied -> 0 hallazgos
    def handler_protected(req: httpx.Request) -> httpx.Response:
        if req.url.port == 8888:
            return httpx.Response(302, headers={"Location": "/login?next=%2Ftree"})
        if "private-bucket.s3.amazonaws.com" in str(req.url):
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        return httpx.Response(401, text="Unauthorized")

    guard_prot = StrictGetGuardTransport(handler_protected)
    c2, s2 = _instant_clock()
    res_prot = scan_shadow_ai_and_data(
        subdomain="secure-ml.example.com",
        resolved_ips=["203.0.113.51"],
        cname="private-bucket.s3.amazonaws.com",
        transport=guard_prot,
        redis_exchange=lambda h, p, payload, t: b"-NOAUTH\r\n",
        mongo_exchange=lambda h, p, frames, t: [
            build_mongodb_op_msg({"ok": 1}, 1),
            build_mongodb_op_msg({"ok": 0, "code": 13, "codeName": "Unauthorized"}, 2),
        ],
        clock_fn=c2,
        sleep_fn=s2,
    )
    assert res_prot["findings"] == []


# =====================================================================
# 3. Cadena de Suministro Frontend (SRI + CSP script-src + NXDOMAIN)
# =====================================================================

def test_supply_chain_sri_valid_protected_vs_missing_sri_low_vs_dead_domain_critical():
    valid_sha384 = "sha384-" + ("A" * 64)
    assert validate_sri_integrity(valid_sha384, has_crossorigin=True)["sri_valid"] is True
    assert validate_sri_integrity(valid_sha384, has_crossorigin=False)["sri_valid"] is False
    assert validate_sri_integrity("md5-short", has_crossorigin=True)["sri_valid"] is False

    csp_header = "default-src 'self'; script-src 'self' https://cdn.good.example https://analytics.active.example"
    assert extract_csp_script_src_domains(csp_header) == ["cdn.good.example", "analytics.active.example"]

    # 3a. Página con solo script propio + script externo con SRI válido -> 0 alertas
    safe_html = (
        f'<html><head>'
        f'<script src="/static/local.js"></script>'
        f'<script src="https://cdn.good.example/lib.min.js" integrity="{valid_sha384}" crossorigin="anonymous"></script>'
        f"</head><body>OK</body></html>"
    )
    guard_safe = StrictGetGuardTransport(
        lambda req: httpx.Response(200, headers={"Content-Type": "text/html", "Content-Security-Policy": csp_header}, text=safe_html)
    )
    c1, s1 = _instant_clock()
    res_safe = scan_supply_chain_sri(
        "clean.example.com",
        transport=guard_safe,
        dns_adapter=FakeDNSAdapter({}),
        clock_fn=c1,
        sleep_fn=s1,
    )
    assert res_safe["status"] == "OK"
    assert res_safe["findings"] == []
    assert res_safe["external_scripts_count"] == 1

    # 3b. Página con 1 script externo activo sin SRI (LOW) + 1 script externo en dominio NXDOMAIN sin SRI (CRITICAL)
    risky_html = (
        f'<html><head>'
        f'<script src="https://cdn.good.example/lib.min.js" integrity="{valid_sha384}" crossorigin="anonymous"></script>'
        f'<script src="https://analytics.active.example/tag.js?token=ignore_me"></script>'
        f'<script src="//expired-widget.dead-domain.example/v1.js"></script>'
        f"</head><body>App</body></html>"
    )
    fake_dns = FakeDNSAdapter(
        {
            ("analytics.active.example", "A"): ("OK", ["198.51.100.20"]),
            ("expired-widget.dead-domain.example", "A"): ("NXDOMAIN", []),
            ("expired-widget.dead-domain.example", "AAAA"): ("NXDOMAIN", []),
        }
    )
    guard_risky = StrictGetGuardTransport(
        lambda req: httpx.Response(200, headers={"Content-Type": "text/html", "Content-Security-Policy": csp_header}, text=risky_html)
    )
    c2, s2 = _instant_clock()
    res_risky = scan_supply_chain_sri(
        "web.example.com",
        transport=guard_risky,
        dns_adapter=fake_dns,
        clock_fn=c2,
        sleep_fn=s2,
    )

    by_code = {f["code"]: f for f in res_risky["findings"]}
    assert set(by_code.keys()) == {"DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING", "EXTERNAL_SCRIPT_MISSING_SRI"}

    f_dead = by_code["DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING"]
    assert f_dead["severity"] == "CRITICAL"
    assert f_dead["evidence"]["script_domain"] == "expired-widget.dead-domain.example"
    assert f_dead["evidence"]["dns_status"] == "NXDOMAIN"

    f_sri = by_code["EXTERNAL_SCRIPT_MISSING_SRI"]
    assert f_sri["severity"] == "LOW"
    assert f_sri["evidence"]["script_domains"] == ["analytics.active.example"]
    # Query string eliminada para evitar retener tokens/PII
    assert "token=ignore_me" not in json.dumps(f_sri)


# =====================================================================
# 4. Integración: compliance_profile, Histéresis 2-de-2, Deduplicación y Cero IA
# =====================================================================

def test_phase_e_compliance_profiles_hysteresis_2_of_2_and_zero_ai():
    samples = [
        ("SHADOW_AI_UNAUTH_EXPOSED", "CRITICAL", "SHADOW_AI", {"service": "Ollama", "port": 11434}),
        ("DATA_SERVICE_UNAUTH_EXPOSED", "CRITICAL", "PORT_EXPOSURE", {"service": "Redis", "ip": "203.0.113.10", "port": 6379}),
        ("DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING", "CRITICAL", "SUPPLY_CHAIN", {"script_domain": "dead.example"}),
        ("EXTERNAL_SCRIPT_MISSING_SRI", "LOW", "SUPPLY_CHAIN", {"script_domains": ["cdn.example"], "missing_sri_count": 1}),
    ]

    with patch("google.genai.Client") as mock_genai:
        for code, expected_sev, expected_cat, ev in samples:
            f_glob = build_deterministic_finding(
                {"code": code, "subdomain": "app.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="GLOBAL",
            )
            f_us = build_deterministic_finding(
                {"code": code, "subdomain": "app.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="US_NIST_SOC2",
            )
            f_cl = build_deterministic_finding(
                {"code": code, "subdomain": "app.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="CL_ANCI",
            )

            assert f_glob["severity"] == expected_sev
            assert f_glob["category"] == expected_cat
            assert "21.663" not in f_glob["compliance_reference"]
            assert "ANCI" not in f_glob["compliance_reference"]
            assert "21.663" not in f_us["compliance_reference"]
            assert "21.663" in f_cl["compliance_reference"]

            with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
                _assert_zero_exposure(f"Alerta técnica {code}")

        # Claves canónicas distintas por servicio (Ollama vs vLLM, Redis vs MongoDB)
        k_ollama, _, _ = build_finding_key_from_dict(
            "t1", {"code": "SHADOW_AI_UNAUTH_EXPOSED", "subdomain": "ml.example.com", "evidence": {"service": "Ollama", "port": 11434}}
        )
        k_vllm, _, _ = build_finding_key_from_dict(
            "t1", {"code": "SHADOW_AI_UNAUTH_EXPOSED", "subdomain": "ml.example.com", "evidence": {"service": "vLLM", "port": 8000}}
        )
        assert k_ollama != k_vllm

    mock_genai.assert_not_called()

    # Integración end-to-end Orchestrator + Histéresis 2-de-2
    fake_db = FakeFirestore()
    fake_db.store["tenants/global_ops"] = {
        "name": "Global Ops",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
        "alert_email": "soc@ops.org",
        "alert_phone": "+15552223333",
    }
    fake_db.store["tenants/global_ops/domains/example_com"] = {
        "domain_id": "example_com",
        "fqdn": "example.com",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/global_ops/assets/web_example_com"] = {
        "asset_id": "web_example_com",
        "domain_id": "example_com",
        "root_domain": "example.com",
        "subdomain": "web.example.com",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["203.0.113.50"],
    }

    t0 = dt.datetime(2026, 12, 23, 21, 50, 0, tzinfo=dt.timezone.utc)
    fake_sri_batch = {
        "by_subdomain": {"web.example.com": {"status": "ALERT"}},
        "raw_findings": [
            {
                "code": "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING",
                "severity": "CRITICAL",
                "subdomain": "web.example.com",
                "evidence": {
                    "subdomain": "web.example.com",
                    "script_domain": "dead-cdn.expired.org",
                    "dns_status": "NXDOMAIN",
                },
            }
        ],
    }

    with patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "web.example.com", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={
             "email_dns": {}, "rdap": {}, "ports": {}, "ssl_by_subdomain": {}, "http_headers_by_subdomain": {}, "raw_findings": []
         }), \
         patch("services.orchestrator.run_dangling_dns_and_cloud_takeover_batch", new_callable=AsyncMock, return_value={"by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.scan_shadow_apis_and_debug_batch", new_callable=AsyncMock, return_value={"by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.scan_shadow_ai_and_data_batch", new_callable=AsyncMock, return_value={"by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.scan_supply_chain_sri_batch", new_callable=AsyncMock, return_value=fake_sri_batch), \
         patch("google.genai.Client") as mock_genai_orch:
        scan1 = asyncio.run(
            run_active_readonly_scan(fake_db, "global_ops", "example_com", actor="scheduler", now_utc=t0)
        )

    mock_genai_orch.assert_not_called()
    assert scan1["pending_confirmation_count"] == 1
    assert scan1["findings"][0]["code"] == "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING"
    assert scan1["findings"][0]["lifecycle_status"] == LIFECYCLE_PENDING

    # 2da verificación focalizada confirma -> CONFIRMED + 1 alerta Cero Exposición
    mock_webhook_post = AsyncMock(return_value=httpx.Response(status_code=200, json={"status": "sent"}))
    recheck_sri_res = {
        "subdomain": "web.example.com",
        "status": "ALERT",
        "findings": fake_sri_batch["raw_findings"],
    }
    with patch("services.orchestrator.scan_supply_chain_sri", return_value=recheck_sri_res), \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai_rev:
        rev_res = asyncio.run(
            reverify_pending_findings(
                db=fake_db,
                tenant_id="global_ops",
                min_age_seconds=180,
                now_utc=t0 + dt.timedelta(minutes=4),
            )
        )

    mock_genai_rev.assert_not_called()
    assert rev_res["checked"] == 1
    assert rev_res["confirmed"] == 1
    assert rev_res["alerts_sent"] == 1
    mock_webhook_post.assert_awaited_once()

    fkey = scan1["findings"][0]["finding_key"]
    assert fake_db.store[f"tenants/global_ops/findings/{fkey}"]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    sent_payload = mock_webhook_post.call_args.kwargs["json"]
    outbound_text = json.dumps(
        {
            "mensaje": sent_payload["mensaje"],
            "asunto_email": sent_payload["asunto_email"],
            "html_email": sent_payload["html_email"],
        }
    )
    assert "CRITICAL" in outbound_text
    for forbidden in ("web.example.com", "example.com", "dead-cdn.expired.org", "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING"):
        assert forbidden not in outbound_text
