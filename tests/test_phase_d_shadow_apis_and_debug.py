# tests/test_phase_d_shadow_apis_and_debug.py
"""Suite 100% offline para Fase D: Shadow APIs y Endpoints de Depuración (Anti-Soft-404 SimHash 64-bit).

Cubre:
- SimHash 64-bit determinista, distancia de Hamming y descarte Soft-404 (HTML y Hamming <= 4)
- Guardarraíles estrictos: HEAD-only en heapdump (0 bytes), /.git/HEAD <= 128B, /.env <= 4KB + [REDACTED],
  GraphQL solo __typename por defecto (sin __schema), 0 peticiones en Wildcard, <= 5 RPS y circuit breaker 429/503
- Aserciones sintácticas positivas para OpenAPI/Swagger, GraphQL, Actuator, /.git/HEAD y /.env
- Integración con compliance_profile, deduplicación canónica, histéresis 2-de-2 y Cero IA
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

from modules.shadow_api_and_debug_scanner import (
    ACTUATOR_HEAPDUMP_PATH,
    ENV_FILE_MAX_BYTES,
    GIT_HEAD_MAX_BYTES,
    GRAPHQL_PATH,
    GRAPHQL_TYPENAME_BODY,
    compute_simhash64,
    hamming_distance64,
    parse_and_redact_env_file,
    scan_shadow_apis_and_debug,
    validate_actuator_json,
    validate_git_head,
    validate_graphql_response,
    validate_openapi_document,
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
# Guardarraíl HTTP Offline + Clock Instantáneo + Fake Firestore
# =====================================================================

class PhaseDGuardTransport(httpx.BaseTransport):
    """Intercepta toda petición HTTP y valida estrictamente métodos y cuerpos permitidos en Fase D."""

    def __init__(
        self,
        handler: Callable[[httpx.Request], httpx.Response],
        allow_introspection: bool = False,
    ) -> None:
        self._handler = handler
        self._allow_introspection = allow_introspection
        self.requests: List[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = request.read()

        if path == ACTUATOR_HEAPDUMP_PATH:
            assert request.method == "HEAD", f"heapdump debe usar estrictamente HEAD, recibió {request.method}"
            assert body in (b"", None)
        elif path == GRAPHQL_PATH:
            assert request.method == "POST", f"/graphql debe usar POST solo lectura, recibió {request.method}"
            body_text = body.decode("utf-8")
            assert "mutation" not in body_text.lower(), "Prohibido enviar mutation en GraphQL"
            if not self._allow_introspection:
                assert body_text == GRAPHQL_TYPENAME_BODY, f"Sin opt-in solo se permite __typename: {body_text}"
                assert "__schema" not in body_text
        else:
            assert request.method == "GET", f"Ruta {path} debe usar GET, recibió {request.method}"
            assert body in (b"", None), f"Cuerpo GET debe estar vacío en {path}"

        self.requests.append(request)
        return self._handler(request)


def _instant_clock() -> Tuple[Callable[[], float], Callable[[float], None], List[float]]:
    state = {"t": 0.0}
    sleeps: List[float] = []

    def clock() -> float:
        return state["t"]

    def sleeper(dt_sec: float) -> None:
        val = max(0.0, float(dt_sec))
        sleeps.append(val)
        state["t"] += val

    return clock, sleeper, sleeps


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
# 1. SimHash 64-bit y Calibración Canaria Anti-Soft-404
# =====================================================================

def test_simhash64_determinism_and_soft404_rejection_html_and_hamming():
    # Determinismo de SimHash 64-bit y distancia de Hamming
    base_txt = '{"error":"resource not found","code":"ERR_NOT_FOUND","hint":"check documentation for valid routes"}'
    same_txt = '{"error":"resource not found","code":"ERR_NOT_FOUND","hint":"check documentation for valid routes"}'
    diff_txt = '{"openapi":"3.1.0","info":{"title":"Billing API"},"paths":{"/v1/invoices":{"get":{}}}}'

    h1 = compute_simhash64(base_txt)
    h2 = compute_simhash64(same_txt)
    h3 = compute_simhash64(diff_txt)
    assert h1 == h2
    assert hamming_distance64(h1, h2) == 0
    assert hamming_distance64(h1, h3) > 4

    # Caso A: SPA devolviendo index.html (text/html, 200 OK) para /.env y /openapi.json -> 0 hallazgos
    spa_html = (
        "<!doctype html><html><head><title>App SPA</title></head>"
        "<body><div id='root'>APP_ENV=prod\nAPP_DEBUG=false</div></body></html>"
    )

    def handler_spa(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html; charset=utf-8"}, text=spa_html)

    guard_spa = PhaseDGuardTransport(handler_spa)
    c1, s1, _ = _instant_clock()
    res_spa = scan_shadow_apis_and_debug(
        "spa.example.com",
        transport=guard_spa,
        clock_fn=c1,
        sleep_fn=s1,
        canary_token="abc123def456",
    )
    assert res_spa["findings"] == []
    # Verifica las 3 sondas canarias GET exactas
    first_three = [r.url.path for r in guard_spa.requests[:3]]
    assert first_three == [
        "/sr-canary-abc123def456",
        "/sr-canary-abc123def456.json",
        "/sr-canary-abc123def456.env",
    ]

    # Caso B: API devolviendo JSON Soft-404 con 200 OK (Hamming <= 4 respecto al canario .json) -> 0 hallazgos
    soft404_json_template = (
        '{{"status":"NOT_FOUND","message":"Route {path} does not exist in gateway",'
        '"service":"edge-router","docs":"internal-only"}}'
    )

    def handler_json_soft404(req: httpx.Request) -> httpx.Response:
        if req.method == "HEAD":
            return httpx.Response(404)
        body = soft404_json_template.format(path=req.url.path)
        return httpx.Response(200, headers={"Content-Type": "application/json"}, text=body)

    guard_json = PhaseDGuardTransport(handler_json_soft404)
    c2, s2, _ = _instant_clock()
    res_json = scan_shadow_apis_and_debug(
        "gw.example.com",
        transport=guard_json,
        clock_fn=c2,
        sleep_fn=s2,
        canary_token="fedcba987654",
    )
    assert res_json["findings"] == []


# =====================================================================
# 2. Guardarraíles: HEAD heapdump (0B), /.env <= 4KB + [REDACTED], /.git/HEAD <= 128B,
#    GraphQL sin __schema, Wildcard 0 HTTP, <= 5 RPS y Circuit Breaker 429/503
# =====================================================================

def test_guardrails_heapdump_head_only_env_4kb_redaction_git_128b_and_graphql_default():
    oversized_env = (
        "APP_NAME=demo_portal\n"
        "DB_HOST=db.internal.local\n"
        "DB_PASSWORD=placeholder_db_val_alpha_9988\n"
        "SERVICE_API_KEY=sample_token_val_beta_7766\n"
        + ("EXTRA_SETTING=dummy_padding_value_1234567890\n" * 200)
    )
    assert len(oversized_env.encode("utf-8")) > ENV_FILE_MAX_BYTES

    oversized_git_head = "ref: refs/heads/main\n" + ("#" * 300)

    def handler_exposed(req: httpx.Request) -> httpx.Response:
        p = req.url.path
        if p.startswith("/sr-canary-"):
            return httpx.Response(404, headers={"Content-Type": "text/plain"}, text="Not Found")
        if p == "/openapi.json":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"openapi": "3.0.3", "paths": {"/v1/orders": {}, "/v1/users": {}}},
            )
        if p == "/graphql":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"data": {"__typename": "Query"}},
            )
        if p == "/actuator/health":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={"status": "UP"},
            )
        if p == "/actuator/env":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/json"},
                json={
                    "activeProfiles": ["prod"],
                    "propertySources": [
                        {
                            "name": "applicationConfig",
                            "properties": {"spring.datasource.password": {"value": "must_never_be_stored_1122"}},
                        }
                    ],
                },
            )
        if p == "/actuator/heapdump":
            return httpx.Response(
                200,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": "52428800",
                    "Content-Disposition": 'attachment; filename="heapdump"',
                },
            )
        if p == "/.git/HEAD":
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, text=oversized_git_head)
        if p == "/.env":
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, text=oversized_env)
        return httpx.Response(404, headers={"Content-Type": "text/plain"}, text="Not Found")

    guard = PhaseDGuardTransport(handler_exposed, allow_introspection=False)
    clock, sleeper, sleeps = _instant_clock()
    res = scan_shadow_apis_and_debug(
        "api.example.com",
        is_wildcard=False,
        allow_graphql_introspection=False,
        transport=guard,
        min_interval=0.2,
        clock_fn=clock,
        sleep_fn=sleeper,
        canary_token="112233445566",
    )

    # Pacing <= 5 RPS activo entre solicitudes al mismo host
    assert len(sleeps) >= 5
    assert all(s >= 0.2 for s in sleeps)

    by_key = {(f["code"], f["evidence"].get("path")): f for f in res["findings"]}

    # 1. OpenAPI (MEDIUM)
    f_api = by_key[("OPENAPI_SPEC_EXPOSED", "/openapi.json")]
    assert f_api["severity"] == "MEDIUM"
    assert f_api["evidence"]["paths_count"] == 2

    # 2. GraphQL sin opt-in (MEDIUM, jamás ejecutó __schema)
    f_gql = by_key[("GRAPHQL_ENDPOINT_EXPOSED", "/graphql")]
    assert f_gql["severity"] == "MEDIUM"
    assert f_gql["evidence"]["introspection_enabled"] is False
    gql_reqs = [r for r in guard.requests if r.url.path == "/graphql"]
    assert len(gql_reqs) == 1
    assert gql_reqs[0].read().decode("utf-8") == GRAPHQL_TYPENAME_BODY

    # 3. Actuator health (INFO)
    f_health = by_key[("ACTUATOR_HEALTH_EXPOSED", "/actuator/health")]
    assert f_health["severity"] == "INFO"
    assert f_health["evidence"]["actuator_status"] == "UP"

    # 4. Actuator env (CRITICAL, sin retener valores de propiedades)
    f_act_env = by_key[("ACTUATOR_SENSITIVE_EXPOSED", "/actuator/env")]
    assert f_act_env["severity"] == "CRITICAL"
    assert "must_never_be_stored_1122" not in json.dumps(f_act_env)

    # 5. Actuator heapdump (CRITICAL, HEAD estricto, 0 bytes descargados)
    f_hd = by_key[("ACTUATOR_SENSITIVE_EXPOSED", "/actuator/heapdump")]
    assert f_hd["severity"] == "CRITICAL"
    assert f_hd["evidence"]["method_used"] == "HEAD"
    assert f_hd["evidence"]["bytes_downloaded"] == 0
    assert f_hd["evidence"]["content_length"] == 52428800

    # 6. /.git/HEAD (CRITICAL, lectura <= 128 bytes)
    f_git = by_key[("GIT_HEAD_EXPOSED", "/.git/HEAD")]
    assert f_git["severity"] == "CRITICAL"
    assert f_git["evidence"]["bytes_read"] <= GIT_HEAD_MAX_BYTES

    # 7. /.env (CRITICAL, lectura <= 4096 bytes y CERO valores crudos en resultado/evidencia)
    f_env = by_key[("ENV_FILE_EXPOSED", "/.env")]
    assert f_env["severity"] == "CRITICAL"
    assert f_env["evidence"]["bytes_read"] <= ENV_FILE_MAX_BYTES
    assert "DB_PASSWORD=[REDACTED]" in f_env["evidence"]["redacted_entries"]
    assert "SERVICE_API_KEY=[REDACTED]" in f_env["evidence"]["redacted_entries"]

    full_serialized = json.dumps(res)
    for raw_val in ("placeholder_db_val_alpha_9988", "sample_token_val_beta_7766", "demo_portal", "db.internal.local"):
        assert raw_val not in full_serialized


def test_wildcard_zero_http_requests_and_circuit_breaker_429_503():
    # 1. Wildcard DNS -> 0 peticiones HTTP
    def fail_if_called(req: httpx.Request) -> httpx.Response:
        raise AssertionError(f"Wildcard no debe emitir tráfico HTTP: {req.url}")

    guard_wc = PhaseDGuardTransport(fail_if_called)
    res_wc = scan_shadow_apis_and_debug("pr-12.dev.example.com", is_wildcard=True, transport=guard_wc)
    assert res_wc["status"] == "SKIPPED_WILDCARD"
    assert res_wc["requests_sent"] == 0
    assert guard_wc.requests == []

    # 2. Circuit breaker en 429 y 503 detiene el escaneo de inmediato
    for trip_code in (429, 503):
        def handler_trip(req: httpx.Request, code: int = trip_code) -> httpx.Response:
            return httpx.Response(code, text="Throttled")

        guard_cb = PhaseDGuardTransport(handler_trip)
        c, s, _ = _instant_clock()
        res_cb = scan_shadow_apis_and_debug(
            "throttled.example.com",
            transport=guard_cb,
            clock_fn=c,
            sleep_fn=s,
        )
        assert res_cb["status"] == "CIRCUIT_BREAKER_TRIPPED"
        assert res_cb["circuit_breaker_tripped"] is True
        assert res_cb["requests_sent"] == 1


# =====================================================================
# 3. Aserciones Sintácticas Positivas (Válidos vs. Negativos + GraphQL Opt-in)
# =====================================================================

def test_positive_syntactic_validators_reject_noise_and_support_graphql_opt_in():
    # OpenAPI: JSON arbitrario rechazado; JSON/YAML válido con openapi + paths aceptado
    assert validate_openapi_document('{"status":"ok","version":"1.0"}') is None
    assert validate_openapi_document('{"openapi":"3.1.0"}') is None  # falta paths
    assert validate_openapi_document('{"openapi":"3.1.0","paths":{"/ping":{}}}')["spec_version"] == "3.1.0"
    assert validate_openapi_document("swagger: '2.0'\ninfo:\n  title: Legacy\npaths:\n  /v1: {}\n")["format"] == "yaml"

    # /.git/HEAD: texto plano rechazado; ref válida aceptada
    assert validate_git_head("hello world not a git head") is None
    assert validate_git_head("ref: refs/heads/main\n")["branch_ref_detected"] is True

    # /.env: HTML o 1 sola línea rechazados; >= 2 claves válidas redactadas
    assert parse_and_redact_env_file("<html>APP_KEY=1\nDB_KEY=2</html>") is None
    assert parse_and_redact_env_file("ONLY_ONE_KEY=val1") is None
    env_parsed = parse_and_redact_env_file("FIRST_KEY=val_one\nSECOND_KEY=val_two\n")
    assert env_parsed is not None
    assert env_parsed["redacted_entries"] == ["FIRST_KEY=[REDACTED]", "SECOND_KEY=[REDACTED]"]

    # Actuator: JSON arbitrario rechazado; estructuras reales aceptadas
    assert validate_actuator_json("/actuator/health", '{"ok":true}') is None
    assert validate_actuator_json("/actuator/env", '{"hello":"world"}') is None
    assert validate_actuator_json("/actuator/configprops", '{"contexts":{"app":{}}}')["contexts_count"] == 1
    assert validate_actuator_json("/actuator/mappings", '{"contexts":{"app":{}}}')["endpoint_type"] == "mappings"

    # GraphQL: errores estructurados válidos; opt-in allow_graphql_introspection=True escala a HIGH
    assert validate_graphql_response('{"errors":[{"message":"Authentication required"}]}')["confirmed_via"] == "structured_errors"
    assert validate_graphql_response('{"hello":"world"}') is None

    def handler_gql_optin(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/graphql":
            payload = req.read().decode("utf-8")
            if "__schema" in payload:
                return httpx.Response(200, json={"data": {"__schema": {"queryType": {"name": "Query"}}}})
            return httpx.Response(200, json={"data": {"__typename": "Query"}})
        return httpx.Response(404, text="Not Found")

    guard_optin = PhaseDGuardTransport(handler_gql_optin, allow_introspection=True)
    c, s, _ = _instant_clock()
    res_optin = scan_shadow_apis_and_debug(
        "gql.example.com",
        allow_graphql_introspection=True,
        transport=guard_optin,
        clock_fn=c,
        sleep_fn=s,
    )
    gql_finding = next(f for f in res_optin["findings"] if f["code"] == "GRAPHQL_ENDPOINT_EXPOSED")
    assert gql_finding["severity"] == "HIGH"
    assert gql_finding["evidence"]["introspection_enabled"] is True


# =====================================================================
# 4. Integración: compliance_profile, diff_engine (Histéresis 2-de-2) y Cero IA
# =====================================================================

def test_phase_d_compliance_profiles_hysteresis_2_of_2_and_zero_ai():
    codes_and_sev = [
        ("ENV_FILE_EXPOSED", "CRITICAL", {"path": "/.env", "detected_keys_count": 3}),
        ("GIT_HEAD_EXPOSED", "CRITICAL", {"path": "/.git/HEAD"}),
        ("ACTUATOR_SENSITIVE_EXPOSED", "CRITICAL", {"path": "/actuator/env"}),
        ("OPENAPI_SPEC_EXPOSED", "MEDIUM", {"path": "/openapi.json"}),
        ("GRAPHQL_ENDPOINT_EXPOSED", "MEDIUM", {"path": "/graphql", "introspection_enabled": False}),
        ("ACTUATOR_HEALTH_EXPOSED", "INFO", {"path": "/actuator/health", "actuator_status": "UP"}),
    ]

    with patch("google.genai.Client") as mock_genai:
        for code, expected_sev, ev in codes_and_sev:
            f_glob = build_deterministic_finding(
                {"code": code, "subdomain": "api.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="GLOBAL",
            )
            f_us = build_deterministic_finding(
                {"code": code, "subdomain": "api.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="US_NIST_SOC2",
            )
            f_cl = build_deterministic_finding(
                {"code": code, "subdomain": "api.example.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="CL_ANCI",
            )

            assert f_glob["severity"] == expected_sev
            assert f_glob["category"] == "SHADOW_API"
            assert "21.663" not in f_glob["compliance_reference"]
            assert "ANCI" not in f_glob["compliance_reference"]
            assert "21.663" not in f_us["compliance_reference"]
            assert "21.663" in f_cl["compliance_reference"]

            # Bloqueado por el guardián de Cero Exposición
            with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
                _assert_zero_exposure(f"Evento técnico {code}")

        # Deduplicación canónica: /actuator/env y /actuator/heapdump no colisionan
        k_env, _, _ = build_finding_key_from_dict(
            "t1", {"code": "ACTUATOR_SENSITIVE_EXPOSED", "subdomain": "api.example.com", "evidence": {"path": "/actuator/env"}}
        )
        k_hd, _, _ = build_finding_key_from_dict(
            "t1", {"code": "ACTUATOR_SENSITIVE_EXPOSED", "subdomain": "api.example.com", "evidence": {"path": "/actuator/heapdump"}}
        )
        assert k_env != k_hd

    mock_genai.assert_not_called()

    # Integración end-to-end Orchestrator + Histéresis 2-de-2 (ENV_FILE_EXPOSED CRITICAL -> PENDING -> CONFIRMED)
    fake_db = FakeFirestore()
    fake_db.store["tenants/acme_global"] = {
        "name": "Acme Global",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
        "alert_email": "sec@acme.example",
        "alert_phone": "+15550001111",
    }
    fake_db.store["tenants/acme_global/domains/acme_example"] = {
        "domain_id": "acme_example",
        "fqdn": "acme.example",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/acme_global/assets/api_acme_example"] = {
        "asset_id": "api_acme_example",
        "domain_id": "acme_example",
        "root_domain": "acme.example",
        "subdomain": "api.acme.example",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["45.33.32.156"],
    }

    t0 = dt.datetime(2026, 12, 23, 21, 45, 0, tzinfo=dt.timezone.utc)
    fake_phase_d_batch = {
        "by_subdomain": {"api.acme.example": {"status": "ALERT"}},
        "raw_findings": [
            {
                "code": "ENV_FILE_EXPOSED",
                "severity": "CRITICAL",
                "subdomain": "api.acme.example",
                "evidence": {
                    "subdomain": "api.acme.example",
                    "path": "/.env",
                    "bytes_read": 120,
                    "detected_keys_count": 2,
                    "redacted_entries": ["DB_PASSWORD=[REDACTED]", "API_TOKEN=[REDACTED]"],
                },
            }
        ],
    }

    with patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "api.acme.example", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={
             "email_dns": {}, "rdap": {}, "ports": {}, "ssl_by_subdomain": {}, "http_headers_by_subdomain": {}, "raw_findings": []
         }), \
         patch("services.orchestrator.run_dangling_dns_and_cloud_takeover_batch", new_callable=AsyncMock, return_value={"by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.scan_shadow_apis_and_debug_batch", new_callable=AsyncMock, return_value=fake_phase_d_batch), \
         patch("google.genai.Client") as mock_genai_orch:
        scan1 = asyncio.run(
            run_active_readonly_scan(fake_db, "acme_global", "acme_example", actor="scheduler", now_utc=t0)
        )

    mock_genai_orch.assert_not_called()
    assert scan1["pending_confirmation_count"] == 1
    assert scan1["findings"][0]["code"] == "ENV_FILE_EXPOSED"
    assert scan1["findings"][0]["lifecycle_status"] == LIFECYCLE_PENDING

    # 2da verificación focalizada confirma ENV_FILE_EXPOSED -> CONFIRMED + 1 alerta Cero Exposición
    mock_webhook_post = AsyncMock(return_value=httpx.Response(status_code=200, json={"status": "sent"}))
    recheck_env_res = {
        "subdomain": "api.acme.example",
        "status": "ALERT",
        "findings": fake_phase_d_batch["raw_findings"],
    }
    with patch("services.orchestrator.scan_shadow_apis_and_debug", return_value=recheck_env_res), \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai_rev:
        rev_res = asyncio.run(
            reverify_pending_findings(
                db=fake_db,
                tenant_id="acme_global",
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
    assert fake_db.store[f"tenants/acme_global/findings/{fkey}"]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    sent_payload = mock_webhook_post.call_args.kwargs["json"]
    outbound_text = json.dumps(
        {
            "mensaje": sent_payload["mensaje"],
            "asunto_email": sent_payload["asunto_email"],
            "html_email": sent_payload["html_email"],
        }
    )
    assert "CRITICAL" in outbound_text
    for forbidden in ("api.acme.example", "acme.example", "ENV_FILE_EXPOSED"):
        assert forbidden not in outbound_text
