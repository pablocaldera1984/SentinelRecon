# tests/test_phase_a_auth_surface.py
"""Suite 100% offline para Fase A (Auth Surface, WAF/Rate-Limit, Origin IP Bypass),
Invariantes Globales (.agents/rules/sentinel-invariants.md) y Perfil Multi-País (compliance_profile).
"""
import asyncio
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

from api import app
from modules.auth_surface_scanner import (
    AUTH_PROBE_PATHS,
    MAX_BODY_BYTES,
    MAX_EVIDENCE_BYTES,
    RATE_LIMIT_POSTURE_NOTE,
    SOFT404_PATH,
    _HostTrafficGuard,
    collect_origin_candidate_ips,
    detect_admin_panels,
    detect_rate_limit_headers,
    detect_waf_cdn,
    parse_hsts_rfc6797,
    parse_html_auth_signals,
    parse_www_authenticate_challenges,
    sanitize_evidence_payload,
    scan_auth_surface,
    scan_auth_surface_batch,
)
from services.deterministic_engine import (
    MEDIUM_AUTH_EXACT_RECOMMENDATION,
    build_deterministic_finding,
    evaluate_auth_surface_findings,
    get_tenant_compliance_profile,
)
from services.diff_engine import compute_perimeter_diff
from services.orchestrator import run_active_readonly_scan

client = TestClient(app)


# =====================================================================
# Guardarraíl Obligatorio de Solo Lectura (100% GET y cuerpo vacío)
# =====================================================================

class ReadOnlyGuardTransport(httpx.BaseTransport):
    """Intercepta TODAS las peticiones httpx y hace assert estricto de method == GET y body vacío."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler
        self.requests: List[httpx.Request] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        # Guardarraíl innegociable de solo lectura
        assert request.method == "GET", f"Método HTTP no permitido: {request.method}"
        body_bytes = request.read()
        assert body_bytes in (b"", None), f"Cuerpo HTTP debe estar vacío en modo solo lectura: {body_bytes!r}"
        self.requests.append(request)
        return self._handler(request)


def _instant_clock() -> Tuple[Callable[[], float], Callable[[float], None]]:
    state = {"t": 0.0}

    def clock() -> float:
        return state["t"]

    def sleeper(dt: float) -> None:
        state["t"] += max(0.0, float(dt))

    return clock, sleeper


# =====================================================================
# Fake Firestore minimalista para pruebas de integración offline
# =====================================================================

class _FakeDocSnap:
    def __init__(self, doc_id: str, data: Optional[Dict[str, Any]]):
        self.id = doc_id
        self._data = data
        self.exists = data is not None

    def to_dict(self) -> Optional[Dict[str, Any]]:
        return dict(self._data) if self._data is not None else None


class _FakeDocRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], path: str):
        self._store = store
        self._path = path
        self.id = path.split("/")[-1]

    def get(self):
        return _FakeDocSnap(self.id, self._store.get(self._path))

    def set(self, data: Dict[str, Any], merge: bool = False):
        if merge and self._path in self._store:
            merged = dict(self._store[self._path])
            merged.update(data)
            self._store[self._path] = merged
        else:
            self._store[self._path] = dict(data)

    def collection(self, name: str):
        return _FakeCollectionRef(self._store, f"{self._path}/{name}")


class _FakeCollectionRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], prefix: str):
        self._store = store
        self._prefix = prefix
        self._counter = 0

    def document(self, doc_id: Optional[str] = None):
        if not doc_id:
            self._counter += 1
            doc_id = f"auto_{len(self._store)}_{self._counter}"
        return _FakeDocRef(self._store, f"{self._prefix}/{doc_id}")

    def add(self, data: Dict[str, Any]):
        doc_ref = self.document()
        doc_ref.set(data)
        return (None, doc_ref)

    def stream(self):
        prefix = f"{self._prefix}/"
        for k, v in list(self._store.items()):
            if k.startswith(prefix) and "/" not in k[len(prefix):]:
                yield _FakeDocSnap(k[len(prefix):], v)

    def where(self, field: str, op: str, value: Any):
        return _FakeQueryRef(self._store, self._prefix, [(field, op, value)])


class _FakeQueryRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], prefix: str, filters: List[Tuple[str, str, Any]]):
        self._store = store
        self._prefix = prefix
        self._filters = filters

    def where(self, field: str, op: str, value: Any):
        return _FakeQueryRef(self._store, self._prefix, self._filters + [(field, op, value)])

    def stream(self):
        prefix = f"{self._prefix}/"
        for k, v in list(self._store.items()):
            if k.startswith(prefix) and "/" not in k[len(prefix):]:
                if all(op == "==" and v.get(f) == val for f, op, val in self._filters):
                    yield _FakeDocSnap(k[len(prefix):], v)


class FakeFirestore:
    def __init__(self) -> None:
        self.store: Dict[str, Dict[str, Any]] = {}

    def collection(self, name: str):
        return _FakeCollectionRef(self.store, name)


# =====================================================================
# 1. Guardarraíl Solo Lectura + Rutas Acotadas + Calibración Soft-404
# =====================================================================

def test_readonly_guardrail_bounded_paths_and_soft404_calibration():
    """Verifica 100% GET sin cuerpo, calibración Soft-404 y rechazo de modales SPA globales."""
    spa_shell_with_modal = (
        "<!doctype html><html><head><title>App SPA</title></head>"
        "<body><div id='global-login-modal'><form><input type='password' name='p'></form></div>"
        "<p>Ruta no encontrada en SPA</p></body></html>"
    )

    def handler_spa_soft404(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(404, text="Not Found")
        # Todas las rutas (incluida la sonda Soft-404) devuelven el mismo shell SPA con modal de login
        return httpx.Response(200, text=spa_shell_with_modal, headers={"Content-Type": "text/html"})

    guard_spa = ReadOnlyGuardTransport(handler_spa_soft404)
    clock, sleeper = _instant_clock()
    res_spa = scan_auth_surface(
        "spa.example.com",
        is_wildcard=False,
        transport=guard_spa,
        min_interval=0.2,
        clock_fn=clock,
        sleep_fn=sleeper,
    )

    assert len(guard_spa.requests) > 0
    assert guard_spa.requests[0].url.path == SOFT404_PATH
    assert res_spa["auth_surface_detected"] is False
    assert res_spa["auth_type"] == "none"
    assert res_spa["https_auth_paths"] == []

    # Caso 2: 404 real en calibración y rutas inexistentes, pero /login real con formulario
    def handler_real_login(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/login":
            return httpx.Response(
                200,
                text="<html><head><title>Sign In</title></head><body><form><input type='password'></form></body></html>",
                headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains"},
            )
        if req.url.path == "/cpanel":
            return httpx.Response(410, text="Gone <input type='password'>")
        return httpx.Response(404, text="404 Not Found <input type='password'>")

    guard_real = ReadOnlyGuardTransport(handler_real_login)
    clock2, sleeper2 = _instant_clock()
    res_real = scan_auth_surface(
        "portal.example.com",
        is_wildcard=False,
        transport=guard_real,
        min_interval=0.2,
        clock_fn=clock2,
        sleep_fn=sleeper2,
    )

    assert res_real["auth_surface_detected"] is True
    assert res_real["auth_type"] == "local_only"
    assert res_real["https_auth_paths"] == ["/login"]
    assert res_real["enforces_https"] is True
    assert res_real["hsts_enabled"] is True

    # Validar que solo se consultaron las rutas permitidas (calibración + 7 rutas + OIDC)
    allowed_paths = set(AUTH_PROBE_PATHS) | {SOFT404_PATH, "/.well-known/openid-configuration"}
    for req in guard_real.requests:
        assert req.url.path in allowed_paths


# =====================================================================
# 2. Exclusión Wildcard DNS (0 peticiones HTTP)
# =====================================================================

def test_wildcard_dns_sends_zero_http_requests():
    def fail_if_called(req: httpx.Request) -> httpx.Response:
        raise AssertionError(f"No debería enviarse tráfico HTTP a un wildcard: {req.url}")

    guard = ReadOnlyGuardTransport(fail_if_called)
    res = scan_auth_surface("pr-42.dev.example.com", is_wildcard=True, transport=guard)

    assert res["status"] == "SKIPPED_WILDCARD"
    assert res["requests_sent"] == 0
    assert len(guard.requests) == 0


# =====================================================================
# 3. Anti-Falsos Positivos en HTML (<script>, <style>, comentarios)
# =====================================================================

def test_html_parser_ignores_password_inputs_in_comments_script_and_style():
    tricky_html = """
    <!doctype html>
    <html>
      <head>
        <title>Public Landing</title>
        <style>
          /* <input type="password" name="fake_css"> */
          .hidden { content: '<input type="password">'; }
        </style>
        <script>
          const template = '<form><input type="password" name="js_fake"></form>';
        </script>
      </head>
      <body>
        <!-- <input type="password" name="commented_out"> -->
        <p>Welcome to our public brochure site.</p>
      </body>
    </html>
    """
    parsed_clean = parse_html_auth_signals(tricky_html)
    assert parsed_clean["has_password_input"] is False
    assert parsed_clean["password_inputs_count"] == 0
    assert parsed_clean["title"] == "Public Landing"

    real_login_html = """
    <html><head><title>Portal</title></head><body>
      <!-- <input type="password"> -->
      <script>const x = '<input type="password">';</script>
      <form action="/session" method="post">
        <input type="email" name="u" />
        <input type="PASSWORD" name="p" />
      </form>
    </body></html>
    """
    parsed_real = parse_html_auth_signals(real_login_html)
    assert parsed_real["has_password_input"] is True
    assert parsed_real["password_inputs_count"] == 1
    assert parsed_real["form_actions"] == ["/session"]


# =====================================================================
# 4. Parser RFC 7617 / RFC 9110 para WWW-Authenticate (sin split ingenuo)
# =====================================================================

def test_rfc7617_www_authenticate_multi_challenge_and_basic_auth_detection():
    header_line = (
        'Digest realm="Corp, \\"Admin\\" Zone", qop="auth,auth-int", nonce="abc,123", '
        'bAsIc realm="Ops, Restricted Area", charset="UTF-8", '
        'Bearer realm="api.example.com", error="invalid_token"'
    )
    challenges = parse_www_authenticate_challenges([header_line])
    schemes = [c["scheme"] for c in challenges]
    assert schemes == ["digest", "basic", "bearer"]
    assert challenges[0]["params"]["realm"] == 'Corp, "Admin" Zone'
    assert challenges[0]["params"]["qop"] == "auth,auth-int"
    assert challenges[1]["params"]["realm"] == "Ops, Restricted Area"
    assert challenges[1]["params"]["charset"] == "UTF-8"
    assert challenges[2]["params"]["error"] == "invalid_token"

    # End-to-end con 401 sobre HTTPS
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/admin":
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": header_line},
                text="Unauthorized",
            )
        return httpx.Response(404, text="Not Found")

    guard = ReadOnlyGuardTransport(handler)
    clock, sleeper = _instant_clock()
    res = scan_auth_surface("admin.example.com", transport=guard, clock_fn=clock, sleep_fn=sleeper)

    assert res["basic_auth_detected"] is True
    assert res["auth_type"] == "basic_auth"
    assert res["basic_auth_note"] == "HTTP Basic Auth sin soporte nativo de 2FA"
    assert "/admin" in res["basic_auth_paths"]
    assert any(c["note"] == "HTTP Basic Auth sin soporte nativo de 2FA" for c in res["basic_auth_challenges"])


# =====================================================================
# 5. Detección Pasiva de los 6 Paneles Administrativos (sin guardar cookies)
# =====================================================================

@pytest.mark.parametrize(
    "expected_panel,title,headers,cookies,body",
    [
        ("phpMyAdmin", "phpMyAdmin 5.2", {}, {"phpmyadmin"}, "<input name='pma_username'>"),
        ("Grafana", "Grafana - Login", {"x-grafana-org": "1"}, {"grafana_session"}, "window.grafanaBootData={}"),
        ("Jenkins", "Sign in [Jenkins]", {"x-jenkins": "2.440"}, set(), "<form action='j_acegi_security_check'>"),
        ("Portainer", "Portainer CE", {}, {"portainer_session"}, '<body ng-app="portainer">'),
        ("Roundcube", "Roundcube Webmail :: Welcome", {}, {"roundcube_sessid"}, "rcmail.init();"),
        ("cPanel", "cPanel Login", {"server": "cpsrvd/11.110"}, {"cprelogin"}, "/cpanelwebcall"),
    ],
)
def test_detect_all_six_admin_panels_passively(expected_panel, title, headers, cookies, body):
    found = detect_admin_panels(title=title, headers_lower=headers, cookie_names=cookies, body_text=body)
    assert expected_panel in found


def test_cookie_secret_values_are_never_retained_in_scan_output():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/login":
            return httpx.Response(
                200,
                headers={"Set-Cookie": "grafana_session=SUPER_SECRET_COOKIE_99999; HttpOnly; Secure"},
                text="<html><head><title>Grafana</title></head><body><input type='password'></body></html>",
            )
        return httpx.Response(404, text="Not Found")

    guard = ReadOnlyGuardTransport(handler)
    clock, sleeper = _instant_clock()
    res = scan_auth_surface("metrics.example.com", transport=guard, clock_fn=clock, sleep_fn=sleeper)

    assert "Grafana" in res["detected_panels"]
    serialized = json.dumps(res)
    assert "SUPER_SECRET_COOKIE_99999" not in serialized


# =====================================================================
# 6. Fingerprinting Pasivo de los 7 WAF/CDNs + "sin WAF/CDN visible"
# =====================================================================

@pytest.mark.parametrize(
    "expected_waf,headers,cookies",
    [
        ("Cloudflare", {"cf-ray": "8a1b2c3d4e-SCL", "server": "cloudflare"}, {"__cf_bm"}),
        ("AWS CloudFront/WAF", {"x-amz-cf-id": "abc123", "via": "1.1 abc.cloudfront.net"}, set()),
        ("Akamai", {"akamai-grn": "0.1234.5678", "server": "AkamaiGHost"}, set()),
        ("Sucuri", {"x-sucuri-id": "12004", "server": "Sucuri/Cloudproxy"}, set()),
        ("Imperva", {"x-iinfo": "9-123456-0", "x-cdn": "Imperva"}, {"incap_ses_123"}),
        ("Azure Front Door", {"x-azure-ref": "0abcdeAAAAA"}, set()),
        ("Fastly", {"x-fastly-request-id": "f1234567890", "x-served-by": "cache-scl1920021"}, set()),
    ],
)
def test_detect_all_seven_waf_cdn_providers(expected_waf, headers, cookies):
    res = detect_waf_cdn(headers_lower=headers, cookie_names=cookies)
    assert res["detected"] is True
    assert res["provider"] == expected_waf
    assert expected_waf in res["providers"]


def test_detect_waf_cdn_absent_reports_no_visible_waf():
    res = detect_waf_cdn(headers_lower={"server": "nginx"}, cookie_names=set())
    assert res["detected"] is False
    assert res["provider"] is None
    assert res["status"] == "sin WAF/CDN visible"


# =====================================================================
# 7. Rate-Limit Declarativo, HSTS RFC 6797 y SSO vs. Local
# =====================================================================

def test_rate_limit_headers_ietf_and_legacy_and_hsts_rfc6797():
    rl_ietf = detect_rate_limit_headers({"ratelimit-policy": "100;w=60", "ratelimit": "limit=100, remaining=99"})
    assert rl_ietf["present"] is True
    assert "ratelimit" in rl_ietf["ietf_headers"]
    assert "ratelimit-policy" in rl_ietf["ietf_headers"]
    assert rl_ietf["posture_note"] == RATE_LIMIT_POSTURE_NOTE

    rl_legacy = detect_rate_limit_headers({"x-ratelimit-limit": "60", "retry-after": "30"})
    assert rl_legacy["present"] is True
    assert "x-ratelimit-limit" in rl_legacy["legacy_headers"]
    assert "retry-after" in rl_legacy["legacy_headers"]

    rl_none = detect_rate_limit_headers({"server": "nginx"})
    assert rl_none["present"] is False
    assert "no prueba concluyente" in rl_none["posture_note"]

    # HSTS RFC 6797
    assert parse_hsts_rfc6797("max-age=31536000; includeSubDomains; preload", "https")["enabled"] is True
    assert parse_hsts_rfc6797("max-age=0", "https")["enabled"] is False
    assert parse_hsts_rfc6797("max-age=31536000", "http")["enabled"] is False
    assert parse_hsts_rfc6797(None, "https")["enabled"] is False


def test_sso_classification_sso_only_hybrid_and_local_only():
    # 7a. sso_only (redirección a Entra + OIDC discovery)
    def handler_sso_only(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/login":
            return httpx.Response(
                302,
                headers={"Location": "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize"},
            )
        if req.url.path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": "https://login.microsoftonline.com/tenant/v2.0",
                    "authorization_endpoint": "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize",
                },
            )
        return httpx.Response(404, text="Not Found")

    guard1 = ReadOnlyGuardTransport(handler_sso_only)
    c1, s1 = _instant_clock()
    r1 = scan_auth_surface("sso.example.com", transport=guard1, clock_fn=c1, sleep_fn=s1)
    assert r1["auth_type"] == "sso_only"
    assert "Microsoft Entra" in r1["sso_providers"]
    assert r1["oidc_discovered"] is True

    # 7b. hybrid (formulario password local + enlaces Google/Okta/Auth0/Cognito)
    def handler_hybrid(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/signin":
            return httpx.Response(
                200,
                text=(
                    "<html><head><title>App Login</title></head><body>"
                    "<form><input type='password'></form>"
                    "<a href='https://accounts.google.com/o/oauth2/v2/auth'>Sign in with Google</a>"
                    "<a href='https://corp.okta.com/oauth2/default/v1/authorize'>Okta SSO</a>"
                    "<a href='https://tenant.us.auth0.com/authorize'>Auth0</a>"
                    "<a href='https://app.auth.us-east-1.amazoncognito.com/login'>Cognito</a>"
                    "</body></html>"
                ),
            )
        return httpx.Response(404, text="Not Found")

    guard2 = ReadOnlyGuardTransport(handler_hybrid)
    c2, s2 = _instant_clock()
    r2 = scan_auth_surface("hybrid.example.com", transport=guard2, clock_fn=c2, sleep_fn=s2)
    assert r2["auth_type"] == "hybrid"
    assert {"Google", "Okta", "Auth0", "AWS Cognito"}.issubset(set(r2["sso_providers"]))

    # 7c. local_only (solo password local sin SSO)
    def handler_local(req: httpx.Request) -> httpx.Response:
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.path == "/login":
            return httpx.Response(
                200,
                text="<html><head><title>Login</title></head><body><form><input type='password'></form></body></html>",
            )
        return httpx.Response(404, text="Not Found")

    guard3 = ReadOnlyGuardTransport(handler_local)
    c3, s3 = _instant_clock()
    r3 = scan_auth_surface("local.example.com", transport=guard3, clock_fn=c3, sleep_fn=s3)
    assert r3["auth_type"] == "local_only"
    assert r3["sso_providers"] == []


# =====================================================================
# 8. Origin IP Bypass (anti-SSRF, anti-CDN y solo cuando hay CDN)
# =====================================================================

def test_origin_ip_candidate_filtering_blocks_private_reserved_cdn_and_edge_ips():
    candidates = collect_origin_candidate_ips(
        tenant_candidate_ips=[
            "10.0.0.5",          # RFC1918 privada
            "192.168.1.10",      # RFC1918 privada
            "127.0.0.1",         # Loopback
            "169.254.169.254",   # Metadata link-local
            "100.64.10.1",       # CGNAT
            "104.16.12.34",      # Cloudflare CDN
            "151.101.1.69",      # Fastly CDN
            "93.184.216.34",     # Edge actual (debe excluirse por edge_ips)
            "45.33.32.156",      # Pública válida #1
        ],
        spf_record="v=spf1 ip4:45.33.32.157 ip4:45.33.32.0/24 ip4:45.33.32.158/32 ip4:45.33.32.159 -all",
        edge_ips={"93.184.216.34"},
        max_candidates=3,
    )
    # Tope de 3 IPs públicas válidas, sin expandir /24 ni incluir privadas/CDN/edge
    assert candidates == ["45.33.32.156", "45.33.32.157", "45.33.32.158"]


def test_origin_ip_bypass_confirmed_only_when_cdn_detected():
    app_html = "<html><head><title>Corp Portal</title></head><body><form><input type='password'></form></body></html>"

    def handler_cdn_with_exposed_origin(req: httpx.Request) -> httpx.Response:
        if req.url.host == "45.33.32.156":
            # Sonda directa al origen: valida Host header + SNI extension
            assert req.headers.get("host") == "app.example.com"
            assert req.extensions.get("sni_hostname") == "app.example.com"
            # Responde SIN cabeceras de Cloudflare con el mismo contenido del portal
            return httpx.Response(200, headers={"Server": "nginx"}, text=app_html)

        if req.url.scheme == "http":
            return httpx.Response(
                301,
                headers={"Location": f"https://{req.url.host}{req.url.path}", "cf-ray": "99999-SCL"},
            )
        if req.url.path in ("/", "/login"):
            return httpx.Response(
                200,
                headers={"Server": "cloudflare", "cf-ray": "99999-SCL"},
                text=app_html,
            )
        return httpx.Response(404, headers={"Server": "cloudflare", "cf-ray": "99999-SCL"}, text="Not Found")

    guard = ReadOnlyGuardTransport(handler_cdn_with_exposed_origin)
    clock, sleeper = _instant_clock()
    res = scan_auth_surface(
        "app.example.com",
        tenant_candidate_ips=["10.0.0.1", "104.16.1.1"],
        spf_record="v=spf1 ip4:45.33.32.156 -all",
        transport=guard,
        clock_fn=clock,
        sleep_fn=sleeper,
    )

    assert res["waf_cdn_detected"] is True
    assert res["waf_cdn_provider"] == "Cloudflare"
    assert res["origin_ip_bypass"]["checked"] is True
    assert res["origin_ip_bypass"]["confirmed"] is True
    assert res["origin_ip_bypass"]["origin_ip"] == "45.33.32.156"

    # Si NO hay CDN detectado, NO debe ejecutarse sonda de Origin IP Bypass
    def handler_no_cdn(req: httpx.Request) -> httpx.Response:
        assert req.url.host != "45.33.32.156", "No debe sondear Origin IP Bypass sin CDN"
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        return httpx.Response(404, headers={"Server": "nginx"}, text="Not Found")

    guard_no_cdn = ReadOnlyGuardTransport(handler_no_cdn)
    c2, s2 = _instant_clock()
    res_no_cdn = scan_auth_surface(
        "direct.example.com",
        spf_record="v=spf1 ip4:45.33.32.156 -all",
        transport=guard_no_cdn,
        clock_fn=c2,
        sleep_fn=s2,
    )
    assert res_no_cdn["waf_cdn_detected"] is False
    assert res_no_cdn["origin_ip_bypass"]["checked"] is False
    assert res_no_cdn["origin_ip_bypass"]["confirmed"] is False


# =====================================================================
# 9. Guardarraíles de Tráfico: <=5 RPS, 256 KB, Circuit Breaker 429/503, 4 KB Redact
# =====================================================================

@pytest.mark.parametrize("trip_status", [429, 503])
def test_circuit_breaker_on_429_and_503_aborts_immediately(trip_status):
    def handler_trip(req: httpx.Request) -> httpx.Response:
        if req.url.path == SOFT404_PATH:
            return httpx.Response(
                trip_status,
                headers={"Retry-After": "120", "RateLimit-Policy": "10;w=60"},
                text="Service Throttled",
            )
        raise AssertionError(f"El circuit breaker debió detener la petición a {req.url}")

    guard = ReadOnlyGuardTransport(handler_trip)
    clock, sleeper = _instant_clock()
    res = scan_auth_surface("ratelimited.example.com", transport=guard, clock_fn=clock, sleep_fn=sleeper)

    assert res["status"] == "CIRCUIT_BREAKER_TRIPPED"
    assert res["circuit_breaker_tripped"] is True
    assert res["circuit_breaker_status"] == trip_status
    assert res["requests_sent"] == 1
    assert res["rate_limit_headers_present"] is True


def test_max_body_256kb_cap_and_host_rps_pacing_and_4kb_redaction():
    # 1. Tope duro 256 KB en lectura streaming
    huge_payload = ("A" * (MAX_BODY_BYTES + 80_000)).encode("ascii")

    def handler_huge(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=huge_payload)

    guard_transport = ReadOnlyGuardTransport(handler_huge)
    sleeps: List[float] = []
    t_state = {"t": 0.0}

    def fake_clock() -> float:
        return t_state["t"]

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        t_state["t"] += dt

    traffic_guard = _HostTrafficGuard(min_interval=0.2, clock_fn=fake_clock, sleep_fn=fake_sleep)
    with httpx.Client(transport=guard_transport) as http_client:
        r1 = traffic_guard.safe_get(http_client, "big.example.com", "https://big.example.com/")
        r2 = traffic_guard.safe_get(http_client, "big.example.com", "https://big.example.com/login")

    assert r1 is not None and r2 is not None
    assert r1["body_len"] == MAX_BODY_BYTES
    assert r1["body_truncated"] is True
    # Verifica pacing <= 5 RPS (intervalo >= 0.2s entre dos llamadas seguidas al mismo host)
    assert len(sleeps) == 1
    assert sleeps[0] >= 0.2

    # 2. Redacción en memoria (KEY=[REDACTED]) y recorte duro <= 4 KB
    dirty_evidence = {
        "header_sample": "api_key=sk_live_987654321 secret=mySecret123",
        "jwt_leak": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "contact": "admin@cliente-privado.com",
        "password": "SuperSecretPassword!",
        "bloated_items": [f"entry-{i}-" + ("x" * 200) for i in range(40)],
    }
    clean = sanitize_evidence_payload(dirty_evidence, max_bytes=MAX_EVIDENCE_BYTES)
    encoded = json.dumps(clean, ensure_ascii=False).encode("utf-8")
    assert len(encoded) <= MAX_EVIDENCE_BYTES
    assert "sk_live_987654321" not in encoded.decode("utf-8")
    assert "mySecret123" not in encoded.decode("utf-8")
    assert "SuperSecretPassword!" not in encoded.decode("utf-8")
    assert "admin@cliente-privado.com" not in encoded.decode("utf-8")
    assert "eyJhbGciOi" not in encoded.decode("utf-8")
    assert "API_KEY=[REDACTED]" in clean["header_sample"]
    assert "SECRET=[REDACTED]" in clean["header_sample"]
    assert clean["jwt_leak"] == "JWT=[REDACTED]"
    assert clean["contact"] == "EMAIL=[REDACTED]"
    assert clean["password"] == "[REDACTED]"


# =====================================================================
# 10. Reglas Deterministas + compliance_profile (GLOBAL / US_NIST_SOC2 / CL_ANCI) + Cero IA
# =====================================================================

def test_deterministic_engine_auth_surface_severities_and_compliance_profiles():
    # Caso A: MEDIUM — HTTPS local_only sin WAF ni rate-limit -> recomendación exacta
    medium_scan = {
        "subdomain": "login.example.com",
        "status": "OK",
        "auth_surface_detected": True,
        "auth_type": "local_only",
        "exposed_over_http": False,
        "basic_auth_detected": False,
        "waf_cdn_detected": False,
        "waf_cdn_provider": None,
        "waf_cdn_status": "sin WAF/CDN visible",
        "rate_limit_headers_present": False,
        "rate_limit_posture_note": RATE_LIMIT_POSTURE_NOTE,
        "detected_panels": [],
        "https_auth_paths": ["/login"],
        "http_auth_paths": [],
        "basic_auth_paths": [],
        "origin_ip_bypass": {"checked": False, "confirmed": False},
    }

    with patch("google.genai.Client") as mock_genai:
        findings_global = evaluate_auth_surface_findings(medium_scan, compliance_profile="GLOBAL")
        findings_us = evaluate_auth_surface_findings(medium_scan, compliance_profile="US_NIST_SOC2")
        findings_cl = evaluate_auth_surface_findings(medium_scan, compliance_profile="CL_ANCI")

    mock_genai.assert_not_called()

    assert len(findings_global) == 1
    f_glob = findings_global[0]
    assert f_glob["code"] == "AUTH_LOCAL_NO_WAF_OR_RATELIMIT"
    assert f_glob["severity"] == "MEDIUM"
    assert f_glob["category"] == "AUTH_SURFACE"
    assert MEDIUM_AUTH_EXACT_RECOMMENDATION in f_glob["remediation_steps"]
    assert f_glob["compliance_profile"] == "GLOBAL"
    assert any(std in f_glob["compliance_reference"] for std in ("OWASP", "NIST", "SOC 2", "CISA"))
    assert "21.663" not in f_glob["compliance_reference"]
    assert "21.719" not in f_glob["compliance_reference"]
    assert "ANCI" not in f_glob["compliance_reference"]

    f_us = findings_us[0]
    assert f_us["compliance_profile"] == "US_NIST_SOC2"
    assert "NIST" in f_us["compliance_reference"] or "SOC 2" in f_us["compliance_reference"]
    assert "21.663" not in f_us["compliance_reference"]
    assert "ANCI" not in f_us["compliance_reference"]

    f_cl = findings_cl[0]
    assert f_cl["compliance_profile"] == "CL_ANCI"
    assert "21.663" in f_cl["compliance_reference"] or "ANCI" in f_cl["compliance_reference"]

    # También verificar hybrid sin WAF/rate-limit -> MEDIUM con recomendación exacta
    hybrid_no_waf = dict(medium_scan, auth_type="hybrid", sso_providers=["Google"])
    hybrid_findings = evaluate_auth_surface_findings(hybrid_no_waf, compliance_profile="GLOBAL")
    assert len(hybrid_findings) == 1
    assert hybrid_findings[0]["severity"] == "MEDIUM"
    assert MEDIUM_AUTH_EXACT_RECOMMENDATION in hybrid_findings[0]["remediation_steps"]

    # Caso B: HIGH — HTTP expuesto + HTTP Basic Auth + Origin IP Bypass
    high_scan = {
        "subdomain": "legacy-admin.example.com",
        "status": "OK",
        "auth_surface_detected": True,
        "auth_type": "basic_auth",
        "exposed_over_http": True,
        "basic_auth_detected": True,
        "waf_cdn_detected": True,
        "waf_cdn_provider": "Cloudflare",
        "rate_limit_headers_present": False,
        "detected_panels": ["Jenkins"],
        "http_auth_paths": ["/admin"],
        "https_auth_paths": ["/admin"],
        "basic_auth_paths": ["/admin"],
        "origin_ip_bypass": {
            "checked": True,
            "confirmed": True,
            "origin_ip": "45.33.32.156",
            "status_code": 200,
            "match_reason": "body_hash_match",
        },
    }
    high_findings = evaluate_auth_surface_findings(high_scan, compliance_profile="GLOBAL")
    codes_sev = {f["code"]: f["severity"] for f in high_findings}
    assert codes_sev == {
        "AUTH_EXPOSED_OVER_HTTP": "HIGH",
        "HTTP_BASIC_AUTH_EXPOSED": "HIGH",
        "ORIGIN_IP_BYPASS_CONFIRMED": "HIGH",
    }

    # Caso C: INFO — sso_only sobre HTTPS con WAF
    sso_scan = {
        "subdomain": "sso.example.com",
        "status": "OK",
        "auth_surface_detected": True,
        "auth_type": "sso_only",
        "exposed_over_http": False,
        "basic_auth_detected": False,
        "waf_cdn_detected": True,
        "waf_cdn_provider": "Cloudflare",
        "rate_limit_headers_present": True,
        "detected_panels": [],
        "sso_providers": ["Microsoft Entra"],
        "https_auth_paths": ["/login"],
        "http_auth_paths": [],
        "basic_auth_paths": [],
        "origin_ip_bypass": {"checked": True, "confirmed": False},
    }
    inv_findings = evaluate_auth_surface_findings(sso_scan, compliance_profile="GLOBAL")
    assert len(inv_findings) == 1
    assert inv_findings[0]["code"] == "AUTH_SURFACE_INVENTORY"
    assert inv_findings[0]["severity"] == "INFO"

    # Caso D: LOW — Panel administrativo local_only sobre HTTPS protegido por WAF
    panel_waf_scan = dict(sso_scan, auth_type="local_only", detected_panels=["Grafana"], sso_providers=[])
    panel_inv = evaluate_auth_surface_findings(panel_waf_scan, compliance_profile="GLOBAL")
    assert len(panel_inv) == 1
    assert panel_inv[0]["code"] == "AUTH_SURFACE_INVENTORY"
    assert panel_inv[0]["severity"] == "LOW"

    # Default compliance_profile sin campo en Firestore debe ser GLOBAL
    fake_db = FakeFirestore()
    fake_db.store["tenants/default_tenant"] = {"name": "Global Corp"}
    fake_db.store["tenants/cl_tenant"] = {"name": "Empresa Chile", "compliance_profile": "CL_ANCI"}
    assert get_tenant_compliance_profile(fake_db, "default_tenant") == "GLOBAL"
    assert get_tenant_compliance_profile(fake_db, "cl_tenant") == "CL_ANCI"


# =====================================================================
# 11. Diff Engine (nuevo panel y degradación de blindaje) + Orquestador + Invariants Rule
# =====================================================================

def test_diff_engine_detects_new_auth_panel_and_shielding_degradation():
    previous_assets = [
        {
            "subdomain": "app.example.com",
            "dns_active": True,
            "is_wildcard": False,
            "auth_surface": {
                "auth_surface_detected": True,
                "auth_type": "local_only",
                "detected_panels": [],
                "waf_cdn_detected": True,
                "waf_cdn_provider": "Cloudflare",
                "exposed_over_http": False,
                "origin_ip_bypass": {"confirmed": False},
            },
        },
        {
            "subdomain": "dbadmin.example.com",
            "dns_active": True,
            "is_wildcard": False,
            "auth_surface": {
                "auth_surface_detected": False,
                "auth_type": "none",
                "detected_panels": [],
                "waf_cdn_detected": False,
                "waf_cdn_provider": None,
                "exposed_over_http": False,
                "origin_ip_bypass": {"confirmed": False},
            },
        },
    ]

    current_assets = [
        {
            "subdomain": "app.example.com",
            "dns_active": True,
            "is_wildcard": False,
            "auth_surface": {
                "auth_surface_detected": True,
                "auth_type": "local_only",
                "detected_panels": [],
                "waf_cdn_detected": False,
                "waf_cdn_provider": None,
                "exposed_over_http": True,
                "origin_ip_bypass": {"confirmed": True, "origin_ip": "45.33.32.156"},
            },
        },
        {
            "subdomain": "dbadmin.example.com",
            "dns_active": True,
            "is_wildcard": False,
            "auth_surface": {
                "auth_surface_detected": True,
                "auth_type": "local_only",
                "detected_panels": ["phpMyAdmin"],
                "waf_cdn_detected": False,
                "waf_cdn_provider": None,
                "exposed_over_http": False,
                "origin_ip_bypass": {"confirmed": False},
            },
        },
    ]

    events = compute_perimeter_diff(previous_assets, current_assets, new_findings=[])
    event_types = [e["event_type"] for e in events]
    assert "NEW_AUTH_SURFACE_EXPOSED" in event_types
    assert "AUTH_SHIELDING_DEGRADED" in event_types

    new_panel_evt = next(e for e in events if e["event_type"] == "NEW_AUTH_SURFACE_EXPOSED")
    assert new_panel_evt["subdomain"] == "dbadmin.example.com"
    assert "phpMyAdmin" in new_panel_evt["details"]["new_panels"]

    degraded_evt = next(e for e in events if e["event_type"] == "AUTH_SHIELDING_DEGRADED")
    assert degraded_evt["subdomain"] == "app.example.com"
    assert degraded_evt["severity"] == "HIGH"
    assert set(degraded_evt["details"]["degradations"]) == {
        "WAF_CDN_LOST",
        "DOWNGRADED_TO_HTTP",
        "ORIGIN_IP_BYPASS_APPEARED",
    }


def test_orchestrator_end_to_end_phase_a_global_profile_and_api_me_summary():
    fake_db = FakeFirestore()
    # Tenant SIN campo compliance_profile -> debe resolver GLOBAL automáticamente
    fake_db.store["tenants/global_inc"] = {"name": "Global Inc", "ai_enabled": False}
    fake_db.store["tenants/global_inc/domains/example_com"] = {
        "domain_id": "example_com",
        "fqdn": "example.com",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/global_inc/assets/login_example_com"] = {
        "asset_id": "login_example_com",
        "domain_id": "example_com",
        "root_domain": "example.com",
        "subdomain": "login.example.com",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["45.33.32.156"],
    }
    fake_db.store["tenants/global_inc/assets/wc_dev_example_com"] = {
        "asset_id": "wc_dev_example_com",
        "domain_id": "example_com",
        "root_domain": "example.com",
        "subdomain": "branch1.dev.example.com",
        "dns_active": True,
        "is_wildcard": True,
        "ips": ["45.33.32.200"],
    }

    def mock_http_handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host != "branch1.dev.example.com", "Wildcard no debe recibir peticiones HTTP"
        if req.url.scheme == "http":
            return httpx.Response(301, headers={"Location": f"https://{req.url.host}{req.url.path}"})
        if req.url.host == "login.example.com" and req.url.path == "/login":
            return httpx.Response(
                200,
                text="<html><head><title>Portal Login</title></head><body><form><input type='password'></form></body></html>",
            )
        return httpx.Response(404, text="Not Found")

    guard = ReadOnlyGuardTransport(mock_http_handler)

    async def _offline_auth_batch(non_wildcard_assets, spf_record=None):
        return await scan_auth_surface_batch(
            non_wildcard_assets=non_wildcard_assets,
            spf_record=spf_record,
            transport=guard,
        )

    with patch("google.genai.Client") as mock_genai, \
         patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "login.example.com", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={
             "email_dns": {"spf": {"raw": None}},
             "rdap": {},
             "ports": {},
             "ssl_by_subdomain": {},
             "http_headers_by_subdomain": {},
             "raw_findings": [],
         }), \
         patch("services.orchestrator.scan_auth_surface_batch", side_effect=_offline_auth_batch):
        scan_res = asyncio.run(run_active_readonly_scan(fake_db, "global_inc", "example_com", actor="sec@global.inc"))

    mock_genai.assert_not_called()
    assert len(guard.requests) > 0
    assert scan_res["compliance_profile"] == "GLOBAL"
    assert scan_res["skipped_wildcard_count"] == 1
    assert scan_res["findings_count"] == 1

    f = scan_res["findings"][0]
    assert f["code"] == "AUTH_LOCAL_NO_WAF_OR_RATELIMIT"
    assert f["severity"] == "MEDIUM"
    assert MEDIUM_AUTH_EXACT_RECOMMENDATION in f["remediation_steps"]
    assert "21.663" not in f["compliance_reference"]
    assert "ANCI" not in f["compliance_reference"]

    # Verifica persistencia de auth_surface en el activo y PERIMETER_DIFF en audit_logs
    stored_asset = fake_db.store["tenants/global_inc/assets/login_example_com"]
    assert stored_asset["auth_surface"]["auth_type"] == "local_only"
    audit_actions = [
        v["action"] for k, v in fake_db.store.items()
        if k.startswith("tenants/global_inc/audit_logs/") and v["type"] == "PERIMETER_DIFF"
    ]
    assert "NEW_AUTH_SURFACE_EXPOSED" in audit_actions

    # Verificar que GET /api/v1/me y GET /api/v1/dashboard/summary exponen compliance_profile="GLOBAL"
    claims = {
        "uid": "uid-global-1",
        "email": "sec@global.inc",
        "tenant_id": "global_inc",
        "tenant_role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=claims), \
         patch("api.get_firestore_client", return_value=fake_db), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db):
        me_resp = client.get("/api/v1/me", headers={"Authorization": "Bearer fake-token"})
        assert me_resp.status_code == 200
        assert me_resp.json()["compliance_profile"] == "GLOBAL"

        sum_resp = client.get("/api/v1/dashboard/summary", headers={"Authorization": "Bearer fake-token"})
        assert sum_resp.status_code == 200
        assert sum_resp.json()["compliance_profile"] == "GLOBAL"


def test_sentinel_invariants_rule_file_exists_with_always_on_trigger():
    rule_path = Path(__file__).resolve().parent.parent / ".agents" / "rules" / "sentinel-invariants.md"
    assert rule_path.exists(), ".agents/rules/sentinel-invariants.md debe existir"
    content = rule_path.read_text(encoding="utf-8")
    assert "trigger: always_on" in content
    for keyword in ("Cero IA", "Solo Lectura", "Wildcard", "4 KB", "Cero Exposición", "compliance_profile"):
        assert keyword in content
