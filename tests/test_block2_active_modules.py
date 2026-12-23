# tests/test_block2_active_modules.py
"""Pruebas unitarias 100% mockeadas (cero tráfico de red real) para los 5 módulos activos deterministas."""
import datetime as dt
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import dns.exception
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from services.active_checks import (
    check_critical_ports_exposed,
    check_domain_rdap_expiration,
    check_email_dns_posture,
    check_http_security_headers,
    inspect_asset_ssl_tls,
)

client = TestClient(api.app)

VALID_TOTP_CLAIMS = {
    "uid": "user-b2-001",
    "email": "ciso@agencia.cl",
    "tenant_id": "agencia_piloto",
    "tenant_role": "admin",
    "firebase": {"sign_in_second_factor": "totp"},
}


# =====================================================================
# Helpers de pruebas (Certificado X.509 DER real en memoria + FakeFirestore)
# =====================================================================

def _make_der_cert(cn: str, sans: List[str], issuer_cn: str, days_from_now: int) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    now = dt.datetime.now(dt.timezone.utc)
    not_before = now - dt.timedelta(days=60)
    not_after = now + dt.timedelta(days=days_from_now, hours=12)

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _fake_txt(text: str) -> MagicMock:
    r = MagicMock()
    r.strings = (text.encode("utf-8"),)
    r.to_text.return_value = f'"{text}"'
    return r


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
    def __init__(self):
        self.store: Dict[str, Dict[str, Any]] = {}

    def collection(self, name: str) -> FakeCollectionRef:
        return FakeCollectionRef(self.store, name)


def _auth_headers() -> Dict[str, str]:
    return {"Authorization": "Bearer fake-valid-totp-token"}


# =====================================================================
# 1. Postura de Correo y DNS: SPF/DMARC ausentes y DMARC p=none
# =====================================================================

def test_email_dns_posture_detects_missing_spf_dmarc_caa_dnssec_and_dmarc_p_none():
    # Escenario A: todo ausente (NoAnswer / NXDOMAIN)
    def resolve_missing(qname: str, rdtype: str):
        if qname.startswith("_dmarc."):
            raise dns.resolver.NXDOMAIN()
        raise dns.resolver.NoAnswer()

    mock_resolver_a = MagicMock()
    mock_resolver_a.resolve.side_effect = resolve_missing

    with patch("services.active_checks.dns.resolver.Resolver", return_value=mock_resolver_a):
        res_a = check_email_dns_posture("ejemplo.cl")

    codes_a = {f["code"]: f["severity"] for f in res_a["findings"]}
    assert codes_a["SPF_MISSING"] == "HIGH"
    assert codes_a["DMARC_MISSING"] == "HIGH"
    assert codes_a["CAA_MISSING"] == "LOW"
    assert codes_a["DNSSEC_DISABLED"] == "LOW"
    assert res_a["spf"]["present"] is False
    assert res_a["dmarc"]["present"] is False
    assert res_a["caa"]["present"] is False
    assert res_a["dnssec"]["enabled"] is False

    # Escenario B: SPF OK, DMARC con p=none, CAA y DNSSEC presentes
    def resolve_p_none(qname: str, rdtype: str):
        if qname == "ejemplo.cl" and rdtype == "TXT":
            return [_fake_txt("v=spf1 include:_spf.google.com -all")]
        if qname == "_dmarc.ejemplo.cl" and rdtype == "TXT":
            return [_fake_txt("v=DMARC1; p=none; rua=mailto:dmarc@ejemplo.cl")]
        if qname == "ejemplo.cl" and rdtype == "CAA":
            caa = MagicMock()
            caa.to_text.return_value = '0 issue "letsencrypt.org"'
            return [caa]
        if qname == "ejemplo.cl" and rdtype == "DS":
            return [MagicMock()]
        raise dns.resolver.NoAnswer()

    mock_resolver_b = MagicMock()
    mock_resolver_b.resolve.side_effect = resolve_p_none

    with patch("services.active_checks.dns.resolver.Resolver", return_value=mock_resolver_b):
        res_b = check_email_dns_posture("ejemplo.cl")

    codes_b = {f["code"]: f["severity"] for f in res_b["findings"]}
    assert codes_b == {"DMARC_POLICY_NONE": "MEDIUM"}
    assert res_b["dmarc"]["policy"] == "none"
    assert res_b["dnssec"]["enabled"] is True

    # Escenario C: Timeout de red -> cero falsos positivos
    mock_resolver_timeout = MagicMock()
    mock_resolver_timeout.resolve.side_effect = dns.exception.Timeout()

    with patch("services.active_checks.dns.resolver.Resolver", return_value=mock_resolver_timeout):
        res_c = check_email_dns_posture("ejemplo.cl")

    assert res_c["findings"] == []


# =====================================================================
# 2. Inventario SSL/TLS: Wildcard vs Individual y vencimiento <=15 / <=30 días
# =====================================================================

def test_ssl_tls_inventory_classifies_wildcard_vs_individual_and_expiry_alerts():
    # Wildcard venciendo en 10 días (<= 15 días -> CRITICAL)
    wc_der = _make_der_cert(
        cn="*.ejemplo.cl",
        sans=["*.ejemplo.cl", "ejemplo.cl"],
        issuer_cn="Let's Encrypt E5",
        days_from_now=10,
    )
    with patch("services.active_checks._fetch_ssl_handshake", return_value=(wc_der, "TLSv1.3")):
        res_wc = inspect_asset_ssl_tls("portal.ejemplo.cl")

    assert res_wc["has_ssl"] is True
    assert res_wc["cert_type"] == "WILDCARD"
    assert res_wc["is_wildcard_cert"] is True
    assert res_wc["issuer"] == "Let's Encrypt E5"
    assert res_wc["tls_version"] == "TLSv1.3"
    assert 9 <= res_wc["days_remaining"] <= 11
    wc_codes = {f["code"]: f["severity"] for f in res_wc["findings"]}
    assert wc_codes == {"SSL_EXPIRING_CRITICAL": "CRITICAL"}

    # Individual venciendo en 24 días (<= 30 días -> HIGH) + TLSv1.1 obsoleto (-> HIGH)
    indiv_der = _make_der_cert(
        cn="api.ejemplo.cl",
        sans=["api.ejemplo.cl"],
        issuer_cn="DigiCert Global G2",
        days_from_now=24,
    )
    with patch("services.active_checks._fetch_ssl_handshake", return_value=(indiv_der, "TLSv1.1")):
        res_ind = inspect_asset_ssl_tls("api.ejemplo.cl")

    assert res_ind["cert_type"] == "INDIVIDUAL"
    assert res_ind["is_wildcard_cert"] is False
    ind_codes = {f["code"]: f["severity"] for f in res_ind["findings"]}
    assert ind_codes["SSL_EXPIRING_SOON"] == "HIGH"
    assert ind_codes["SSL_DEPRECATED_TLS"] == "HIGH"


# =====================================================================
# 3. Cabeceras HTTP: ausencia de HSTS/CSP/X-Frame-Options y Server: nginx/...
# =====================================================================

def test_http_security_headers_detects_missing_headers_and_server_banner():
    fake_resp = httpx.Response(
        status_code=200,
        headers={
            "Server": "nginx/1.18.0",
            "X-Powered-By": "PHP/7.4.33",
            "Content-Type": "text/html",
        },
        request=httpx.Request("HEAD", "https://app.ejemplo.cl"),
    )

    mock_http = MagicMock()
    mock_http.__enter__.return_value = mock_http
    mock_http.head.return_value = fake_resp

    with patch("services.active_checks.httpx.Client", return_value=mock_http):
        res = check_http_security_headers("app.ejemplo.cl")

    assert res["reachable"] is True
    assert set(res["missing_headers"]) == {
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
    }
    assert res["exposed_banners"] == {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.33"}

    codes = {f["code"]: f["severity"] for f in res["findings"]}
    assert codes["HTTP_SECURITY_HEADERS_MISSING"] == "MEDIUM"
    assert codes["HTTP_SERVER_BANNER_EXPOSED"] == "LOW"


# =====================================================================
# 4. Vencimiento de Dominio vía RDAP (<= 30 días) y manejo limpio de fallo
# =====================================================================

def test_rdap_expiration_alerts_under_30_days_and_handles_failure_cleanly():
    exp_date = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20, hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rdap_ok_resp = httpx.Response(
        status_code=200,
        json={
            "ldhName": "ejemplo.cl",
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": exp_date},
            ],
        },
        request=httpx.Request("GET", "https://rdap.org/domain/ejemplo.cl"),
    )
    mock_client_ok = MagicMock()
    mock_client_ok.__enter__.return_value = mock_client_ok
    mock_client_ok.get.return_value = rdap_ok_resp

    with patch("services.active_checks.httpx.Client", return_value=mock_client_ok):
        res_ok = check_domain_rdap_expiration("ejemplo.cl")

    assert res_ok["available"] is True
    assert 19 <= res_ok["days_remaining"] <= 21
    assert len(res_ok["findings"]) == 1
    assert res_ok["findings"][0]["code"] == "DOMAIN_EXPIRING_HIGH"
    assert res_ok["findings"][0]["severity"] == "HIGH"

    # Fallo silencioso cuando el TLD/RDAP falla o da timeout
    mock_client_fail = MagicMock()
    mock_client_fail.__enter__.return_value = mock_client_fail
    mock_client_fail.get.side_effect = httpx.ConnectTimeout("RDAP timeout")

    with patch("services.active_checks.httpx.Client", return_value=mock_client_fail):
        res_fail = check_domain_rdap_expiration("tld-sin-rdap.example")

    assert res_fail["available"] is False
    assert res_fail["days_remaining"] is None
    assert res_fail["findings"] == []


# =====================================================================
# 5. Puertos Críticos Expuestos (3306 -> CRITICAL, 22 -> HIGH) + deduplicación de IPs
# =====================================================================

def test_critical_ports_exposed_detects_mysql_critical_ssh_high_and_deduplicates_ips():
    ip_map = {
        "203.0.113.10": ["api.ejemplo.cl", "portal.ejemplo.cl", "api.ejemplo.cl"],
        "203.0.113.20": ["www.ejemplo.cl"],
    }

    def fake_probe(ip: str, port: int, timeout: float = 1.5) -> bool:
        assert timeout <= 1.5
        return (ip, port) in {("203.0.113.10", 3306), ("203.0.113.10", 22)}

    with patch("services.active_checks._probe_tcp_port", side_effect=fake_probe) as mock_probe:
        res = check_critical_ports_exposed(ip_map, timeout=1.5)

    # 2 IPs únicas * 5 puertos acotados = 10 conexiones exactamente (sin duplicación por subdominio)
    assert mock_probe.call_count == 10
    assert res["checked_ips"] == ["203.0.113.10", "203.0.113.20"]
    assert res["ports_evaluated"] == [22, 3306, 5432, 6379, 27017]

    findings_by_code = {f["code"]: f for f in res["findings"]}
    assert findings_by_code["CRITICAL_DB_PORT_EXPOSED"]["severity"] == "CRITICAL"
    assert findings_by_code["CRITICAL_DB_PORT_EXPOSED"]["evidence"]["port"] == 3306
    assert findings_by_code["CRITICAL_DB_PORT_EXPOSED"]["evidence"]["ip"] == "203.0.113.10"
    assert findings_by_code["SSH_PORT_EXPOSED"]["severity"] == "HIGH"
    assert findings_by_code["SSH_PORT_EXPOSED"]["evidence"]["port"] == 22


# =====================================================================
# 6. Cero IA (sin google.genai), bloqueo 403 en PENDING e integración completa
# =====================================================================

def test_active_scan_zero_ai_blocks_pending_and_persists_5_modules_diff_and_dashboard():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {
        "name": "Agencia Piloto",
        "ai_enabled": False,
        "compliance_profile": "CL_ANCI",
    }
    fake_db.store["tenants/agencia_piloto/domains/pending_cl"] = {
        "domain_id": "pending_cl",
        "fqdn": "pending.cl",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    # Activo previo con certificado anterior para disparar SSL_CHANGED en diff_engine
    fake_db.store["tenants/agencia_piloto/assets/ejemplo_cl"] = {
        "asset_id": "ejemplo_cl",
        "domain_id": "ejemplo_cl",
        "root_domain": "ejemplo.cl",
        "subdomain": "ejemplo.cl",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["203.0.113.10"],
        "ssl_certificate": {
            "issuer": "Old CA",
            "valid_until": "2026-01-01T00:00:00+00:00",
            "cert_type": "INDIVIDUAL",
        },
    }
    fake_db.store["tenants/agencia_piloto/assets/wc_dev_ejemplo_cl"] = {
        "asset_id": "wc_dev_ejemplo_cl",
        "domain_id": "ejemplo_cl",
        "root_domain": "ejemplo.cl",
        "subdomain": "pr-7.dev.ejemplo.cl",
        "dns_active": True,
        "is_wildcard": True,
        "ips": ["203.0.113.99"],
    }

    fake_active_suite = {
        "domain": "ejemplo.cl",
        "email_dns": {"spf": {"present": False}, "dmarc": {"present": False}},
        "rdap": {"available": True, "expiration_date": "2027-01-10T00:00:00+00:00", "days_remaining": 19},
        "ports": {"checked_ips": ["203.0.113.10"], "open_ports": [{"ip": "203.0.113.10", "port": 3306}]},
        "ssl_by_subdomain": {
            "ejemplo.cl": {
                "subdomain": "ejemplo.cl",
                "reachable": True,
                "has_ssl": True,
                "cert_type": "WILDCARD",
                "is_wildcard_cert": True,
                "issuer": "Let's Encrypt E5",
                "tls_version": "TLSv1.3",
                "valid_until": "2027-01-02T00:00:00+00:00",
                "days_remaining": 11,
            }
        },
        "http_headers_by_subdomain": {
            "ejemplo.cl": {"reachable": True, "missing_headers": ["Content-Security-Policy"]}
        },
        "raw_findings": [
            {
                "code": "DMARC_MISSING",
                "severity": "HIGH",
                "subdomain": "ejemplo.cl",
                "evidence": {"domain": "ejemplo.cl"},
                "summary": "Sin registro DMARC.",
            },
            {
                "code": "SSL_EXPIRING_CRITICAL",
                "severity": "CRITICAL",
                "subdomain": "ejemplo.cl",
                "evidence": {"days_remaining": 11, "cert_type": "WILDCARD"},
                "summary": "Certificado Wildcard vence en 11 días.",
            },
            {
                "code": "HTTP_SECURITY_HEADERS_MISSING",
                "severity": "MEDIUM",
                "subdomain": "ejemplo.cl",
                "evidence": {"missing_headers": ["Content-Security-Policy"]},
                "summary": "Falta CSP.",
            },
            {
                "code": "DOMAIN_EXPIRING_HIGH",
                "severity": "HIGH",
                "subdomain": "ejemplo.cl",
                "evidence": {"days_remaining": 19},
                "summary": "Dominio vence en 19 días.",
            },
            {
                "code": "CRITICAL_DB_PORT_EXPOSED",
                "severity": "CRITICAL",
                "subdomain": "ejemplo.cl",
                "evidence": {"ip": "203.0.113.10", "port": 3306, "service": "MySQL / MariaDB"},
                "summary": "MySQL expuesto en 3306/TCP.",
            },
        ],
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_CLAIMS), \
         patch("routers.scans.get_firestore_client", return_value=fake_db), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db), \
         patch("google.genai.Client") as mock_genai_client, \
         patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "ejemplo.cl", "alert": False, "findings": []}), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value=fake_active_suite):
        # 1. Dominio PENDING sigue bloqueado con 403
        pending_resp = client.post("/api/v1/scans/pending_cl/active", headers=_auth_headers())
        assert pending_resp.status_code == 403
        assert pending_resp.json()["detail"] == "DOMAIN_NOT_VERIFIED"

        # 2. Dominio VERIFIED ejecuta los 5 módulos sin invocar google.genai
        active_resp = client.post("/api/v1/scans/ejemplo_cl/active", headers=_auth_headers())
        assert active_resp.status_code == 200
        body = active_resp.json()
        assert body["ai_enabled"] is False
        assert body["findings_count"] == 5
        assert body["skipped_wildcard_count"] == 1

        # Ningún hallazgo generado con IA y todos con remediación y referencia Ley 21.663
        for f in body["findings"]:
            assert f["ai_generated"] is False
            assert len(f["remediation_steps"]) >= 2
            assert "21.663" in f["compliance_reference"]

        # Resumen SSL guardado en el activo y Diff SSL_CHANGED persistido en audit_logs
        updated_asset = fake_db.store["tenants/agencia_piloto/assets/ejemplo_cl"]
        assert updated_asset["ssl_cert_type"] == "WILDCARD"
        assert updated_asset["ssl_days_remaining"] == 11

        audit_actions = [
            v["action"] for k, v in fake_db.store.items()
            if k.startswith("tenants/agencia_piloto/audit_logs/") and v["type"] == "PERIMETER_DIFF"
        ]
        assert "SSL_CHANGED" in audit_actions
        assert "NEW_HIGH_RISK_FINDING" in audit_actions

        # Dashboard refleja los nuevos hallazgos y resumen SSL sin romper esquema
        dash_sum = client.get("/api/v1/dashboard/summary", headers=_auth_headers()).json()
        assert dash_sum["open_findings_by_severity"]["CRITICAL"] == 2
        assert dash_sum["open_findings_by_severity"]["HIGH"] == 2
        assert dash_sum["open_findings_by_severity"]["MEDIUM"] == 1

        dash_assets = client.get("/api/v1/dashboard/assets", headers=_auth_headers()).json()["assets"]
        root_asset = next(a for a in dash_assets if a["subdomain"] == "ejemplo.cl")
        assert root_asset["ssl_certificate"]["cert_type"] == "WILDCARD"
        assert root_asset["ssl_days_remaining"] == 11

    mock_genai_client.assert_not_called()
