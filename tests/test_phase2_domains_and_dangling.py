# tests/test_phase2_domains_and_dangling.py
import datetime as dt
import re
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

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
from modules.dangling_ip_checker import check_dangling_ip

client = TestClient(api.app)

VALID_TOTP_TOKEN_CLAIMS = {
    "uid": "user-p2-001",
    "email": "ciso@agencia.cl",
    "tenant_id": "agencia_piloto",
    "role": "admin",
    "firebase": {"sign_in_second_factor": "totp"},
}


# =====================================================================
# In-memory Fake Firestore para validar aislamiento y persistencia real
# =====================================================================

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

    def update(self, data: Dict[str, Any]) -> None:
        if self._path not in self._store:
            raise KeyError(f"Document not found: {self._path}")
        updated = dict(self._store[self._path])
        updated.update(data)
        self._store[self._path] = updated

    def delete(self) -> None:
        self._store.pop(self._path, None)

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
        snapshots: List[FakeSnapshot] = []
        for path, doc in list(self._store.items()):
            if path.startswith(prefix_slash):
                remainder = path[len(prefix_slash):]
                if "/" not in remainder:
                    snapshots.append(FakeSnapshot(remainder, doc))
        return snapshots


class FakeFirestore:
    def __init__(self):
        self.store: Dict[str, Dict[str, Any]] = {}

    def collection(self, name: str) -> FakeCollectionRef:
        return FakeCollectionRef(self.store, name)


def _generate_self_signed_der_cert(cn: str, sans: List[str]) -> bytes:
    """Genera un certificado X.509 DER real en memoria para pruebas deterministas."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    )
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


def _auth_headers() -> Dict[str, str]:
    return {"Authorization": "Bearer fake-valid-totp-token"}


# =====================================================================
# 1. Crear dominio -> token sentinel-verify=... y estado PENDING
# =====================================================================

def test_create_domain_generates_token_and_pending_status():
    fake_db = FakeFirestore()

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_TOKEN_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db):
        resp = client.post("/api/v1/domains", json={"fqdn": "Ejemplo.CL"}, headers=_auth_headers())

        assert resp.status_code == 201
        body = resp.json()
        assert body["domain_id"] == "ejemplo_cl"
        assert body["fqdn"] == "ejemplo.cl"
        assert body["verification_status"] == "PENDING"
        assert body["active_scan_enabled"] is False
        assert re.fullmatch(r"sentinel-verify=[0-9a-f]{32}", body["verification_token"])

        # Confirmar persistencia aislada bajo tenants/agencia_piloto/domains y audit_logs
        stored = fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]
        assert stored["verification_status"] == "PENDING"
        assert stored["active_scan_enabled"] is False

        audit_docs = [
            v for k, v in fake_db.store.items()
            if k.startswith("tenants/agencia_piloto/audit_logs/")
        ]
        assert len(audit_docs) == 1
        assert audit_docs[0]["type"] == "PORTAL_ACTION"
        assert audit_docs[0]["action"] == "DOMAIN_CREATED"

        # Rechaza protocolos o rutas
        bad_resp = client.post(
            "/api/v1/domains",
            json={"fqdn": "https://ejemplo.cl/admin"},
            headers=_auth_headers(),
        )
        assert bad_resp.status_code == 400
        assert bad_resp.json()["detail"] == "INVALID_FQDN"


# =====================================================================
# 2. Verificar dominio con TXT coincidente (mock dnspython) -> VERIFIED
# =====================================================================

def test_verify_domain_with_matching_txt_transitions_to_verified():
    fake_db = FakeFirestore()
    token = "sentinel-verify=0123456789abcdef0123456789abcdef"
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": token,
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    fake_rdata = MagicMock()
    fake_rdata.strings = (token.encode("utf-8"),)
    fake_rdata.to_text.return_value = f'"{token}"'

    mock_resolver_instance = MagicMock()
    mock_resolver_instance.resolve.return_value = [fake_rdata]

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_TOKEN_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db), \
         patch("services.dns_verifier.dns.resolver.Resolver", return_value=mock_resolver_instance):
        resp = client.post("/api/v1/domains/ejemplo_cl/verify", headers=_auth_headers())

    assert resp.status_code == 200
    body = resp.json()
    assert body["verified"] is True
    assert body["verification_status"] == "VERIFIED"
    assert body["active_scan_enabled"] is True

    stored = fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]
    assert stored["verification_status"] == "VERIFIED"
    assert stored["active_scan_enabled"] is True
    assert "verified_at" in stored

    audit_actions = [
        v["action"] for k, v in fake_db.store.items()
        if k.startswith("tenants/agencia_piloto/audit_logs/")
    ]
    assert "DOMAIN_VERIFIED" in audit_actions


# =====================================================================
# 3. Escaneo activo sobre dominio PENDING -> 403 DOMAIN_NOT_VERIFIED
# =====================================================================

def test_active_scan_on_pending_domain_returns_403_domain_not_verified():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_TOKEN_CLAIMS), \
         patch("routers.scans.get_firestore_client", return_value=fake_db):
        resp = client.post("/api/v1/scans/ejemplo_cl/active", headers=_auth_headers())

    assert resp.status_code == 403
    assert resp.json()["detail"] == "DOMAIN_NOT_VERIFIED"


# =====================================================================
# 4. check_dangling_ip omite is_wildcard=True -> SKIPPED_WILDCARD
# =====================================================================

def test_check_dangling_ip_skips_wildcard_assets():
    with patch("modules.dangling_ip_checker._inspect_tls_certificate") as mock_tls, \
         patch("modules.dangling_ip_checker._probe_http_redirects") as mock_http:
        result = check_dangling_ip(
            subdomain="feature-123.dev.ejemplo.cl",
            tenant_root_domains=["ejemplo.cl"],
            is_wildcard=True,
        )

    assert result["status"] == "SKIPPED_WILDCARD"
    assert result["alert"] is False
    mock_tls.assert_not_called()
    mock_http.assert_not_called()


# =====================================================================
# 5. check_dangling_ip detecta POSSIBLE_DANGLING_IP_TAKEOVER (HIGH)
#    cuando el certificado TLS tiene CN/SAN de un tercero ajeno
# =====================================================================

def test_check_dangling_ip_detects_tls_third_party_certificate():
    third_party_der = _generate_self_signed_der_cert(
        cn="portal.tercero-ajeno.com",
        sans=["portal.tercero-ajeno.com", "*.tercero-ajeno.com"],
    )

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = third_party_der
    mock_ssock.__enter__.return_value = mock_ssock

    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ssl_ctx = MagicMock()
    mock_ssl_ctx.wrap_socket.return_value = mock_ssock

    with patch("modules.dangling_ip_checker.socket.create_connection", return_value=mock_sock), \
         patch("modules.dangling_ip_checker.ssl.create_default_context", return_value=mock_ssl_ctx), \
         patch("modules.dangling_ip_checker._probe_http_redirects", return_value=[]):
        result = check_dangling_ip(
            subdomain="legacy.ejemplo.cl",
            tenant_root_domains=["ejemplo.cl"],
            is_wildcard=False,
        )

    assert result["alert"] is True
    assert result["severity"] == "HIGH"
    assert result["tls_mismatch"] is True
    codes = [f["code"] for f in result["findings"]]
    assert "POSSIBLE_DANGLING_IP_TAKEOVER" in codes
    finding = next(f for f in result["findings"] if f["code"] == "POSSIBLE_DANGLING_IP_TAKEOVER")
    assert finding["severity"] == "HIGH"
    assert "portal.tercero-ajeno.com" in finding["evidence"]["cert_cn"]
    assert "*.tercero-ajeno.com" in finding["evidence"]["cert_san"]


# =====================================================================
# 6. check_dangling_ip detecta EXTERNAL_REDIRECT_TAKEOVER_RISK (HIGH)
#    cuando Location apunta a un dominio externo ajeno al tenant
# =====================================================================

def test_check_dangling_ip_detects_external_redirect_location():
    fake_redirect_resp = httpx.Response(
        status_code=302,
        headers={"Location": "https://attacker-parking.net/claim"},
        request=httpx.Request("HEAD", "https://promo.ejemplo.cl"),
    )
    fake_http_ok = httpx.Response(
        status_code=200,
        request=httpx.Request("HEAD", "http://promo.ejemplo.cl"),
    )

    mock_http_client = MagicMock()
    mock_http_client.__enter__.return_value = mock_http_client
    mock_http_client.head.side_effect = [fake_redirect_resp, fake_http_ok]

    with patch("modules.dangling_ip_checker._inspect_tls_certificate", return_value=None), \
         patch("modules.dangling_ip_checker.httpx.Client", return_value=mock_http_client):
        result = check_dangling_ip(
            subdomain="promo.ejemplo.cl",
            tenant_root_domains=["ejemplo.cl"],
            is_wildcard=False,
        )

    assert result["alert"] is True
    assert result["severity"] == "HIGH"
    assert result["external_redirect"] is True
    codes = [f["code"] for f in result["findings"]]
    assert "EXTERNAL_REDIRECT_TAKEOVER_RISK" in codes
    finding = next(f for f in result["findings"] if f["code"] == "EXTERNAL_REDIRECT_TAKEOVER_RISK")
    assert finding["severity"] == "HIGH"
    assert finding["evidence"]["redirect_host"] == "attacker-parking.net"


# =====================================================================
# 7. Integración Orquestador Pasivo/Activo: wildcard exclusion, findings y PERIMETER_DIFF
# =====================================================================

def test_passive_and_active_orchestration_persists_assets_findings_and_perimeter_diff():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }

    fake_passive_output = {
        "mode": "STRICT_PASSIVE_ONLY",
        "domain": "ejemplo.cl",
        "timestamp_utc": "2026-12-21T00:00:00+00:00",
        "wildcard_dns_detected": {"ejemplo.cl": [], "dev.ejemplo.cl": ["198.51.100.10"]},
        "totals": {"total_unique_discovered": 2, "dns_active_now": 2},
        "dev_branch_active": [
            {
                "subdomain": "pr-99.dev.ejemplo.cl",
                "dns_active": True,
                "ips": ["198.51.100.10"],
                "cname": None,
                "sources": ["crt.sh"],
                "is_dev_branch": True,
            }
        ],
        "other_active": [
            {
                "subdomain": "old.ejemplo.cl",
                "dns_active": True,
                "ips": ["203.0.113.55"],
                "cname": None,
                "sources": ["crt.sh"],
                "is_dev_branch": False,
            }
        ],
        "dev_branch_historical": [],
        "other_historical": [],
    }

    def fake_dangling(subdomain: str, tenant_root_domains: List[str], is_wildcard: bool = False):
        if subdomain == "old.ejemplo.cl":
            return {
                "subdomain": subdomain,
                "status": "ALERT",
                "alert": True,
                "severity": "HIGH",
                "tls_mismatch": True,
                "external_redirect": False,
                "findings": [
                    {
                        "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
                        "severity": "HIGH",
                        "evidence": {"cert_cn": ["ajeno.com"]},
                        "summary": "Certificado ajeno en old.ejemplo.cl",
                    }
                ],
                "checked_at": "2026-12-21T00:00:00+00:00",
            }
        return {
            "subdomain": subdomain,
            "status": "OK",
            "alert": False,
            "severity": "NONE",
            "tls_mismatch": False,
            "external_redirect": False,
            "findings": [],
            "checked_at": "2026-12-21T00:00:00+00:00",
        }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_TOKEN_CLAIMS), \
         patch("routers.scans.get_firestore_client", return_value=fake_db), \
         patch("services.orchestrator.run_deep_passive_enumeration", new_callable=AsyncMock, return_value=fake_passive_output), \
         patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={"spf": {"status": "HARDFAIL"}}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={"email_dns": {}, "rdap": {}, "ports": {}, "ssl_by_subdomain": {}, "http_headers_by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.check_dangling_ip", side_effect=fake_dangling) as mock_check:
        passive_resp = client.post("/api/v1/scans/ejemplo_cl/passive", headers=_auth_headers())
        assert passive_resp.status_code == 200
        assert fake_db.store["tenants/agencia_piloto/assets/pr-99_dev_ejemplo_cl"]["is_wildcard"] is True
        assert fake_db.store["tenants/agencia_piloto/assets/old_ejemplo_cl"]["is_wildcard"] is False

        active_resp = client.post("/api/v1/scans/ejemplo_cl/active", headers=_auth_headers())
        assert active_resp.status_code == 200
        active_body = active_resp.json()
        assert active_body["skipped_wildcard_count"] == 1
        assert active_body["findings_count"] == 1

        checked_subs = [call.args[0] for call in mock_check.call_args_list]
        assert "pr-99.dev.ejemplo.cl" not in checked_subs
        assert "old.ejemplo.cl" in checked_subs

        finding_keys = [
            k for k in fake_db.store
            if k.startswith("tenants/agencia_piloto/findings/")
        ]
        assert len(finding_keys) == 1
        assert fake_db.store[finding_keys[0]]["code"] == "POSSIBLE_DANGLING_IP_TAKEOVER"

        perimeter_events = [
            v for k, v in fake_db.store.items()
            if k.startswith("tenants/agencia_piloto/audit_logs/")
            and v["type"] == "PERIMETER_DIFF"
            and v["action"] == "ACTIVE_READONLY_SCAN_COMPLETED"
        ]
        assert len(perimeter_events) == 1


def test_list_and_delete_domains_are_strictly_tenant_isolated():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=11111111111111111111111111111111",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }
    fake_db.store["tenants/otro_tenant/domains/secreto_cl"] = {
        "domain_id": "secreto_cl",
        "fqdn": "secreto.cl",
        "verification_token": "sentinel-verify=22222222222222222222222222222222",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_TOKEN_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db):
        list_resp = client.get("/api/v1/domains", headers=_auth_headers())
        assert list_resp.status_code == 200
        fqdns = [d["fqdn"] for d in list_resp.json()["domains"]]
        assert fqdns == ["ejemplo.cl"]

        cross_del = client.delete("/api/v1/domains/secreto_cl", headers=_auth_headers())
        assert cross_del.status_code == 404

        own_del = client.delete("/api/v1/domains/ejemplo_cl", headers=_auth_headers())
        assert own_del.status_code == 200
        assert "tenants/agencia_piloto/domains/ejemplo_cl" not in fake_db.store
        assert "tenants/otro_tenant/domains/secreto_cl" in fake_db.store


def test_check_dangling_ip_no_alert_for_tenant_owned_cert_and_redirect():
    own_der = _generate_self_signed_der_cert(
        cn="*.ejemplo.cl",
        sans=["*.ejemplo.cl", "ejemplo.cl"],
    )
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = own_der
    mock_ssock.__enter__.return_value = mock_ssock

    mock_sock = MagicMock()
    mock_sock.__enter__.return_value = mock_sock

    mock_ssl_ctx = MagicMock()
    mock_ssl_ctx.wrap_socket.return_value = mock_ssock

    own_redirect = httpx.Response(
        status_code=301,
        headers={"Location": "https://www.ejemplo.cl/home"},
        request=httpx.Request("HEAD", "https://app.ejemplo.cl"),
    )
    mock_http_client = MagicMock()
    mock_http_client.__enter__.return_value = mock_http_client
    mock_http_client.head.side_effect = [own_redirect, own_redirect]

    with patch("modules.dangling_ip_checker.socket.create_connection", return_value=mock_sock), \
         patch("modules.dangling_ip_checker.ssl.create_default_context", return_value=mock_ssl_ctx), \
         patch("modules.dangling_ip_checker.httpx.Client", return_value=mock_http_client):
        result = check_dangling_ip(
            subdomain="app.ejemplo.cl",
            tenant_root_domains=["ejemplo.cl"],
            is_wildcard=False,
        )

    assert result["status"] == "OK"
    assert result["alert"] is False
    assert result["tls_mismatch"] is False
    assert result["external_redirect"] is False
    assert result["findings"] == []

