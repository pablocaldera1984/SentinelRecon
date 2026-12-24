# tests/test_onboarding_frictionless.py
"""Pruebas unitarias 100% offline para Onboarding Sin Fricción:
1. Modo Pasivo Inmediato Enriquecido en dominios PENDING (DNS/RDAP/CT Logs + CTEM + compliance_profile)
   manteniendo bloqueado (403) todo escaneo activo.
2. Verificación por Contrato blindada exclusiva para Superadmin (platform_admin: true),
   rechazando usuarios cliente con role=ADMIN (403) y contract_ref vacío (400/422).
3. Compuerta continua dual (DNS_TXT vs CONTRACT_SIGNED) en escaneo activo y Cloud Scheduler,
   más CLI operativo scripts/verify_domain_by_contract.py.
4. Botón 'Enviar instrucciones a TI' y badges de método en frontend/js/app.js.
"""
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import dns.resolver
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from scripts.verify_domain_by_contract import run_cli as run_contract_cli
from services.domain_verification import evaluate_active_scan_gate

client = TestClient(api.app)

TENANT_ADMIN_CLAIMS = {
    "uid": "uid-tenant-admin",
    "email": "admin@cliente.cl",
    "tenant_id": "agencia_piloto",
    "tenant_role": "admin",
    "role": "ADMIN",
    "firebase": {"sign_in_second_factor": "totp"},
}

SUPERADMIN_CLAIMS = {
    "uid": "uid-superadmin-g365",
    "email": "superadmin@global365.cl",
    "platform_admin": True,
    "firebase": {"sign_in_second_factor": "totp"},
}

SUPERADMIN_NO_MFA_CLAIMS = {
    "uid": "uid-superadmin-nomfa",
    "email": "superadmin@global365.cl",
    "platform_admin": True,
    "firebase": {},
}

STRING_PLATFORM_ADMIN_CLAIMS = {
    "uid": "uid-fake-superadmin",
    "email": "spoof@cliente.cl",
    "tenant_id": "agencia_piloto",
    "tenant_role": "admin",
    "role": "ADMIN",
    "platform_admin": "true",
    "firebase": {"sign_in_second_factor": "totp"},
}


# =====================================================================
# In-memory Fake Firestore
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
            raise KeyError(self._path)
        self._store[self._path].update(data)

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


def _auth_headers(token: str = "valid-token") -> Dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sample_passive_enum(fqdn: str) -> Dict[str, Any]:
    return {
        "mode": "STRICT_PASSIVE_ONLY",
        "domain": fqdn,
        "source_counts": {"crt.sh": 2, "certspotter": 1},
        "wildcard_certificates_seen": [f"*.dev.{fqdn}"],
        "wildcard_dns_detected": {
            fqdn: [],
            f"dev.{fqdn}": ["10.99.99.99"],
        },
        "totals": {"total_unique_discovered": 2, "dns_active_now": 2},
        "dev_branch_active": [
            {
                "subdomain": f"pr-10.dev.{fqdn}",
                "dns_active": True,
                "ips": ["10.99.99.99"],
                "cname": None,
                "sources": ["crt.sh"],
                "is_dev_branch": True,
            }
        ],
        "other_active": [
            {
                "subdomain": f"portal.{fqdn}",
                "dns_active": True,
                "ips": ["198.51.100.15"],
                "cname": None,
                "sources": ["crt.sh", "certspotter"],
                "is_dev_branch": False,
            }
        ],
        "dev_branch_historical": [],
        "other_historical": [],
    }


def _sample_email_dns_findings(fqdn: str) -> Dict[str, Any]:
    return {
        "domain": fqdn,
        "spf": {"present": False, "record": None, "query_status": "ABSENT"},
        "dmarc": {"present": False, "policy": None, "record": None, "query_status": "ABSENT"},
        "caa": {"present": False, "records": [], "query_status": "ABSENT"},
        "dnssec": {"enabled": False, "has_ds": False, "has_dnskey": False, "query_status": "OK"},
        "findings": [
            {
                "code": "SPF_MISSING",
                "severity": "HIGH",
                "subdomain": fqdn,
                "evidence": {"domain": fqdn, "record_type": "TXT/SPF"},
                "summary": f"Falta registro SPF en {fqdn}.",
            },
            {
                "code": "DMARC_MISSING",
                "severity": "HIGH",
                "subdomain": fqdn,
                "evidence": {"domain": fqdn, "query": f"_dmarc.{fqdn}"},
                "summary": f"Falta registro DMARC en _dmarc.{fqdn}.",
            },
            {
                "code": "CAA_MISSING",
                "severity": "LOW",
                "subdomain": fqdn,
                "evidence": {"domain": fqdn, "record_type": "CAA"},
                "summary": f"Falta registro CAA en {fqdn}.",
            },
            {
                "code": "DNSSEC_DISABLED",
                "severity": "LOW",
                "subdomain": fqdn,
                "evidence": {"domain": fqdn, "has_ds": False, "has_dnskey": False},
                "summary": f"DNSSEC deshabilitado en {fqdn}.",
            },
        ],
    }


def _sample_rdap_expiring(fqdn: str) -> Dict[str, Any]:
    return {
        "domain": fqdn,
        "available": True,
        "expiration_date": "2027-01-05T00:00:00+00:00",
        "days_remaining": 12,
        "findings": [
            {
                "code": "DOMAIN_EXPIRING_HIGH",
                "severity": "HIGH",
                "subdomain": fqdn,
                "evidence": {
                    "domain": fqdn,
                    "rdap_url": f"https://rdap.org/domain/{fqdn}",
                    "expiration_date": "2027-01-05T00:00:00+00:00",
                    "days_remaining": 12,
                },
                "summary": f"El dominio {fqdn} vence en 12 días.",
            }
        ],
    }


# =====================================================================
# 1. Modo Pasivo Enriquecido en dominio PENDING + Bloqueo 403 Activo
# =====================================================================

def test_pending_domain_enriched_passive_scan_generates_ctem_findings_and_blocks_active():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {
        "name": "Agencia Global",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
    }
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_example"] = {
        "domain_id": "ejemplo_example",
        "fqdn": "ejemplo.example",
        "verification_token": "sentinel-verify=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "status": "PENDING",
        "verification_status": "PENDING",
        "verification_method": None,
        "active_scan_enabled": False,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=TENANT_ADMIN_CLAIMS), \
         patch("routers.scans.get_firestore_client", return_value=fake_db), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db), \
         patch(
             "services.orchestrator.run_deep_passive_enumeration",
             new_callable=AsyncMock,
             return_value=_sample_passive_enum("ejemplo.example"),
         ), \
         patch(
             "services.orchestrator.check_email_dns_posture",
             return_value=_sample_email_dns_findings("ejemplo.example"),
         ), \
         patch(
             "services.orchestrator.check_domain_rdap_expiration",
             return_value=_sample_rdap_expiring("ejemplo.example"),
         ), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock) as mock_auth_scan, \
         patch("services.orchestrator.scan_shadow_apis_and_debug_batch", new_callable=AsyncMock) as mock_api_scan, \
         patch("services.orchestrator.scan_shadow_ai_and_data_batch", new_callable=AsyncMock) as mock_ai_scan, \
         patch("services.orchestrator.check_dangling_ip") as mock_dangling:

        # 1a. Escaneo pasivo enriquecido corre de inmediato en PENDING
        passive_resp = client.post("/api/v1/scans/ejemplo_example/passive", headers=_auth_headers())
        assert passive_resp.status_code == 200
        body = passive_resp.json()

        assert body["mode"] == "PASSIVE"
        assert body["ai_enabled"] is False
        assert body["compliance_profile"] == "GLOBAL"
        assert body["assets_saved"] == 2
        assert body["wildcard_assets_count"] == 1
        assert body["findings_count"] == 5
        assert body["ct_logs_summary"]["crt_sh_count"] == 2
        assert body["ct_logs_summary"]["certspotter_count"] == 1
        assert body["ct_logs_summary"]["wildcard_certificates_seen"] == ["*.dev.ejemplo.example"]

        # Verificar CTEM priority, finding_key SHA256, Cero IA y perfil GLOBAL (sin leyes chilenas)
        codes = {f["code"] for f in body["findings"]}
        assert codes == {
            "SPF_MISSING",
            "DMARC_MISSING",
            "CAA_MISSING",
            "DNSSEC_DISABLED",
            "DOMAIN_EXPIRING_HIGH",
        }
        for finding in body["findings"]:
            assert finding["ai_generated"] is False
            assert finding["compliance_profile"] == "GLOBAL"
            assert "21.663" not in finding["compliance_reference"]
            assert "ANCI" not in finding["compliance_reference"]
            assert finding["ctem_priority"] in ("P0", "P1", "P2", "P3")
            assert isinstance(finding["ssvc_vector"], dict)
            assert len(finding["finding_key"]) == 64

        # Verificar persistencia en dominio (CT Logs + RDAP + DNS posture)
        dom_doc = fake_db.store["tenants/agencia_piloto/domains/ejemplo_example"]
        assert dom_doc["rdap_days_remaining"] == 12
        assert dom_doc["ct_logs_summary"]["ct_discovered_assets"] == 2
        assert dom_doc["dns_posture_summary"]["spf_present"] is False

        # Verificar exposición inmediata en Dashboard (/summary, /findings, /assets)
        summary_resp = client.get("/api/v1/dashboard/summary", headers=_auth_headers())
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert summary["domains"]["pending"] == 1
        assert summary["assets"]["total"] == 2
        assert summary["assets"]["wildcards"] == 1
        assert summary["open_findings_by_severity"]["HIGH"] == 3
        assert summary["open_findings_by_severity"]["LOW"] == 2

        findings_resp = client.get("/api/v1/dashboard/findings", headers=_auth_headers())
        assert findings_resp.status_code == 200
        assert findings_resp.json()["total"] == 5

        assets_resp = client.get("/api/v1/dashboard/assets", headers=_auth_headers())
        assert assets_resp.status_code == 200
        assert assets_resp.json()["total"] == 2

        # 1b. Escaneo activo permanece estrictamente bloqueado (403) en PENDING
        active_resp = client.post("/api/v1/scans/ejemplo_example/active", headers=_auth_headers())
        assert active_resp.status_code == 403
        assert active_resp.json()["detail"] == "DOMAIN_NOT_VERIFIED"

        mock_auth_scan.assert_not_called()
        mock_api_scan.assert_not_called()
        mock_ai_scan.assert_not_called()
        mock_dangling.assert_not_called()


def test_passive_scan_respects_cl_anci_and_never_auto_resolves_active_findings():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {
        "name": "Clinica Chile",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "CL_ANCI",
    }
    fake_db.store["tenants/agencia_piloto/domains/clinica_cl"] = {
        "domain_id": "clinica_cl",
        "fqdn": "clinica.cl",
        "status": "PENDING",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }
    # Sembrar hallazgo activo previo CONFIRMED para comprobar que el escaneo pasivo NO lo altera
    fake_db.store["tenants/agencia_piloto/findings/active-finding-key"] = {
        "finding_id": "active-finding-key",
        "finding_key": "active-finding-key",
        "domain_id": "clinica_cl",
        "root_domain": "clinica.cl",
        "subdomain": "app.clinica.cl",
        "code": "AUTH_EXPOSED_OVER_HTTP",
        "severity": "HIGH",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
        "consecutive_clean_scans": 0,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=TENANT_ADMIN_CLAIMS), \
         patch("routers.scans.get_firestore_client", return_value=fake_db), \
         patch(
             "services.orchestrator.run_deep_passive_enumeration",
             new_callable=AsyncMock,
             return_value=_sample_passive_enum("clinica.cl"),
         ), \
         patch(
             "services.orchestrator.check_email_dns_posture",
             return_value=_sample_email_dns_findings("clinica.cl"),
         ), \
         patch(
             "services.orchestrator.check_domain_rdap_expiration",
             return_value={"domain": "clinica.cl", "available": False, "findings": []},
         ):
        r1 = client.post("/api/v1/scans/clinica_cl/passive", headers=_auth_headers())
        r2 = client.post("/api/v1/scans/clinica_cl/passive", headers=_auth_headers())

    assert r1.status_code == 200
    assert r2.status_code == 200
    # Perfil CL_ANCI sí incluye Ley 21.663 / ANCI
    for finding in r1.json()["findings"]:
        assert finding["compliance_profile"] == "CL_ANCI"
        assert "21.663" in finding["compliance_reference"]

    # El hallazgo activo previo debe seguir intacto (CONFIRMED, 0 clean scans) tras 2 escaneos pasivos
    active_doc = fake_db.store["tenants/agencia_piloto/findings/active-finding-key"]
    assert active_doc["lifecycle_status"] == "CONFIRMED"
    assert active_doc["status"] == "OPEN"
    assert active_doc["consecutive_clean_scans"] == 0


# =====================================================================
# 2. Separación de Privilegios en Verificación por Contrato
# =====================================================================

@pytest.mark.parametrize(
    "claims,expected_detail",
    [
        (TENANT_ADMIN_CLAIMS, "PLATFORM_ADMIN_REQUIRED"),
        (STRING_PLATFORM_ADMIN_CLAIMS, "PLATFORM_ADMIN_REQUIRED"),
        (SUPERADMIN_NO_MFA_CLAIMS, "MFA_REQUIRED"),
    ],
)
def test_non_superadmin_or_tenant_admin_cannot_verify_domain_by_contract(claims, expected_detail):
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "status": "PENDING",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=claims), \
         patch("routers.admin.get_firestore_client", return_value=fake_db):
        resp = client.post(
            "/api/v1/admin/tenants/agencia_piloto/domains/ejemplo_cl/verify-contract",
            json={"contract_ref": "CONTRATO-2026-004"},
            headers=_auth_headers(),
        )

    assert resp.status_code == 403
    assert resp.json()["detail"] == expected_detail
    # El dominio NO debe haberse modificado y no debe existir evento de contrato
    assert fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]["verification_status"] == "PENDING"
    audit_actions = [
        v["action"]
        for k, v in fake_db.store.items()
        if k.startswith("tenants/agencia_piloto/audit_logs/")
    ]
    assert "DOMAIN_VERIFIED_BY_CONTRACT" not in audit_actions


# =====================================================================
# 3. Flujo Superadmin (CONTRACT_SIGNED) + Compuerta Continua + CLI
# =====================================================================

def test_superadmin_contract_verification_validation_audit_and_active_scan_without_dns_txt(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "scheduler-key-contract-test")
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {
        "name": "Agencia Piloto",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
    }
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "status": "PENDING",
        "verification_status": "PENDING",
        "verification_method": None,
        "active_scan_enabled": False,
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=SUPERADMIN_CLAIMS), \
         patch("routers.admin.get_firestore_client", return_value=fake_db):
        # Sin contract_ref -> 422
        resp_missing = client.post(
            "/api/v1/admin/tenants/agencia_piloto/domains/ejemplo_cl/verify-contract",
            json={},
            headers=_auth_headers(),
        )
        assert resp_missing.status_code == 422

        # contract_ref vacío / espacios -> 400
        resp_blank = client.post(
            "/api/v1/admin/tenants/agencia_piloto/domains/ejemplo_cl/verify-contract",
            json={"contract_ref": "   "},
            headers=_auth_headers(),
        )
        assert resp_blank.status_code == 400
        assert resp_blank.json()["detail"] == "CONTRACT_REF_REQUIRED"

        # contract_ref válido -> 200 VERIFIED con CONTRACT_SIGNED
        resp_ok = client.post(
            "/api/v1/admin/tenants/agencia_piloto/domains/ejemplo_cl/verify-contract",
            json={"contract_ref": "CONTRATO-2026-004"},
            headers=_auth_headers(),
        )
        assert resp_ok.status_code == 200
        data = resp_ok.json()
        assert data["status"] == "VERIFIED"
        assert data["verification_status"] == "VERIFIED"
        assert data["verification_method"] == "CONTRACT_SIGNED"
        assert data["contract_ref"] == "CONTRATO-2026-004"
        assert data["verified_by"] == "superadmin@global365.cl"
        assert data["active_scan_enabled"] is True
        assert data["verified_at"]

    # Verificar persistencia en Firestore y audit_log inmutable
    dom_doc = fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]
    assert dom_doc["status"] == "VERIFIED"
    assert dom_doc["verification_status"] == "VERIFIED"
    assert dom_doc["verification_method"] == "CONTRACT_SIGNED"
    assert dom_doc["contract_ref"] == "CONTRATO-2026-004"
    assert dom_doc["verified_by"] == "superadmin@global365.cl"
    assert dom_doc["verified_at"] is not None

    contract_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/agencia_piloto/audit_logs/")
        and v.get("action") == "DOMAIN_VERIFIED_BY_CONTRACT"
    ]
    assert len(contract_logs) == 1
    assert contract_logs[0]["actor"] == "superadmin@global365.cl"
    assert contract_logs[0]["details"]["contract_ref"] == "CONTRATO-2026-004"
    assert contract_logs[0]["details"]["verification_method"] == "CONTRACT_SIGNED"

    # El cliente ve verification_method=CONTRACT_SIGNED en GET /api/v1/domains y puede ejecutar escaneo activo SIN DNS TXT
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=TENANT_ADMIN_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db), \
         patch("routers.scans.get_firestore_client", return_value=fake_db), \
         patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("services.domain_verification.check_domain_txt_status") as mock_txt_check, \
         patch("services.orchestrator.run_deep_passive_enumeration", new_callable=AsyncMock, return_value=_sample_passive_enum("ejemplo.cl")), \
         patch("services.orchestrator.check_email_dns_posture", return_value={"domain": "ejemplo.cl", "findings": []}), \
         patch("services.orchestrator.check_domain_rdap_expiration", return_value={"domain": "ejemplo.cl", "available": False, "findings": []}), \
         patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "ejemplo.cl", "status": "OK", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={"email_dns": {}, "rdap": {}, "ports": {}, "ssl_by_subdomain": {}, "http_headers_by_subdomain": {}, "raw_findings": []}), \
         patch("services.orchestrator.run_dangling_dns_and_cloud_takeover_batch", new_callable=AsyncMock, return_value={"raw_findings": []}), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.scan_shadow_apis_and_debug_batch", new_callable=AsyncMock, return_value={"raw_findings": []}), \
         patch("services.orchestrator.scan_shadow_ai_and_data_batch", new_callable=AsyncMock, return_value={"raw_findings": []}), \
         patch("services.orchestrator.scan_supply_chain_sri_batch", new_callable=AsyncMock, return_value={"raw_findings": []}):

        list_resp = client.get("/api/v1/domains", headers=_auth_headers())
        assert list_resp.status_code == 200
        dom_item = list_resp.json()["domains"][0]
        assert dom_item["verification_method"] == "CONTRACT_SIGNED"
        assert dom_item["contract_ref"] == "CONTRATO-2026-004"

        active_resp = client.post("/api/v1/scans/ejemplo_cl/active", headers=_auth_headers())
        assert active_resp.status_code == 200
        mock_txt_check.assert_not_called()

        # Cloud Scheduler también ejecuta activo sobre CONTRACT_SIGNED sin consultar DNS TXT
        sched_resp = client.post(
            "/api/v1/internal/run-scheduled-scans",
            headers={"X-Internal-API-Key": "scheduler-key-contract-test"},
        )
        assert sched_resp.status_code == 200
        assert sched_resp.json()["active_scans_executed"] == 1
        mock_txt_check.assert_not_called()


def test_continuous_gate_revokes_removed_dns_txt_and_blocks_contract_without_ref():
    # 1. Dominio DNS_TXT con TXT eliminado en DNS público (NoAnswer autoritativo) -> REVOKED (403)
    dns_domain = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=cccccccccccccccccccccccccccccccc",
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_method": "DNS_TXT",
        "active_scan_enabled": True,
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = dns.resolver.NoAnswer()

    with patch("services.dns_verifier.dns.resolver.Resolver", return_value=mock_resolver):
        allowed, reason = evaluate_active_scan_gate(dns_domain, recheck_dns_txt=True)
        assert allowed is False
        assert reason == "DNS_TXT_VERIFICATION_REVOKED"

    # 2. Dominio CONTRACT_SIGNED sin contract_ref -> bloqueado (CONTRACT_REF_MISSING)
    bad_contract_domain = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_method": "CONTRACT_SIGNED",
        "contract_ref": "",
        "active_scan_enabled": True,
    }
    allowed_c, reason_c = evaluate_active_scan_gate(bad_contract_domain, recheck_dns_txt=True)
    assert allowed_c is False
    assert reason_c == "CONTRACT_REF_MISSING"

    # 3. Verificación por DNS TXT exitosa persiste verification_method='DNS_TXT'
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_token": "sentinel-verify=dddddddddddddddddddddddddddddddd",
        "status": "PENDING",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=TENANT_ADMIN_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db), \
         patch("routers.domains.verify_domain_txt", return_value=True):
        v_resp = client.post("/api/v1/domains/ejemplo_cl/verify", headers=_auth_headers())

    assert v_resp.status_code == 200
    assert v_resp.json()["verification_method"] == "DNS_TXT"
    assert fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]["verification_method"] == "DNS_TXT"
    assert fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"]["status"] == "VERIFIED"


def test_cli_verify_domain_by_contract_offline():
    fake_db = FakeFirestore()
    fake_db.store["tenants/cliente_vip/domains/banco_cl"] = {
        "domain_id": "banco_cl",
        "fqdn": "banco.cl",
        "status": "PENDING",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    res = run_contract_cli(
        [
            "--tenant-id",
            "cliente_vip",
            "--domain",
            "banco.cl",
            "--contract-ref",
            "CONTRATO-2026-099",
            "--verified-by",
            "superadmin@global365.cl",
        ],
        db=fake_db,
    )
    assert res["verified"] is True
    assert res["verification_method"] == "CONTRACT_SIGNED"
    assert res["contract_ref"] == "CONTRATO-2026-099"
    assert fake_db.store["tenants/cliente_vip/domains/banco_cl"]["verification_method"] == "CONTRACT_SIGNED"

    logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/cliente_vip/audit_logs/")
        and v.get("action") == "DOMAIN_VERIFIED_BY_CONTRACT"
    ]
    assert len(logs) == 1
    assert logs[0]["details"]["contract_ref"] == "CONTRATO-2026-099"

    # Validar rechazo de contract-ref vacío en CLI
    with pytest.raises(ValueError, match="CONTRACT_REF_REQUIRED"):
        run_contract_cli(
            [
                "--tenant-id",
                "cliente_vip",
                "--domain",
                "banco.cl",
                "--contract-ref",
                "   ",
            ],
            db=fake_db,
        )


# =====================================================================
# 4. Portal Frontend: Botón Handoff TI, Badges de Método y Anti-XSS
# =====================================================================

def test_portal_frontend_has_it_handoff_button_method_badges_and_security_guards():
    resp = client.get("/portal/static/js/app.js")
    assert resp.status_code == 200
    js_code = resp.text

    # Botón y generador de instrucciones para TI
    assert "Enviar instrucciones a TI" in js_code
    assert "copy-it-instructions" in js_code
    assert "buildItVerificationInstructions" in js_code
    assert "Instrucciones copiadas" in js_code
    assert "no afecta la web ni el correo" in js_code
    assert "Tipo: TXT" in js_code
    assert "Host / Nombre: @" in js_code
    assert "Valor:" in js_code

    # Badges diferenciados por método de verificación y Audit Log de contrato
    assert "Verificado · DNS TXT" in js_code
    assert "Verificado · Contrato" in js_code
    assert "CONTRACT_SIGNED" in js_code
    assert "DOMAIN_VERIFIED_BY_CONTRACT" in js_code

    # Guardas de seguridad frontend intactas
    assert "escapeHtml" in js_code
    assert "localStorage" not in js_code
