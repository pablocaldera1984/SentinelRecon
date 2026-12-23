# tests/test_phase3_deterministic_diff_notifier.py
import asyncio
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from services.deterministic_engine import build_deterministic_finding, is_ai_allowed
from services.diff_engine import compute_perimeter_diff, persist_perimeter_diff_events
from services.notifier import _assert_zero_exposure, send_zero_exposure_alert

client = TestClient(api.app)

VALID_TOTP_CLAIMS = {
    "uid": "user-p3-001",
    "email": "ciso@agencia.cl",
    "tenant_id": "agencia_piloto",
    "role": "admin",
    "firebase": {"sign_in_second_factor": "totp"},
}


# =====================================================================
# In-memory Fake Firestore para aislar pruebas multi-tenant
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
# 1. Garantía Cero IA: ai_enabled=False jamás invoca a google.genai
# =====================================================================

def test_deterministic_engine_zero_ai_never_invokes_genai():
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {"name": "Agencia Piloto", "ai_enabled": False}
    fake_db.store["tenants/sin_campo"] = {"name": "Tenant Sin Flag"}
    fake_db.store["tenants/con_ia"] = {"name": "Tenant Con IA", "ai_enabled": True}

    assert is_ai_allowed(fake_db, "agencia_piloto") is False
    assert is_ai_allowed(fake_db, "sin_campo") is False
    assert is_ai_allowed(fake_db, "inexistente") is False
    assert is_ai_allowed(fake_db, "con_ia") is True

    raw_finding = {
        "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
        "severity": "HIGH",
        "subdomain": "legacy.ejemplo.cl",
        "evidence": {
            "cert_cn": ["tercero.com"],
            "cert_san": ["*.tercero.com"],
        },
    }

    with patch("google.genai.Client") as mock_genai_client:
        result = build_deterministic_finding(raw_finding, tenant_ai_enabled=False)
        result_cl = build_deterministic_finding(
            raw_finding,
            tenant_ai_enabled=False,
            compliance_profile="CL_ANCI",
        )

    mock_genai_client.assert_not_called()
    assert result["severity"] == "HIGH"
    assert result["category"] == "DANGLING_IP"
    assert result["ai_generated"] is False
    assert result["compliance_profile"] == "GLOBAL"
    assert result["title"]
    assert "legacy.ejemplo.cl" in result["deterministic_summary"]
    assert len(result["remediation_steps"]) >= 2
    assert "OWASP" in result["compliance_reference"] or "NIST" in result["compliance_reference"]
    assert "21.663" not in result["compliance_reference"]
    assert "21.719" not in result["compliance_reference"]
    assert "ANCI" not in result["compliance_reference"]
    assert result_cl["compliance_profile"] == "CL_ANCI"
    assert "21.663" in result_cl["compliance_reference"] or "21.719" in result_cl["compliance_reference"]


# =====================================================================
# 2. Diff Engine: NEW_SUBDOMAIN, ignora wildcard, SSL_CHANGED y audit_logs
# =====================================================================

def test_diff_engine_detects_new_subdomain_ignores_wildcard_detects_ssl_and_persists():
    previous_assets = [
        {
            "subdomain": "ejemplo.cl",
            "dns_active": True,
            "is_wildcard": False,
            "ssl_certificate": {
                "valid_until": "2026-06-01T00:00:00Z",
                "issuer": "Let's Encrypt R3",
            },
        },
        {
            "subdomain": "retired.ejemplo.cl",
            "dns_active": True,
            "is_wildcard": False,
        },
    ]

    current_assets = [
        {
            "subdomain": "ejemplo.cl",
            "dns_active": True,
            "is_wildcard": False,
            "ssl_certificate": {
                "valid_until": "2027-06-01T00:00:00Z",
                "issuer": "DigiCert Global G2",
            },
        },
        {
            "subdomain": "portal.ejemplo.cl",
            "dns_active": True,
            "is_wildcard": False,
            "ips": ["198.51.100.42"],
        },
        {
            "subdomain": "pr-404.dev.ejemplo.cl",
            "dns_active": True,
            "is_wildcard": True,
            "ips": ["198.51.100.99"],
        },
    ]

    new_findings = [
        {
            "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
            "severity": "HIGH",
            "subdomain": "portal.ejemplo.cl",
            "title": "Posible Takeover",
            "category": "DANGLING_IP",
        }
    ]

    diff_events = compute_perimeter_diff(
        previous_assets=previous_assets,
        current_assets=current_assets,
        new_findings=new_findings,
    )

    event_types = [e["event_type"] for e in diff_events]
    assert "NEW_SUBDOMAIN" in event_types
    assert "REMOVED_SUBDOMAIN" in event_types
    assert "SSL_CHANGED" in event_types
    assert "NEW_HIGH_RISK_FINDING" in event_types

    # Confirmar que el subdominio nuevo detectado es portal.ejemplo.cl y el wildcard fue ignorado
    new_sub_events = [e for e in diff_events if e["event_type"] == "NEW_SUBDOMAIN"]
    assert [e["subdomain"] for e in new_sub_events] == ["portal.ejemplo.cl"]

    ssl_event = next(e for e in diff_events if e["event_type"] == "SSL_CHANGED")
    assert ssl_event["details"]["expiry_changed"] is True
    assert ssl_event["details"]["issuer_changed"] is True

    # Persistencia inmutable en tenants/{tenant_id}/audit_logs con type=PERIMETER_DIFF
    fake_db = FakeFirestore()
    persist_perimeter_diff_events(
        db=fake_db,
        tenant_id="agencia_piloto",
        diff_events=diff_events,
        actor="scheduler@global365.cl",
        domain_id="ejemplo_cl",
    )

    stored_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/agencia_piloto/audit_logs/")
    ]
    assert len(stored_logs) == len(diff_events)
    assert all(log["type"] == "PERIMETER_DIFF" for log in stored_logs)
    assert {"NEW_SUBDOMAIN", "REMOVED_SUBDOMAIN", "SSL_CHANGED", "NEW_HIGH_RISK_FINDING"}.issubset(
        {log["action"] for log in stored_logs}
    )


# =====================================================================
# 3. Alerta Cero Exposición: sin subdominios, IPs ni códigos técnicos
# =====================================================================

def test_zero_exposure_alert_payload_contains_only_generic_severity_count_and_portal_url():
    mock_response = httpx.Response(status_code=200, json={"status": "sent"})
    mock_post = AsyncMock(return_value=mock_response)

    sensitive_tokens = [
        "legacy.ejemplo.cl",
        "ejemplo.cl",
        "203.0.113.10",
        "CVE-2026-9999",
        "POSSIBLE_DANGLING_IP_TAKEOVER",
        "EXTERNAL_REDIRECT_TAKEOVER_RISK",
    ]

    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        result = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="ejemplo.cl",
                severity="HIGH",
                changes_count=4,
                recipients={"phone": "+56912345678", "email": "ciso@agencia.cl"},
                portal_url="https://portal.global365.cl",
                forbidden_tokens=sensitive_tokens,
            )
        )

    assert result["dispatched"] is True
    assert result["origen"] == "SENTINEL_EASM_ZERO_EXPOSURE"
    mock_post.assert_awaited_once()

    sent_payload = mock_post.call_args.kwargs["json"]
    assert sent_payload["origen"] == "SENTINEL_EASM_ZERO_EXPOSURE"
    assert sent_payload["telefono"] == "+56912345678"
    assert sent_payload["email_destino"] == "ciso@agencia.cl"

    serialized_outbound = json.dumps(
        {
            "mensaje": sent_payload["mensaje"],
            "asunto_email": sent_payload["asunto_email"],
            "html_email": sent_payload["html_email"],
        },
        ensure_ascii=False,
    )

    # Verifica ausencia estricta de fugas
    for forbidden in sensitive_tokens:
        assert forbidden.lower() not in serialized_outbound.lower()

    # Verifica presencia de severidad genérica, cantidad y enlace 2FA
    assert "HIGH" in sent_payload["mensaje"]
    assert "4" in sent_payload["mensaje"]
    assert "https://portal.global365.cl" in sent_payload["mensaje"]
    assert "HIGH" in sent_payload["asunto_email"]
    assert "HIGH" in sent_payload["html_email"]
    assert "https://portal.global365.cl" in sent_payload["html_email"]


# =====================================================================
# 4. Guardián de fuga: _assert_zero_exposure bloquea IP / CVE / tokens
# =====================================================================

def test_assert_zero_exposure_raises_on_ip_or_sensitive_leak():
    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure("Se detectó exposición en 203.0.113.10 para el cliente.")

    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure("Vulnerabilidad crítica CVE-2026-4411 detectada.")

    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure(
            "Alerta en portal.ejemplo.cl",
            forbidden_tokens=["portal.ejemplo.cl"],
        )

    # Mensaje limpio no debe lanzar excepción
    _assert_zero_exposure(
        "Alerta HIGH: 2 cambios detectados. Revisar en https://portal.global365.cl",
        forbidden_tokens=["portal.ejemplo.cl", "203.0.113.10"],
    )


# =====================================================================
# 5. Dashboard Multi-Tenant estrictamente aislado
# =====================================================================

def test_dashboard_endpoints_return_200_and_strict_tenant_isolation():
    fake_db = FakeFirestore()

    # Tenant autenticado: agencia_piloto
    fake_db.store["tenants/agencia_piloto"] = {"name": "Agencia Piloto", "ai_enabled": False}
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "fqdn": "ejemplo.cl",
        "verification_status": "VERIFIED",
    }
    fake_db.store["tenants/agencia_piloto/domains/nuevo_cl"] = {
        "fqdn": "nuevo.cl",
        "verification_status": "PENDING",
    }
    fake_db.store["tenants/agencia_piloto/assets/old_ejemplo_cl"] = {
        "subdomain": "old.ejemplo.cl",
        "is_wildcard": False,
        "dns_active": True,
    }
    fake_db.store["tenants/agencia_piloto/assets/wc_dev_ejemplo_cl"] = {
        "subdomain": "pr1.dev.ejemplo.cl",
        "is_wildcard": True,
        "dns_active": True,
    }
    fake_db.store["tenants/agencia_piloto/findings/f1"] = {
        "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
        "severity": "HIGH",
        "status": "OPEN",
        "subdomain": "old.ejemplo.cl",
    }
    fake_db.store["tenants/agencia_piloto/findings/f2"] = {
        "code": "SSL_EXPIRED",
        "severity": "CRITICAL",
        "status": "OPEN",
        "subdomain": "ejemplo.cl",
    }
    fake_db.store["tenants/agencia_piloto/findings/f3"] = {
        "code": "DMARC_MISSING",
        "severity": "LOW",
        "status": "RESOLVED",
        "subdomain": "ejemplo.cl",
    }
    fake_db.store["tenants/agencia_piloto/audit_logs/log1"] = {
        "type": "PORTAL_ACTION",
        "actor": "ciso@agencia.cl",
        "action": "DOMAIN_CREATED",
        "timestamp": "2026-12-20T10:00:00+00:00",
    }
    fake_db.store["tenants/agencia_piloto/audit_logs/log2"] = {
        "type": "PERIMETER_DIFF",
        "actor": "system",
        "action": "NEW_SUBDOMAIN",
        "timestamp": "2026-12-21T15:00:00+00:00",
    }
    fake_db.store["tenants/agencia_piloto/audit_logs/log3"] = {
        "type": "PERIMETER_DIFF",
        "actor": "system",
        "action": "SSL_CHANGED",
        "timestamp": "2026-12-21T18:30:00+00:00",
    }

    # Otro tenant (NO debe fugarse jamás)
    fake_db.store["tenants/otro_tenant"] = {"name": "Competidor", "ai_enabled": True}
    fake_db.store["tenants/otro_tenant/domains/secreto_cl"] = {
        "fqdn": "secreto.cl",
        "verification_status": "VERIFIED",
    }
    fake_db.store["tenants/otro_tenant/assets/admin_secreto_cl"] = {
        "subdomain": "admin.secreto.cl",
        "is_wildcard": False,
    }
    fake_db.store["tenants/otro_tenant/findings/fx"] = {
        "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
        "severity": "CRITICAL",
        "status": "OPEN",
        "subdomain": "admin.secreto.cl",
    }
    fake_db.store["tenants/otro_tenant/audit_logs/logx"] = {
        "type": "PORTAL_ACTION",
        "actor": "other@secreto.cl",
        "action": "DOMAIN_VERIFIED",
        "timestamp": "2026-12-21T20:00:00+00:00",
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_CLAIMS), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db):
        # 1. Summary
        r_sum = client.get("/api/v1/dashboard/summary", headers=_auth_headers())
        assert r_sum.status_code == 200
        summary = r_sum.json()
        assert summary["tenant_id"] == "agencia_piloto"
        assert summary["ai_enabled"] is False
        assert summary["domains"] == {"total": 2, "verified": 1, "pending": 1}
        assert summary["assets"] == {"total": 2, "wildcards": 1}
        assert summary["open_findings_by_severity"] == {
            "CRITICAL": 1,
            "HIGH": 1,
            "MEDIUM": 0,
            "LOW": 0,
        }

        # 2. Assets
        r_assets = client.get("/api/v1/dashboard/assets", headers=_auth_headers())
        assert r_assets.status_code == 200
        subs = [a["subdomain"] for a in r_assets.json()["assets"]]
        assert set(subs) == {"old.ejemplo.cl", "pr1.dev.ejemplo.cl"}
        assert "admin.secreto.cl" not in subs

        # 3. Findings (todos y filtrados por severity + status)
        r_find_all = client.get("/api/v1/dashboard/findings", headers=_auth_headers())
        assert r_find_all.status_code == 200
        assert r_find_all.json()["total"] == 3
        assert all(f["subdomain"] != "admin.secreto.cl" for f in r_find_all.json()["findings"])

        r_find_filtered = client.get(
            "/api/v1/dashboard/findings?severity=HIGH&status=OPEN",
            headers=_auth_headers(),
        )
        assert r_find_filtered.status_code == 200
        filtered = r_find_filtered.json()["findings"]
        assert len(filtered) == 1
        assert filtered[0]["code"] == "POSSIBLE_DANGLING_IP_TAKEOVER"

        # 4. Audit logs (orden descendente + limit)
        r_logs = client.get("/api/v1/dashboard/audit-logs?limit=2", headers=_auth_headers())
        assert r_logs.status_code == 200
        logs = r_logs.json()["audit_logs"]
        assert len(logs) == 2
        assert [l["action"] for l in logs] == ["SSL_CHANGED", "NEW_SUBDOMAIN"]
        assert all(l["actor"] != "other@secreto.cl" for l in logs)
