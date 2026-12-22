# tests/test_block3_ux_and_ops.py
"""Pruebas unitarias 100% mockeadas para Bloque 3 (Audit Log legible + Endpoints Internos)."""
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api

client = TestClient(api.app)


# =====================================================================
# In-memory Fake Firestore para tests de Cloud Scheduler batch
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


# =====================================================================
# 1. GET /api/v1/internal/egress-ip
# =====================================================================

def test_internal_egress_ip_requires_api_key_and_returns_static_nat_ip(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "prod-internal-key-999")

    # Sin header -> 401
    resp_no_key = client.get("/api/v1/internal/egress-ip")
    assert resp_no_key.status_code == 401

    # Header inválido -> 403
    resp_bad_key = client.get(
        "/api/v1/internal/egress-ip",
        headers={"X-Internal-API-Key": "wrong-key"},
    )
    assert resp_bad_key.status_code == 403

    # Header válido -> 200 con IP fija NAT mockeada
    fake_ipify_resp = httpx.Response(
        status_code=200,
        json={"ip": "136.113.160.136"},
        request=httpx.Request("GET", "https://api.ipify.org?format=json"),
    )
    mock_get = AsyncMock(return_value=fake_ipify_resp)

    with patch("routers.internal.httpx.AsyncClient.get", mock_get):
        resp_ok = client.get(
            "/api/v1/internal/egress-ip",
            headers={"X-Internal-API-Key": "prod-internal-key-999"},
        )

    assert resp_ok.status_code == 200
    assert resp_ok.json() == {"egress_ip": "136.113.160.136"}
    mock_get.assert_awaited_once()


# =====================================================================
# 2. POST /api/v1/internal/run-scheduled-scans
# =====================================================================

def test_internal_scheduled_scans_auth_batch_isolation_zero_exposure_and_zero_ai(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "scheduler-secret-key-2026")
    monkeypatch.setenv("PORTAL_URL", "https://portal.global365.cl")

    # Sin clave -> 401
    resp_no_key = client.post("/api/v1/internal/run-scheduled-scans")
    assert resp_no_key.status_code == 401

    # Clave incorrecta -> 403
    resp_bad_key = client.post(
        "/api/v1/internal/run-scheduled-scans",
        headers={"X-Internal-API-Key": "nope"},
    )
    assert resp_bad_key.status_code == 403

    # Configurar 2 tenants: uno sano (1 VERIFIED + 1 PENDING) y otro con error aislado
    fake_db = FakeFirestore()
    fake_db.store["tenants/agencia_piloto"] = {
        "name": "Agencia Piloto",
        "status": "ACTIVE",
        "ai_enabled": False,
        "alert_email": "ciso@agencia.cl",
        "alert_phone": "+56911112222",
    }
    fake_db.store["tenants/agencia_piloto/domains/ejemplo_cl"] = {
        "domain_id": "ejemplo_cl",
        "fqdn": "ejemplo.cl",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/agencia_piloto/domains/nuevo_cl"] = {
        "domain_id": "nuevo_cl",
        "fqdn": "nuevo.cl",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    fake_db.store["tenants/tenant_con_error"] = {
        "name": "Tenant Con Error",
        "status": "ACTIVE",
        "ai_enabled": False,
    }
    fake_db.store["tenants/tenant_con_error/domains/roto_cl"] = {
        "domain_id": "roto_cl",
        "fqdn": "roto.cl",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
    }

    passive_calls: List[str] = []
    active_calls: List[str] = []

    async def fake_passive(db, tenant_id: str, domain_id: str, actor: str = "system"):
        passive_calls.append(f"{tenant_id}/{domain_id}")
        if domain_id == "roto_cl":
            raise RuntimeError("Timeout simulado en OSINT pasivo")
        return {
            "mode": "PASSIVE",
            "domain_id": domain_id,
            "diff_events": [
                {
                    "event_type": "NEW_SUBDOMAIN",
                    "severity": "MEDIUM",
                    "subdomain": f"api.{domain_id.replace('_', '.')}",
                }
            ]
            if domain_id == "ejemplo_cl"
            else [],
        }

    async def fake_active(db, tenant_id: str, domain_id: str, actor: str = "system"):
        active_calls.append(f"{tenant_id}/{domain_id}")
        return {
            "mode": "ACTIVE_READONLY",
            "domain_id": domain_id,
            "ai_enabled": False,
            "diff_events": [
                {
                    "event_type": "NEW_HIGH_RISK_FINDING",
                    "severity": "CRITICAL",
                    "subdomain": "api.ejemplo.cl",
                }
            ],
            "findings": [
                {
                    "code": "CRITICAL_DB_PORT_EXPOSED",
                    "severity": "CRITICAL",
                    "subdomain": "api.ejemplo.cl",
                    "evidence": {"ip": "203.0.113.10", "port": 3306},
                }
            ],
        }

    mock_webhook_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"status": "sent"})
    )

    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("routers.internal.run_passive_scan", side_effect=fake_passive), \
         patch("routers.internal.run_active_readonly_scan", side_effect=fake_active), \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai:
        resp = client.post(
            "/api/v1/internal/run-scheduled-scans",
            headers={"X-Internal-API-Key": "scheduler-secret-key-2026"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["tenants_processed"] == 2
    assert body["domains_scanned"] == 2  # ejemplo_cl y nuevo_cl (roto_cl falló aislado)
    assert body["active_scans_executed"] == 1
    assert body["alerts_sent"] == 1
    assert len(body["errors"]) == 1
    assert body["errors"][0]["domain_id"] == "roto_cl"

    # PENDING solo pasivo; VERIFIED pasivo + activo
    assert set(passive_calls) == {
        "agencia_piloto/ejemplo_cl",
        "agencia_piloto/nuevo_cl",
        "tenant_con_error/roto_cl",
    }
    assert active_calls == ["agencia_piloto/ejemplo_cl"]

    # Garantía Cero IA
    mock_genai.assert_not_called()

    # Garantía Cero Exposición en el payload de alerta enviado
    mock_webhook_post.assert_awaited_once()
    sent_payload = mock_webhook_post.call_args.kwargs["json"]
    assert sent_payload["origen"] == "SENTINEL_EASM_ZERO_EXPOSURE"
    serialized = json.dumps(
        {
            "mensaje": sent_payload["mensaje"],
            "asunto_email": sent_payload["asunto_email"],
            "html_email": sent_payload["html_email"],
        }
    )
    assert "CRITICAL" in serialized
    assert "https://portal.global365.cl" in serialized
    for forbidden in ("ejemplo.cl", "api.ejemplo.cl", "203.0.113.10", "CRITICAL_DB_PORT_EXPOSED"):
        assert forbidden not in serialized


# =====================================================================
# 3. Audit Log Legible en frontend/js/app.js (con <details> y anti-XSS)
# =====================================================================

def test_portal_app_js_renders_human_readable_audit_log_with_collapsible_json_and_xss_guard():
    resp = client.get("/portal/static/js/app.js")
    assert resp.status_code == 200
    js = resp.text

    # Funciones de clasificación y resumen humano en español
    assert "classifyAuditLogMeta" in js
    assert "formatAuditLogSummary" in js
    assert "renderAuditKeyDetails" in js
    assert "registrado en estado PENDING" in js
    assert "Escaneo activo completado en" in js
    assert "Nuevo subdominio detectado:" in js

    # Bloque colapsable por defecto para JSON técnico
    assert "<details" in js
    assert "Ver JSON técnico" in js
    assert "<pre" in js

    # Invariantes de seguridad intactos (escapeHtml y cero localStorage)
    assert "escapeHtml" in js
    assert "escapeHtml(summaryText)" in js
    assert "escapeHtml(JSON.stringify(meta.details" in js
    assert "localStorage" not in js
