# tests/test_zero_exposure_email_alerts.py
"""Pruebas unitarias 100% offline para Notificaciones Diarias Cero Exposición vía Resend."""
import asyncio
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from scripts.bootstrap_tenant import bootstrap_tenant
from scripts.send_test_alert import run_test_alert
from services.diff_engine import (
    LIFECYCLE_PENDING,
    build_finding_key_from_dict,
)
from services.notifier import (
    DEFAULT_ALERT_FROM_EMAIL,
    DEFAULT_PORTAL_BASE_URL,
    RESEND_API_URL,
    _assert_zero_exposure,
    resolve_tenant_alert_emails,
    send_zero_exposure_alert,
)

client = TestClient(api.app)


# =====================================================================
# In-memory Fake Firestore para tests 100% offline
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


class FakeUsersPage:
    def __init__(self, users: List[Any]):
        self._users = users

    def iterate_all(self):
        return iter(self._users)


# =====================================================================
# 1. Auto-sincronización en /api/v1/me, bootstrap_tenant y fallback Firebase Auth
# =====================================================================

def test_me_auto_syncs_alert_email_for_admin_when_empty_and_preserves_existing():
    fake_db = FakeFirestore()
    fake_db.store["tenants/global365"] = {
        "name": "Global365",
        "status": "ACTIVE",
        "ai_enabled": False,
    }

    decoded_admin = {
        "uid": "uid-admin-1",
        "email": "Admin@Global365.cl",
        "tenant_id": "global365",
        "tenant_role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_admin), \
         patch("api.get_firestore_client", return_value=fake_db):
        resp = client.get("/api/v1/me", headers={"Authorization": "Bearer valid-token"})

    assert resp.status_code == 200
    assert fake_db.store["tenants/global365"]["alert_email"] == "admin@global365.cl"

    # Si ya tiene alert_email configurado, otro admin NO debe sobrescribirlo
    decoded_second_admin = {
        "uid": "uid-admin-2",
        "email": "otro-admin@global365.cl",
        "tenant_id": "global365",
        "tenant_role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_second_admin), \
         patch("api.get_firestore_client", return_value=fake_db):
        resp2 = client.get("/api/v1/me", headers={"Authorization": "Bearer valid-token-2"})

    assert resp2.status_code == 200
    assert fake_db.store["tenants/global365"]["alert_email"] == "admin@global365.cl"


def test_me_does_not_auto_sync_alert_email_for_viewer():
    fake_db = FakeFirestore()
    fake_db.store["tenants/tenant_v"] = {
        "name": "Tenant Viewer",
        "status": "ACTIVE",
        "ai_enabled": False,
    }
    decoded_viewer = {
        "uid": "uid-viewer-1",
        "email": "lector@empresa.cl",
        "tenant_id": "tenant_v",
        "tenant_role": "viewer",
        "firebase": {"sign_in_second_factor": "totp"},
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=decoded_viewer), \
         patch("api.get_firestore_client", return_value=fake_db):
        resp = client.get("/api/v1/me", headers={"Authorization": "Bearer viewer-token"})

    assert resp.status_code == 200
    assert "alert_email" not in fake_db.store["tenants/tenant_v"]


def test_bootstrap_tenant_persists_alert_email_and_preserves_existing():
    fake_db = FakeFirestore()
    mock_user = MagicMock(uid="uid-b-1", email="ciso@acme.cl")

    with patch("scripts.bootstrap_tenant.get_firestore_client", return_value=fake_db), \
         patch("scripts.bootstrap_tenant.auth.get_user_by_email", return_value=mock_user), \
         patch("scripts.bootstrap_tenant.auth.set_custom_user_claims"):
        res1 = bootstrap_tenant(
            tenant_id="acme",
            name="ACME Corp",
            email="ciso@acme.cl",
            tenant_role="admin",
        )
    assert res1["alert_email"] == "ciso@acme.cl"
    assert fake_db.store["tenants/acme"]["alert_email"] == "ciso@acme.cl"

    # Segundo onboarding de otro usuario no borra el alert_email ya configurado si no se pasa --alert-email
    mock_user2 = MagicMock(uid="uid-b-2", email="analyst@acme.cl")
    with patch("scripts.bootstrap_tenant.get_firestore_client", return_value=fake_db), \
         patch("scripts.bootstrap_tenant.auth.get_user_by_email", return_value=mock_user2), \
         patch("scripts.bootstrap_tenant.auth.set_custom_user_claims"):
        res2 = bootstrap_tenant(
            tenant_id="acme",
            name="ACME Corp",
            email="analyst@acme.cl",
            tenant_role="viewer",
        )
    assert res2["alert_email"] == "ciso@acme.cl"
    assert fake_db.store["tenants/acme"]["alert_email"] == "ciso@acme.cl"


def test_resolve_tenant_alert_emails_fallback_prioritizes_active_admins_in_firebase_auth():
    fake_db = FakeFirestore()
    fake_db.store["tenants/global365"] = {"name": "Global365", "status": "ACTIVE"}

    fake_users = FakeUsersPage(
        [
            SimpleNamespace(
                email="disabled-admin@global365.cl",
                disabled=True,
                custom_claims={"tenant_id": "global365", "tenant_role": "admin"},
            ),
            SimpleNamespace(
                email="viewer@global365.cl",
                disabled=False,
                custom_claims={"tenant_id": "global365", "tenant_role": "viewer"},
            ),
            SimpleNamespace(
                email="owner@global365.cl",
                disabled=False,
                custom_claims={"tenant_id": "global365", "tenant_role": "ADMIN"},
            ),
            SimpleNamespace(
                email="other-tenant@other.cl",
                disabled=False,
                custom_claims={"tenant_id": "other_tenant", "tenant_role": "admin"},
            ),
        ]
    )

    with patch("services.notifier.firebase_auth.list_users", return_value=fake_users):
        emails = resolve_tenant_alert_emails(db=fake_db, tenant_id="global365")

    assert emails == ["owner@global365.cl"]

    # Si no hay admins activos, cae a miembros activos del mismo tenant
    fake_users_no_admin = FakeUsersPage(
        [
            SimpleNamespace(
                email="analyst@global365.cl",
                disabled=False,
                custom_claims={"tenant_id": "global365", "tenant_role": "viewer"},
            ),
        ]
    )
    with patch("services.notifier.firebase_auth.list_users", return_value=fake_users_no_admin):
        emails_fallback = resolve_tenant_alert_emails(db=fake_db, tenant_id="global365")

    assert emails_fallback == ["analyst@global365.cl"]


# =====================================================================
# 2. Guardarraíl Determinista _assert_zero_exposure()
# =====================================================================

@pytest.mark.parametrize(
    "leaking_payload,extra_domains",
    [
        ("Se detectó actividad en 203.0.113.45", None),
        ("Dirección IPv6 expuesta: 2001:db8::1", None),
        ("Loopback IPv6 ::1 detectado", None),
        ("Dominio afectado: global365.cl en producción", ["global365.cl"]),
        ("Subdominio comprometido api.empresa.cl", ["empresa.cl"]),
        ("Vulnerabilidad crítica CVE-2026-12345 detectada", None),
        ("Servicio expuesto en 3306/TCP", None),
        ("Tráfico en puerto 22 abierto", None),
        ("Endpoint escuchando en host:8080", None),
        ("Archivo /.env accesible públicamente", None),
        ("Repositorio /.git/HEAD expuesto", None),
        ("Panel /admin sin protección", None),
        ("Spring /actuator/env expuesto", None),
        ("Regla ENV_FILE_EXPOSED disparada", None),
        ("Falta política SPF_MISSING en DNS", None),
    ],
)
def test_assert_zero_exposure_blocks_all_forbidden_patterns(leaking_payload, extra_domains):
    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure(
            leaking_payload,
            forbidden_domains=extra_domains,
            allowed_portal_url=DEFAULT_PORTAL_BASE_URL,
        )


def test_assert_zero_exposure_allows_fixed_portal_url_even_for_global365_tenant():
    # Aunque el tenant posea el dominio global365.cl, el enlace exacto del portal DEBE permitirse
    safe_text = (
        "Se detectaron 2 nuevos hallazgos confirmados (severidad máxima HIGH) "
        "el 2026-12-29 16:22 UTC. Ingrese en https://recon.global365.cl/portal"
    )
    _assert_zero_exposure(
        safe_text,
        forbidden_domains=["global365.cl", "recon.global365.cl", "api.global365.cl"],
        allowed_portal_url="https://recon.global365.cl/portal",
    )

    # Pero una mención directa del dominio fuera de la URL fija DEBE bloquearse
    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure(
            "Hallazgo en global365.cl — revise en https://recon.global365.cl/portal",
            forbidden_domains=["global365.cl"],
            allowed_portal_url="https://recon.global365.cl/portal",
        )

    # Y un enlace HTML href hacia una ruta no autorizada DEBE bloquearse
    with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
        _assert_zero_exposure(
            '<a href="https://recon.global365.cl/portal/admin">Ver</a>',
            forbidden_domains=["global365.cl"],
            allowed_portal_url="https://recon.global365.cl/portal",
            is_html=True,
        )


# =====================================================================
# 3. Resend HTTP API, Pluralización, Fallback sin API Key y Aislamiento de Canales
# =====================================================================

def test_send_zero_exposure_alert_via_resend_payload_pluralization_and_template(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_test_key_123456")
    monkeypatch.setenv("ALERT_FROM_EMAIL", DEFAULT_ALERT_FROM_EMAIL)
    monkeypatch.setenv("PORTAL_BASE_URL", DEFAULT_PORTAL_BASE_URL)
    monkeypatch.delenv("SENTINEL_WHATSAPP_ENDPOINT", raising=False)

    mock_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"id": "re_msg_001"})
    )
    fixed_dt = datetime(2026, 12, 29, 16, 22, 0, tzinfo=timezone.utc)

    # Caso singular (1 nuevo hallazgo CRITICAL)
    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        res_singular = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="Global365",
                severity="CRITICAL",
                changes_count=1,
                confirmed_findings_count=1,
                perimeter_changes_count=1,
                recipients={"emails": ["pablo@global365.cl"]},
                forbidden_domains=["global365.cl", "api.global365.cl"],
                now_utc=fixed_dt,
            )
        )

    assert res_singular["dispatched"] is True
    assert res_singular["email_sent"] is True
    assert res_singular["email_status"] == "SENT"
    assert res_singular["resend_id"] == "re_msg_001"
    assert res_singular["whatsapp_sent"] is False
    mock_post.assert_awaited_once()

    call_args = mock_post.call_args
    assert call_args.args[0] == RESEND_API_URL
    assert call_args.kwargs["headers"]["Authorization"] == "Bearer re_test_key_123456"
    payload = call_args.kwargs["json"]
    assert payload["from"] == DEFAULT_ALERT_FROM_EMAIL
    assert payload["to"] == ["pablo@global365.cl"]
    assert payload["subject"] == "[SentinelRecon] Alerta de seguridad: 1 nuevo hallazgo CRITICAL"
    assert "2026-12-29 16:22 UTC" in payload["text"]
    assert "2026-12-29 16:22 UTC" in payload["html"]
    assert DEFAULT_PORTAL_BASE_URL in payload["text"]
    assert f'href="{DEFAULT_PORTAL_BASE_URL}"' in payload["html"]
    assert "#F3F4F6" in payload["html"]
    assert "#FFFFFF" in payload["html"]
    assert "#0F766E" in payload["html"]
    assert "#0F172A" in payload["html"]
    assert "#0284C7" in payload["html"]
    assert "api.global365.cl" not in json.dumps(payload)

    # Caso plural (3 nuevos hallazgos HIGH)
    mock_post.reset_mock()
    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        res_plural = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="Global365",
                severity="HIGH",
                changes_count=3,
                confirmed_findings_count=3,
                perimeter_changes_count=4,
                recipients={"emails": ["pablo@global365.cl"]},
                now_utc=fixed_dt,
            )
        )
    assert res_plural["email_sent"] is True
    assert mock_post.call_args.kwargs["json"]["subject"] == (
        "[SentinelRecon] Alerta de seguridad: 3 nuevos hallazgos HIGH"
    )


def test_send_zero_exposure_alert_skips_cleanly_without_resend_key_and_isolates_channels(monkeypatch):
    # Sin RESEND_API_KEY ni WhatsApp -> SKIPPED sin lanzar excepción
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("SENTINEL_WHATSAPP_ENDPOINT", "")

    mock_post = AsyncMock()
    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        res = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="Acme",
                severity="HIGH",
                changes_count=2,
                recipients={"emails": ["ciso@acme.cl"]},
            )
        )

    assert res["dispatched"] is False
    assert res["email_sent"] is False
    assert res["email_status"] == "SKIPPED"
    assert res["email_reason"] == "RESEND_API_KEY_NOT_CONFIGURED"
    mock_post.assert_not_awaited()

    # Aislamiento de canales: si Resend retorna 500, WhatsApp igualmente despacha
    monkeypatch.setenv("RESEND_API_KEY", "re_key_iso")
    monkeypatch.setenv("SENTINEL_WHATSAPP_ENDPOINT", "https://wa.example/hook")

    async def fake_post(url, **kwargs):
        if url == RESEND_API_URL:
            return httpx.Response(status_code=500, json={"message": "server error"})
        return httpx.Response(status_code=200, json={"ok": True})

    with patch("services.notifier.httpx.AsyncClient.post", side_effect=fake_post):
        res_iso = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="Acme",
                severity="CRITICAL",
                changes_count=1,
                recipients={"emails": ["ciso@acme.cl"], "phone": "+56912345678"},
            )
        )
    assert res_iso["email_sent"] is False
    assert res_iso["email_status"] == "FAILED"
    assert res_iso["whatsapp_sent"] is True
    assert res_iso["dispatched"] is True

    # Inverso: si WhatsApp falla con excepción de red, Resend igualmente envía
    async def fake_post_wa_fail(url, **kwargs):
        if url == RESEND_API_URL:
            return httpx.Response(status_code=200, json={"id": "re_ok_2"})
        raise httpx.ConnectError("WhatsApp down")

    with patch("services.notifier.httpx.AsyncClient.post", side_effect=fake_post_wa_fail):
        res_iso2 = asyncio.run(
            send_zero_exposure_alert(
                tenant_name="Acme",
                severity="CRITICAL",
                changes_count=1,
                recipients={"emails": ["ciso@acme.cl"], "phone": "+56912345678"},
            )
        )
    assert res_iso2["email_sent"] is True
    assert res_iso2["email_status"] == "SENT"
    assert res_iso2["whatsapp_sent"] is False
    assert res_iso2["dispatched"] is True


# =====================================================================
# 4. Anti-Fatiga en run-scheduled-scans y reverify-pending + Audit Log sin PII
# =====================================================================

def test_scheduled_scans_consolidates_multiple_confirmed_findings_into_one_resend_email(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "sched-key-resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_live_mock_key")
    monkeypatch.setenv("PORTAL_BASE_URL", DEFAULT_PORTAL_BASE_URL)
    monkeypatch.delenv("SENTINEL_WHATSAPP_ENDPOINT", raising=False)

    fake_db = FakeFirestore()
    # Tenant sin alert_email -> debe resolverlo por fallback desde Firebase Auth
    fake_db.store["tenants/global365"] = {
        "name": "Global365",
        "status": "ACTIVE",
        "ai_enabled": False,
    }
    fake_db.store["tenants/global365/domains/global365_cl"] = {
        "domain_id": "global365_cl",
        "fqdn": "global365.cl",
        "verification_status": "VERIFIED",
        "status": "VERIFIED",
        "verification_method": "CONTRACT_SIGNED",
        "contract_ref": "CONTRATO-2026-001",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/global365/domains/app_global365_cl"] = {
        "domain_id": "app_global365_cl",
        "fqdn": "empresa-hija.cl",
        "verification_status": "VERIFIED",
        "status": "VERIFIED",
        "verification_method": "CONTRACT_SIGNED",
        "contract_ref": "CONTRATO-2026-002",
        "active_scan_enabled": True,
    }

    async def fake_passive(db, tenant_id: str, domain_id: str, actor: str = "system"):
        return {"diff_events": []}

    async def fake_active(db, tenant_id: str, domain_id: str, actor: str = "system"):
        sub = "api.global365.cl" if domain_id == "global365_cl" else "db.empresa-hija.cl"
        sev = "CRITICAL" if domain_id == "global365_cl" else "HIGH"
        return {
            "diff_events": [
                {
                    "event_type": "FINDING_CONFIRMED",
                    "severity": sev,
                    "subdomain": sub,
                    "lifecycle_status": "CONFIRMED",
                }
            ],
            "findings": [
                {
                    "code": "ENV_FILE_EXPOSED",
                    "severity": sev,
                    "subdomain": sub,
                    "lifecycle_status": "CONFIRMED",
                    "just_confirmed": True,
                }
            ],
        }

    fake_users = FakeUsersPage(
        [
            SimpleNamespace(
                email="seguridad@global365.cl",
                disabled=False,
                custom_claims={"tenant_id": "global365", "tenant_role": "admin"},
            )
        ]
    )
    mock_resend_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"id": "re_batch_1"})
    )

    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("routers.internal.run_passive_scan", side_effect=fake_passive), \
         patch("routers.internal.run_active_readonly_scan", side_effect=fake_active), \
         patch("services.notifier.firebase_auth.list_users", return_value=fake_users), \
         patch("services.notifier.httpx.AsyncClient.post", mock_resend_post):
        resp = client.post(
            "/api/v1/internal/run-scheduled-scans",
            headers={"X-Internal-API-Key": "sched-key-resend"},
        )

    assert resp.status_code == 200
    assert resp.json()["alerts_sent"] == 1

    # Exactamente 1 correo consolidado para los 2 dominios / 2 hallazgos confirmados
    mock_resend_post.assert_awaited_once()
    assert mock_resend_post.call_args.args[0] == RESEND_API_URL
    sent_json = mock_resend_post.call_args.kwargs["json"]
    assert sent_json["to"] == ["seguridad@global365.cl"]
    assert sent_json["subject"] == "[SentinelRecon] Alerta de seguridad: 2 nuevos hallazgos CRITICAL"

    # Cero exposición en todo el contenido
    blob = json.dumps({"subject": sent_json["subject"], "text": sent_json["text"], "html": sent_json["html"]})
    for forbidden in ("api.global365.cl", "empresa-hija.cl", "db.empresa-hija.cl", "ENV_FILE_EXPOSED"):
        assert forbidden not in blob

    # Audit log ALERT_EMAIL_SENT registrado SIN correo destinatario ni PII
    alert_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/global365/audit_logs/") and v.get("action") == "ALERT_EMAIL_SENT"
    ]
    assert len(alert_logs) == 1
    details = alert_logs[0]["details"]
    assert details["status"] == "SENT"
    assert details["confirmed_findings_count"] == 2
    assert details["perimeter_changes_count"] == 2
    assert details["max_severity"] == "CRITICAL"
    assert details["channel"] == "resend"
    assert "seguridad@global365.cl" not in json.dumps(alert_logs[0], default=str)


def test_scheduled_scans_sends_zero_emails_when_no_changes_or_only_pending(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "sched-key-quiet")
    monkeypatch.setenv("RESEND_API_KEY", "re_live_mock_key")
    monkeypatch.delenv("SENTINEL_WHATSAPP_ENDPOINT", raising=False)

    fake_db = FakeFirestore()
    fake_db.store["tenants/quiet_tenant"] = {
        "name": "Quiet Tenant",
        "status": "ACTIVE",
        "alert_email": "ciso@quiet.cl",
    }
    fake_db.store["tenants/quiet_tenant/domains/quiet_cl"] = {
        "domain_id": "quiet_cl",
        "fqdn": "quiet.cl",
        "verification_status": "VERIFIED",
        "status": "VERIFIED",
        "verification_method": "CONTRACT_SIGNED",
        "contract_ref": "CONTRATO-Q",
        "active_scan_enabled": True,
    }

    async def fake_passive(db, tenant_id: str, domain_id: str, actor: str = "system"):
        return {
            "diff_events": [
                {
                    "event_type": "NEW_HIGH_RISK_FINDING",
                    "severity": "HIGH",
                    "lifecycle_status": LIFECYCLE_PENDING,
                    "notifiable": False,
                }
            ]
        }

    async def fake_active(db, tenant_id: str, domain_id: str, actor: str = "system"):
        return {
            "diff_events": [
                {
                    "event_type": "NEW_HIGH_RISK_FINDING",
                    "severity": "CRITICAL",
                    "lifecycle_status": LIFECYCLE_PENDING,
                    "notifiable": False,
                }
            ],
            "findings": [
                {
                    "code": "CRITICAL_DB_PORT_EXPOSED",
                    "severity": "CRITICAL",
                    "lifecycle_status": LIFECYCLE_PENDING,
                }
            ],
        }

    mock_post = AsyncMock()
    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("routers.internal.run_passive_scan", side_effect=fake_passive), \
         patch("routers.internal.run_active_readonly_scan", side_effect=fake_active), \
         patch("services.notifier.httpx.AsyncClient.post", mock_post):
        resp = client.post(
            "/api/v1/internal/run-scheduled-scans",
            headers={"X-Internal-API-Key": "sched-key-quiet"},
        )

    assert resp.status_code == 200
    assert resp.json()["alerts_sent"] == 0
    mock_post.assert_not_awaited()
    alert_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/quiet_tenant/audit_logs/") and v.get("action") == "ALERT_EMAIL_SENT"
    ]
    assert alert_logs == []


def test_reverify_pending_sends_one_consolidated_resend_email_and_audits_without_pii(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "reverify-key-resend")
    monkeypatch.setenv("RESEND_API_KEY", "re_live_reverify")
    monkeypatch.setenv("PORTAL_BASE_URL", DEFAULT_PORTAL_BASE_URL)
    monkeypatch.delenv("SENTINEL_WHATSAPP_ENDPOINT", raising=False)

    fake_db = FakeFirestore()
    fake_db.store["tenants/pilot"] = {
        "name": "Pilot Org",
        "status": "ACTIVE",
        "ai_enabled": False,
        "alert_email": "ciso@pilot.example",
    }
    fake_db.store["tenants/pilot/domains/pilot_example"] = {
        "domain_id": "pilot_example",
        "fqdn": "pilot.example",
        "verification_status": "VERIFIED",
        "status": "VERIFIED",
        "verification_method": "CONTRACT_SIGNED",
        "contract_ref": "CONTRATO-2026-P",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/pilot/assets/api_pilot_example"] = {
        "subdomain": "api.pilot.example",
        "root_domain": "pilot.example",
        "ips": ["203.0.113.10"],
        "is_wildcard": False,
    }

    old_pending_ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    for port_num, sev in ((3306, "CRITICAL"), (22, "HIGH")):
        code = "CRITICAL_DB_PORT_EXPOSED" if port_num == 3306 else "SSH_PORT_EXPOSED"
        raw_finding = {
            "code": code,
            "severity": sev,
            "subdomain": "api.pilot.example",
            "evidence": {"ip": "203.0.113.10", "port": port_num},
        }
        fkey, canonical_asset, proof_key = build_finding_key_from_dict("pilot", raw_finding)
        fake_db.store[f"tenants/pilot/findings/{fkey}"] = {
            "finding_id": fkey,
            "finding_key": fkey,
            "domain_id": "pilot_example",
            "root_domain": "pilot.example",
            "subdomain": "api.pilot.example",
            "canonical_asset": canonical_asset,
            "proof_key": proof_key,
            "code": code,
            "severity": sev,
            "status": "OPEN",
            "lifecycle_status": LIFECYCLE_PENDING,
            "first_seen_at": old_pending_ts,
            "pending_since": old_pending_ts,
            "consecutive_clean_scans": 0,
            "evidence": {"ip": "203.0.113.10", "port": port_num},
        }

    recheck_ports = {
        "checked_ips": ["203.0.113.10"],
        "open_ports": [
            {"ip": "203.0.113.10", "port": 3306},
            {"ip": "203.0.113.10", "port": 22},
        ],
        "findings": [
            {
                "code": "CRITICAL_DB_PORT_EXPOSED",
                "severity": "CRITICAL",
                "subdomain": "api.pilot.example",
                "evidence": {"ip": "203.0.113.10", "port": 3306},
            },
            {
                "code": "SSH_PORT_EXPOSED",
                "severity": "HIGH",
                "subdomain": "api.pilot.example",
                "evidence": {"ip": "203.0.113.10", "port": 22},
            },
        ],
    }

    mock_resend_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"id": "re_rev_1"})
    )

    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("services.orchestrator.check_critical_ports_exposed", return_value=recheck_ports), \
         patch("services.notifier.httpx.AsyncClient.post", mock_resend_post):
        resp = client.post(
            "/api/v1/internal/reverify-pending",
            headers={"X-Internal-API-Key": "reverify-key-resend"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["confirmed"] == 2
    assert body["alerts_sent"] == 1

    # Solo 1 correo consolidado para ambos hallazgos confirmados
    mock_resend_post.assert_awaited_once()
    sent_json = mock_resend_post.call_args.kwargs["json"]
    assert sent_json["to"] == ["ciso@pilot.example"]
    assert sent_json["subject"] == "[SentinelRecon] Alerta de seguridad: 2 nuevos hallazgos CRITICAL"

    alert_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/pilot/audit_logs/") and v.get("action") == "ALERT_EMAIL_SENT"
    ]
    assert len(alert_logs) == 1
    assert alert_logs[0]["details"]["status"] == "SENT"
    assert alert_logs[0]["details"]["confirmed_findings_count"] == 2
    assert "ciso@pilot.example" not in json.dumps(alert_logs[0], default=str)


# =====================================================================
# 5. Script CLI scripts/send_test_alert.py y Audit Log en Frontend
# =====================================================================

def test_send_test_alert_cli_helper_works_with_to_and_tenant_id(monkeypatch):
    monkeypatch.setenv("RESEND_API_KEY", "re_cli_test_key")
    monkeypatch.setenv("PORTAL_BASE_URL", DEFAULT_PORTAL_BASE_URL)
    monkeypatch.delenv("SENTINEL_WHATSAPP_ENDPOINT", raising=False)

    fake_db = FakeFirestore()
    fake_db.store["tenants/global365"] = {
        "name": "Global365",
        "alert_email": "pablo@global365.cl",
    }
    fake_db.store["tenants/global365/domains/global365_cl"] = {
        "fqdn": "global365.cl",
    }

    mock_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"id": "re_cli_01"})
    )

    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        out = asyncio.run(
            run_test_alert(
                tenant_id="global365",
                severity="HIGH",
                findings_count=2,
                changes_count=1,
                db=fake_db,
            )
        )

    assert out["tenant_id"] == "global365"
    assert out["recipients_count"] == 1
    assert out["forbidden_domains_loaded"] == 1
    assert out["result"]["email_sent"] is True
    assert mock_post.call_args.kwargs["json"]["to"] == ["pablo@global365.cl"]
    assert "pablo@global365.cl" not in json.dumps(out)

    # Modo directo --to
    mock_post.reset_mock()
    with patch("services.notifier.httpx.AsyncClient.post", mock_post):
        out_direct = asyncio.run(
            run_test_alert(
                to_email="ciso@cliente.cl",
                severity="CRITICAL",
                findings_count=1,
                changes_count=1,
            )
        )
    assert out_direct["result"]["email_sent"] is True
    assert mock_post.call_args.kwargs["json"]["to"] == ["ciso@cliente.cl"]


def test_frontend_app_js_handles_alert_email_sent_audit_event():
    js_text = (ROOT_DIR / "frontend" / "js" / "app.js").read_text(encoding="utf-8")
    assert 'case "ALERT_EMAIL_SENT":' in js_text
    assert "Alerta diaria Cero Exposición" in js_text
