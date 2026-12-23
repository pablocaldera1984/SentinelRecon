# tests/test_phase_b_hysteresis_and_dedup.py
"""Suite 100% offline para Fase B:
- Deduplicación canónica SHA256(tenant_id|canonical_asset|check_id|proof_key)
- Máquina de estados con Histéresis 2-de-2 (PENDING_CONFIRMATION -> CONFIRMED / DISCARDED_TRANSIENT)
- Cierre automático (AUTO_RESOLVED tras 2 escaneos limpios consecutivos + reset al reaparecer)
- Endpoint interno /api/v1/internal/reverify-pending + alertas Cero Exposición + Cero IA
- Documentación operativa GCP (docs/infra_phase_b_scale.md)
"""
import asyncio
import hashlib
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from services.diff_engine import (
    LIFECYCLE_AUTO_RESOLVED,
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_DISCARDED_TRANSIENT,
    LIFECYCLE_PENDING,
    compute_finding_key,
    derive_proof_key,
    normalize_canonical_asset,
    reconcile_findings_lifecycle,
)
from services.orchestrator import reverify_pending_findings, run_active_readonly_scan

client = TestClient(api.app)


# =====================================================================
# Fake Firestore en memoria (100% offline)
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
    def __init__(self) -> None:
        self.store: Dict[str, Dict[str, Any]] = {}

    def collection(self, name: str) -> FakeCollectionRef:
        return FakeCollectionRef(self.store, name)


def _seed_verified_tenant(fake_db: FakeFirestore) -> None:
    fake_db.store["tenants/tenant_pilot"] = {
        "name": "Tenant Pilot",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
        "alert_email": "secops@pilot.example",
        "alert_phone": "+56912345678",
    }
    fake_db.store["tenants/tenant_pilot/domains/pilot_example"] = {
        "domain_id": "pilot_example",
        "fqdn": "pilot.example",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/tenant_pilot/assets/api_pilot_example"] = {
        "asset_id": "api_pilot_example",
        "domain_id": "pilot_example",
        "root_domain": "pilot.example",
        "subdomain": "api.pilot.example",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["203.0.113.10"],
    }


# =====================================================================
# 1. Deduplicación Canónica Determinista (SHA256) y Normalización
# =====================================================================

def test_canonical_finding_key_determinism_normalization_and_volatility_immunity():
    # Fórmula exacta SHA256(f"{tenant_id}|{canonical_asset}|{check_id}|{proof_key}")
    expected_hash = hashlib.sha256(
        b"tenant_a|api.ejemplo.cl|CRITICAL_DB_PORT_EXPOSED|tcp:203.0.113.10:3306"
    ).hexdigest()

    key_1 = compute_finding_key(
        tenant_id="Tenant_A",
        canonical_asset="API.EJEMPLO.CL.",
        check_id="critical_db_port_exposed",
        proof_key="TCP:203.0.113.10:3306",
    )
    key_2 = compute_finding_key(
        tenant_id="tenant_a",
        canonical_asset="  api.ejemplo.cl  ",
        check_id="CRITICAL_DB_PORT_EXPOSED",
        proof_key="tcp:203.0.113.10:3306",
    )
    assert key_1 == expected_hash
    assert key_2 == expected_hash

    # Normalización consistente de esquema y puertos
    assert normalize_canonical_asset("HTTPS://API.Ejemplo.CL.:443/login") == "https://api.ejemplo.cl"
    assert normalize_canonical_asset("https://api.ejemplo.cl") == "https://api.ejemplo.cl"
    assert normalize_canonical_asset("HTTP://API.Ejemplo.CL.:80/") == "http://api.ejemplo.cl"
    assert normalize_canonical_asset("https://API.Ejemplo.CL.:8443/admin") == "https://api.ejemplo.cl:8443"
    assert normalize_canonical_asset("API.Ejemplo.CL.") == "api.ejemplo.cl"

    # Aislamiento multi-tenant: distinto tenant_id produce distinta llave
    key_other_tenant = compute_finding_key(
        tenant_id="tenant_b",
        canonical_asset="api.ejemplo.cl",
        check_id="CRITICAL_DB_PORT_EXPOSED",
        proof_key="tcp:203.0.113.10:3306",
    )
    assert key_other_tenant != key_1

    # Inmunidad ante campos volátiles (days_remaining, timestamps) en proof_key
    p_day1 = derive_proof_key(
        "SSL_EXPIRING_CRITICAL",
        {"cert_type": "WILDCARD", "days_remaining": 14, "valid_until": "2027-01-06T00:00:00Z"},
    )
    p_day2 = derive_proof_key(
        "SSL_EXPIRING_CRITICAL",
        {"cert_type": "WILDCARD", "days_remaining": 13, "valid_until": "2027-01-06T00:00:00Z"},
    )
    assert p_day1 == p_day2 == "ssl=wildcard"

    # Reconciliación con hallazgo legacy (sin finding_key) NO duplica el documento
    legacy_doc = {
        "doc_id": "pilot_example__api_pilot_example__critical_db_port_exposed__203_0_113_10_3306",
        "finding_id": "pilot_example__api_pilot_example__critical_db_port_exposed__203_0_113_10_3306",
        "domain_id": "pilot_example",
        "subdomain": "API.PILOT.EXAMPLE.",
        "code": "CRITICAL_DB_PORT_EXPOSED",
        "severity": "CRITICAL",
        "status": "OPEN",
        "evidence": {"ip": "203.0.113.10", "port": 3306},
    }
    new_scan_batch = [
        {
            "domain_id": "pilot_example",
            "subdomain": "api.pilot.example",
            "code": "CRITICAL_DB_PORT_EXPOSED",
            "severity": "CRITICAL",
            "title": "MySQL expuesto",
            "evidence": {"ip": "203.0.113.10", "port": 3306},
        },
        # Duplicado en el mismo batch con mayúsculas y trailing dot
        {
            "domain_id": "pilot_example",
            "subdomain": "API.PILOT.EXAMPLE.",
            "code": "CRITICAL_DB_PORT_EXPOSED",
            "severity": "CRITICAL",
            "title": "MySQL expuesto",
            "evidence": {"ip": "203.0.113.10", "port": 3306},
        },
    ]
    rec = reconcile_findings_lifecycle(
        tenant_id="tenant_pilot",
        domain_id="pilot_example",
        existing_findings=[legacy_doc],
        current_findings=new_scan_batch,
    )
    assert len(rec["active_findings"]) == 1
    assert len(rec["upserts"]) == 1
    # Reutiliza el doc_id legacy evitando duplicados en Firestore
    assert rec["upserts"][0]["doc_id"] == legacy_doc["doc_id"]
    assert rec["upserts"][0]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert rec["upserts"][0]["consecutive_clean_scans"] == 0


# =====================================================================
# 2. Histéresis 2-de-2: PENDING_CONFIRMATION -> CONFIRMED (1 alerta Cero Exposición)
# =====================================================================

def test_hysteresis_2_of_2_suppresses_first_sighting_and_alerts_only_on_confirmation(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "phase-b-secret-key")
    monkeypatch.setenv("PORTAL_URL", "https://portal.global365.cl")
    monkeypatch.setenv("REVERIFY_WINDOW_SECONDS", "180")

    fake_db = FakeFirestore()
    _seed_verified_tenant(fake_db)

    t0 = datetime(2026, 12, 23, 18, 0, 0, tzinfo=timezone.utc)
    fake_active_suite = {
        "domain": "pilot.example",
        "email_dns": {},
        "rdap": {},
        "ports": {"checked_ips": ["203.0.113.10"], "open_ports": [{"ip": "203.0.113.10", "port": 3306}]},
        "ssl_by_subdomain": {},
        "http_headers_by_subdomain": {},
        "raw_findings": [
            {
                "code": "CRITICAL_DB_PORT_EXPOSED",
                "severity": "CRITICAL",
                "subdomain": "api.pilot.example",
                "evidence": {"ip": "203.0.113.10", "port": 3306, "service": "MySQL / MariaDB"},
            }
        ],
    }

    mock_webhook_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"status": "sent"})
    )

    # PASO 1: Escaneo programado (1er avistamiento CRITICAL) -> PENDING_CONFIRMATION y 0 alertas
    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("routers.internal.run_passive_scan", new_callable=AsyncMock, return_value={"diff_events": []}), \
         patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "api.pilot.example", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value=fake_active_suite), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai:
        sched_resp = client.post(
            "/api/v1/internal/run-scheduled-scans",
            headers={"X-Internal-API-Key": "phase-b-secret-key"},
        )

    assert sched_resp.status_code == 200
    assert sched_resp.json()["alerts_sent"] == 0
    mock_webhook_post.assert_not_awaited()
    mock_genai.assert_not_called()

    # Verificar estado almacenado en Firestore
    stored_findings = [
        (k, v) for k, v in fake_db.store.items()
        if k.startswith("tenants/tenant_pilot/findings/")
    ]
    assert len(stored_findings) == 1
    doc_path, pending_doc = stored_findings[0]
    assert pending_doc["lifecycle_status"] == LIFECYCLE_PENDING
    assert pending_doc["status"] == "OPEN"
    assert pending_doc["first_seen_at"]
    assert pending_doc["pending_since"]
    assert pending_doc["consecutive_clean_scans"] == 0
    # Sobrescribir pending_since a t0 para controlar ventana deterministamente
    fake_db.store[doc_path]["pending_since"] = t0.isoformat()

    # PASO 2: Re-verificación temprana (+60s < 180s) -> omitida sin enviar tráfico ni alertas
    with patch("services.orchestrator.check_critical_ports_exposed") as mock_ports_early, \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post):
        early_res = asyncio.run(
            reverify_pending_findings(
                db=fake_db,
                tenant_id="tenant_pilot",
                min_age_seconds=180,
                now_utc=t0 + timedelta(seconds=60),
            )
        )
    assert early_res["checked"] == 0
    assert early_res["skipped_too_recent"] == 1
    assert early_res["alerts_sent"] == 0
    mock_ports_early.assert_not_called()
    mock_webhook_post.assert_not_awaited()

    # PASO 3: 2da verificación tras 4 min vía endpoint interno /api/v1/internal/reverify-pending
    # Confirma que 3306 sigue abierto -> pasa a CONFIRMED, audita y dispara 1 alerta Cero Exposición
    recheck_ports_open = {
        "checked_ips": ["203.0.113.10"],
        "open_ports": [{"ip": "203.0.113.10", "port": 3306}],
        "findings": [
            {
                "code": "CRITICAL_DB_PORT_EXPOSED",
                "severity": "CRITICAL",
                "subdomain": "api.pilot.example",
                "evidence": {"ip": "203.0.113.10", "port": 3306, "service": "MySQL / MariaDB"},
            }
        ],
    }

    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("services.orchestrator.check_critical_ports_exposed", return_value=recheck_ports_open) as mock_ports_recheck, \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai_recheck:
        # Fijamos pending_since 4 minutos en el pasado para usar la ventana real de 180s sin force
        fake_db.store[doc_path]["pending_since"] = (
            datetime.now(timezone.utc) - timedelta(minutes=4)
        ).isoformat()

        reverify_resp = client.post(
            "/api/v1/internal/reverify-pending",
            headers={"X-Internal-API-Key": "phase-b-secret-key"},
        )

    assert reverify_resp.status_code == 200
    rev_body = reverify_resp.json()
    assert rev_body["checked"] == 1
    assert rev_body["confirmed"] == 1
    assert rev_body["discarded"] == 0
    assert rev_body["alerts_sent"] == 1
    mock_ports_recheck.assert_called_once()
    mock_genai_recheck.assert_not_called()

    # Estado actualizado en Firestore a CONFIRMED
    confirmed_doc = fake_db.store[doc_path]
    assert confirmed_doc["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert confirmed_doc["status"] == "OPEN"
    assert confirmed_doc["confirmed_at"]
    assert confirmed_doc["consecutive_clean_scans"] == 0
    assert confirmed_doc["confirmation_count"] == 2

    # Evento FINDING_CONFIRMED registrado en audit_logs
    audit_actions = [
        v["action"] for k, v in fake_db.store.items()
        if k.startswith("tenants/tenant_pilot/audit_logs/") and v["type"] == "PERIMETER_DIFF"
    ]
    assert "FINDING_CONFIRMED" in audit_actions

    # Verificar alerta Cero Exposición (1 sola llamada, sin fuga de IP, subdominio ni código técnico)
    mock_webhook_post.assert_awaited_once()
    sent_payload = mock_webhook_post.call_args.kwargs["json"]
    assert sent_payload["origen"] == "SENTINEL_EASM_ZERO_EXPOSURE"
    outbound_blob = json.dumps(
        {
            "mensaje": sent_payload["mensaje"],
            "asunto_email": sent_payload["asunto_email"],
            "html_email": sent_payload["html_email"],
        }
    )
    assert "CRITICAL" in outbound_blob
    assert "https://portal.global365.cl" in outbound_blob
    for forbidden in ("pilot.example", "api.pilot.example", "203.0.113.10", "CRITICAL_DB_PORT_EXPOSED"):
        assert forbidden not in outbound_blob


# =====================================================================
# 3. Histéresis 2-de-2: 2da Verificación Limpia -> Descarte Transitorio sin Alertar
# =====================================================================

def test_hysteresis_2_of_2_discards_transient_finding_when_recheck_is_clean():
    fake_db = FakeFirestore()
    _seed_verified_tenant(fake_db)

    t0 = datetime(2026, 12, 23, 19, 0, 0, tzinfo=timezone.utc)
    fkey = compute_finding_key(
        "tenant_pilot",
        "api.pilot.example",
        "POSSIBLE_DANGLING_IP_TAKEOVER",
        "tls=ajeno.com",
    )
    fake_db.store[f"tenants/tenant_pilot/findings/{fkey}"] = {
        "finding_id": fkey,
        "finding_key": fkey,
        "domain_id": "pilot_example",
        "root_domain": "pilot.example",
        "subdomain": "api.pilot.example",
        "canonical_asset": "api.pilot.example",
        "proof_key": "tls=ajeno.com",
        "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
        "severity": "HIGH",
        "status": "OPEN",
        "lifecycle_status": LIFECYCLE_PENDING,
        "first_seen_at": t0.isoformat(),
        "pending_since": t0.isoformat(),
        "consecutive_clean_scans": 0,
        "confirmation_count": 1,
    }

    mock_webhook_post = AsyncMock(
        return_value=httpx.Response(status_code=200, json={"status": "sent"})
    )

    with patch(
        "services.orchestrator.check_dangling_ip",
        return_value={"subdomain": "api.pilot.example", "alert": False, "findings": []},
    ) as mock_dangling, \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai:
        res = asyncio.run(
            reverify_pending_findings(
                db=fake_db,
                tenant_id="tenant_pilot",
                min_age_seconds=180,
                now_utc=t0 + timedelta(minutes=4),
            )
        )

    assert res["checked"] == 1
    assert res["confirmed"] == 0
    assert res["discarded"] == 1
    assert res["alerts_sent"] == 0
    mock_dangling.assert_called_once()
    mock_webhook_post.assert_not_awaited()
    mock_genai.assert_not_called()

    updated = fake_db.store[f"tenants/tenant_pilot/findings/{fkey}"]
    assert updated["lifecycle_status"] == LIFECYCLE_DISCARDED_TRANSIENT
    assert updated["status"] == "DISCARDED"
    assert updated["discarded_at"]


# =====================================================================
# 4. Auto-Resolución (2 escaneos limpios consecutivos + reset al reaparecer)
# =====================================================================

def test_auto_resolution_requires_two_consecutive_clean_scans_and_resets_on_reappearance():
    fake_db = FakeFirestore()
    _seed_verified_tenant(fake_db)

    t0 = datetime(2026, 12, 23, 20, 0, 0, tzinfo=timezone.utc)
    finding_payload = {
        "code": "SSH_PORT_EXPOSED",
        "severity": "HIGH",
        "subdomain": "api.pilot.example",
        "evidence": {"ip": "203.0.113.10", "port": 22, "service": "SSH"},
    }
    suite_with_ssh = {
        "domain": "pilot.example",
        "email_dns": {},
        "rdap": {},
        "ports": {"checked_ips": ["203.0.113.10"], "open_ports": [{"ip": "203.0.113.10", "port": 22}]},
        "ssl_by_subdomain": {},
        "http_headers_by_subdomain": {},
        "raw_findings": [finding_payload],
    }
    suite_clean = {
        "domain": "pilot.example",
        "email_dns": {},
        "rdap": {},
        "ports": {"checked_ips": ["203.0.113.10"], "open_ports": []},
        "ssl_by_subdomain": {},
        "http_headers_by_subdomain": {},
        "raw_findings": [],
    }

    def _run_scan(suite_res: Dict[str, Any], ts: datetime) -> Dict[str, Any]:
        with patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
             patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
             patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "api.pilot.example", "alert": False, "findings": []}), \
             patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value=suite_res), \
             patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
             patch("google.genai.Client") as mock_genai:
            res = asyncio.run(
                run_active_readonly_scan(
                    fake_db,
                    "tenant_pilot",
                    "pilot_example",
                    actor="scheduler",
                    now_utc=ts,
                )
            )
            mock_genai.assert_not_called()
            return res

    # Escaneo 1: detecta SSH -> PENDING_CONFIRMATION
    r1 = _run_scan(suite_with_ssh, t0)
    assert r1["pending_confirmation_count"] == 1
    fkey = r1["findings"][0]["finding_key"]
    doc_path = f"tenants/tenant_pilot/findings/{fkey}"
    assert fake_db.store[doc_path]["lifecycle_status"] == LIFECYCLE_PENDING

    # Escaneo 2: vuelve a detectar SSH -> promueve a CONFIRMED (consecutive_clean_scans == 0)
    r2 = _run_scan(suite_with_ssh, t0 + timedelta(minutes=5))
    assert r2["confirmed_count"] == 1
    assert fake_db.store[doc_path]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert fake_db.store[doc_path]["consecutive_clean_scans"] == 0

    # Escaneo 3 (1er escaneo limpio): sigue CONFIRMED / OPEN con consecutive_clean_scans == 1
    r3 = _run_scan(suite_clean, t0 + timedelta(hours=1))
    assert r3["auto_resolved_count"] == 0
    assert fake_db.store[doc_path]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert fake_db.store[doc_path]["status"] == "OPEN"
    assert fake_db.store[doc_path]["consecutive_clean_scans"] == 1

    # Escaneo 4 (reaparece SSH tras 1 escaneo limpio): resetea consecutive_clean_scans a 0 y no re-confirma
    r4 = _run_scan(suite_with_ssh, t0 + timedelta(hours=2))
    assert r4["confirmed_count"] == 0
    assert fake_db.store[doc_path]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert fake_db.store[doc_path]["status"] == "OPEN"
    assert fake_db.store[doc_path]["consecutive_clean_scans"] == 0

    # Escaneo 5 (1er limpio tras reaparición): consecutive_clean_scans == 1
    r5 = _run_scan(suite_clean, t0 + timedelta(hours=3))
    assert r5["auto_resolved_count"] == 0
    assert fake_db.store[doc_path]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert fake_db.store[doc_path]["consecutive_clean_scans"] == 1

    # Escaneo 6 (2do escaneo limpio consecutivo): AUTO_RESOLVED + status=RESOLVED + audit_log
    r6 = _run_scan(suite_clean, t0 + timedelta(hours=4))
    assert r6["auto_resolved_count"] == 1
    resolved_doc = fake_db.store[doc_path]
    assert resolved_doc["lifecycle_status"] == LIFECYCLE_AUTO_RESOLVED
    assert resolved_doc["status"] == "RESOLVED"
    assert resolved_doc["consecutive_clean_scans"] == 2
    assert resolved_doc["resolved_at"]

    auto_resolved_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/tenant_pilot/audit_logs/")
        and v["type"] == "PERIMETER_DIFF"
        and v["action"] == "FINDING_AUTO_RESOLVED"
    ]
    assert len(auto_resolved_logs) == 1
    assert auto_resolved_logs[0]["details"]["finding_key"] == fkey

    # Dashboard refleja AUTO_RESOLVED y 0 hallazgos OPEN
    claims = {
        "uid": "uid-pilot-1",
        "email": "secops@pilot.example",
        "tenant_id": "tenant_pilot",
        "tenant_role": "admin",
        "firebase": {"sign_in_second_factor": "totp"},
    }
    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=claims), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db):
        dash_sum = client.get("/api/v1/dashboard/summary", headers={"Authorization": "Bearer fake"}).json()
        assert dash_sum["open_findings_by_severity"]["HIGH"] == 0
        assert dash_sum["findings_by_lifecycle"]["AUTO_RESOLVED"] == 1

        dash_resolved = client.get(
            "/api/v1/dashboard/findings?lifecycle_status=AUTO_RESOLVED",
            headers={"Authorization": "Bearer fake"},
        ).json()
        assert dash_resolved["total"] == 1
        assert dash_resolved["findings"][0]["finding_key"] == fkey


# =====================================================================
# 5. Protección Endpoint Interno + Compuerta DNS TXT + Runbook GCP
# =====================================================================

def test_reverify_endpoint_auth_dns_gate_and_gcp_scale_docs(monkeypatch):
    monkeypatch.setenv("INTERNAL_API_KEY", "reverify-secret-999")

    # Sin clave -> 401; clave inválida -> 403
    assert client.post("/api/v1/internal/reverify-pending").status_code == 401
    assert (
        client.post(
            "/api/v1/internal/reverify-pending",
            headers={"X-Internal-API-Key": "invalid"},
        ).status_code
        == 403
    )

    # Dominio revocado a PENDING -> reverify omite con 0 tráfico (Invariante #3)
    fake_db = FakeFirestore()
    _seed_verified_tenant(fake_db)
    fake_db.store["tenants/tenant_pilot/domains/pilot_example"]["verification_status"] = "PENDING"
    fake_db.store["tenants/tenant_pilot/domains/pilot_example"]["active_scan_enabled"] = False
    fake_db.store["tenants/tenant_pilot/findings/f_pending"] = {
        "finding_id": "f_pending",
        "finding_key": "f_pending",
        "domain_id": "pilot_example",
        "root_domain": "pilot.example",
        "subdomain": "api.pilot.example",
        "code": "SSH_PORT_EXPOSED",
        "severity": "HIGH",
        "status": "OPEN",
        "lifecycle_status": LIFECYCLE_PENDING,
        "pending_since": "2026-12-23T00:00:00+00:00",
        "evidence": {"ip": "203.0.113.10", "port": 22},
    }

    with patch("routers.internal.get_firestore_client", return_value=fake_db), \
         patch("services.orchestrator.check_critical_ports_exposed") as mock_tcp:
        resp = client.post(
            "/api/v1/internal/reverify-pending?force=true",
            headers={"X-Internal-API-Key": "reverify-secret-999"},
        )
    assert resp.status_code == 200
    body = resp.json()
    assert body["checked"] == 0
    assert body["skipped_unverified_domain"] == 1
    mock_tcp.assert_not_called()

    # Verificar documentación operativa GCP Fase B
    doc_path = ROOT_DIR / "docs" / "infra_phase_b_scale.md"
    assert doc_path.exists(), "docs/infra_phase_b_scale.md debe existir"
    doc_text = doc_path.read_text(encoding="utf-8")
    for required_token in (
        "global365-35e00",
        "us-central1",
        "136.113.160.136",
        "--enable-dynamic-port-allocation",
        "--min-ports-per-vm=256",
        "--max-ports-per-vm=4096",
        "--enable-private-ip-google-access",
        "Cloud Run Jobs",
    ):
        assert required_token in doc_text
