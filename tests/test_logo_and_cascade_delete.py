# tests/test_logo_and_cascade_delete.py
"""Pruebas unitarias 100% offline para LogoSentinelRecon.jpeg, limpieza del sidebar
y borrado en cascada por batch de dominios + CLI de limpieza de huérfanos.
"""
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from scripts.cleanup_orphaned_domain_data import run_cli as run_cleanup_cli

client = TestClient(api.app)

VALID_TOTP_CLAIMS = {
    "uid": "uid-cascade-test",
    "email": "admin@global365.cl",
    "tenant_id": "global365",
    "tenant_role": "admin",
    "firebase": {"sign_in_second_factor": "totp"},
}


# =====================================================================
# Fake Firestore con soporte completo de WriteBatch (.batch() / .commit())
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


class FakeWriteBatch:
    def __init__(self, db: "BatchFakeFirestore"):
        self._db = db
        self._ops: List[FakeDocumentRef] = []

    def delete(self, ref: FakeDocumentRef) -> None:
        self._ops.append(ref)

    def commit(self) -> None:
        for ref in self._ops:
            ref.delete()
        self._db.batch_commits += 1
        self._ops.clear()


class BatchFakeFirestore:
    def __init__(self):
        self.store: Dict[str, Dict[str, Any]] = {}
        self.batch_commits = 0

    def collection(self, name: str) -> FakeCollectionRef:
        return FakeCollectionRef(self.store, name)

    def batch(self) -> FakeWriteBatch:
        return FakeWriteBatch(self)


def _auth_headers() -> Dict[str, str]:
    return {"Authorization": "Bearer valid-totp-token"}


# =====================================================================
# 1. Borrado en Cascada en DELETE /api/v1/domains/{domain_id}
# =====================================================================

def test_delete_domain_cascades_assets_and_findings_in_batch_preserves_audit_logs_and_updates_summary():
    fake_db = BatchFakeFirestore()
    fake_db.store["tenants/global365"] = {
        "name": "Global365",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
    }
    # Dominio a eliminar (astralsalud.cl) + dominio hermano (global365.cl) + lookalike (miastralsalud.cl)
    fake_db.store["tenants/global365/domains/astralsalud_cl"] = {
        "domain_id": "astralsalud_cl",
        "fqdn": "astralsalud.cl",
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/global365/domains/global365_cl"] = {
        "domain_id": "global365_cl",
        "fqdn": "global365.cl",
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }

    # Activos de astralsalud.cl (raíz y subdominios, con distintos formatos de campo)
    fake_db.store["tenants/global365/assets/astralsalud_cl"] = {
        "asset_id": "astralsalud_cl",
        "domain_id": "astralsalud_cl",
        "root_domain": "astralsalud.cl",
        "subdomain": "astralsalud.cl",
        "is_wildcard": False,
    }
    fake_db.store["tenants/global365/assets/www_astralsalud_cl"] = {
        "asset_id": "www_astralsalud_cl",
        "subdomain": "www.astralsalud.cl",
        "is_wildcard": False,
    }
    fake_db.store["tenants/global365/assets/portal_dev_astralsalud_cl"] = {
        "asset_id": "portal_dev_astralsalud_cl",
        "asset": "portal.dev.astralsalud.cl",
        "is_wildcard": True,
    }
    # Activos que NO deben borrarse (global365.cl, lookalike miastralsalud.cl y otro tenant)
    fake_db.store["tenants/global365/assets/api_global365_cl"] = {
        "asset_id": "api_global365_cl",
        "domain_id": "global365_cl",
        "root_domain": "global365.cl",
        "subdomain": "api.global365.cl",
        "is_wildcard": False,
    }
    fake_db.store["tenants/global365/assets/www_miastralsalud_cl"] = {
        "asset_id": "www_miastralsalud_cl",
        "root_domain": "miastralsalud.cl",
        "subdomain": "www.miastralsalud.cl",
        "is_wildcard": False,
    }
    fake_db.store["tenants/otro_tenant/assets/www_astralsalud_cl"] = {
        "asset_id": "www_astralsalud_cl",
        "root_domain": "astralsalud.cl",
        "subdomain": "www.astralsalud.cl",
    }

    # Hallazgos de astralsalud.cl (CRITICAL + HIGH) + hallazgo LOW de global365.cl
    fake_db.store["tenants/global365/findings/f_astral_crit"] = {
        "finding_id": "f_astral_crit",
        "domain_id": "astralsalud_cl",
        "root_domain": "astralsalud.cl",
        "subdomain": "astralsalud.cl",
        "severity": "CRITICAL",
        "ctem_priority": "P0",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }
    fake_db.store["tenants/global365/findings/f_astral_sub_high"] = {
        "finding_id": "f_astral_sub_high",
        "subdomain": "www.astralsalud.cl",
        "severity": "HIGH",
        "ctem_priority": "P1",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }
    fake_db.store["tenants/global365/findings/f_g365_low"] = {
        "finding_id": "f_g365_low",
        "domain_id": "global365_cl",
        "root_domain": "global365.cl",
        "subdomain": "api.global365.cl",
        "severity": "LOW",
        "ctem_priority": "P3",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }
    fake_db.store["tenants/otro_tenant/findings/f_other_astral"] = {
        "finding_id": "f_other_astral",
        "root_domain": "astralsalud.cl",
        "severity": "CRITICAL",
        "status": "OPEN",
    }

    # Audit log histórico que debe permanecer intacto (inmutable)
    fake_db.store["tenants/global365/audit_logs/hist_scan_1"] = {
        "type": "PERIMETER_DIFF",
        "action": "ACTIVE_READONLY_SCAN_COMPLETED",
        "actor": "admin@global365.cl",
        "details": {"domain_id": "astralsalud_cl", "fqdn": "astralsalud.cl", "findings_count": 2},
        "timestamp": "2026-12-28T10:00:00+00:00",
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_CLAIMS), \
         patch("routers.domains.get_firestore_client", return_value=fake_db), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db):

        before_summary = client.get("/api/v1/dashboard/summary", headers=_auth_headers()).json()
        assert before_summary["open_findings_by_severity"]["CRITICAL"] == 1
        assert before_summary["open_findings_by_severity"]["HIGH"] == 1
        assert before_summary["assets"]["total"] == 5

        del_resp = client.delete("/api/v1/domains/astralsalud_cl", headers=_auth_headers())
        assert del_resp.status_code == 200
        del_body = del_resp.json()
        assert del_body["status"] == "deleted"
        assert del_body["domain_id"] == "astralsalud_cl"
        assert del_body["deleted_assets_count"] == 3
        assert del_body["deleted_findings_count"] == 2
        assert fake_db.batch_commits >= 1

        # Verificar que /summary, /findings y /assets reflejan inmediatamente la limpieza
        after_summary = client.get("/api/v1/dashboard/summary", headers=_auth_headers()).json()
        assert after_summary["domains"]["total"] == 1
        assert after_summary["assets"]["total"] == 2  # api.global365.cl + www.miastralsalud.cl
        assert after_summary["open_findings_by_severity"] == {
            "CRITICAL": 0,
            "HIGH": 0,
            "MEDIUM": 0,
            "LOW": 1,
        }
        assert after_summary["posture_score"] > before_summary["posture_score"]

        after_findings = client.get("/api/v1/dashboard/findings", headers=_auth_headers()).json()
        assert [f["finding_id"] for f in after_findings["findings"]] == ["f_g365_low"]

        after_assets = client.get("/api/v1/dashboard/assets", headers=_auth_headers()).json()
        assert {a["asset_id"] for a in after_assets["assets"]} == {
            "api_global365_cl",
            "www_miastralsalud_cl",
        }

    # Aislamiento multi-tenant y preservación total de audit_logs
    assert "tenants/otro_tenant/assets/www_astralsalud_cl" in fake_db.store
    assert "tenants/otro_tenant/findings/f_other_astral" in fake_db.store
    assert "tenants/global365/audit_logs/hist_scan_1" in fake_db.store

    del_logs = [
        v for k, v in fake_db.store.items()
        if k.startswith("tenants/global365/audit_logs/")
        and v.get("action") == "DOMAIN_DELETED"
    ]
    assert len(del_logs) == 1
    assert del_logs[0]["details"]["deleted_assets_count"] == 3
    assert del_logs[0]["details"]["deleted_findings_count"] == 2


# =====================================================================
# 2. CLI scripts/cleanup_orphaned_domain_data.py (--dry-run, --domain y auto)
# =====================================================================

def test_cleanup_orphaned_domain_data_cli_target_domain_auto_orphans_and_dry_run():
    fake_db = BatchFakeFirestore()
    fake_db.store["tenants/global365/domains/global365_cl"] = {
        "domain_id": "global365_cl",
        "fqdn": "global365.cl",
    }
    # Datos vigentes de global365.cl
    fake_db.store["tenants/global365/assets/app_global365_cl"] = {
        "root_domain": "global365.cl",
        "subdomain": "app.global365.cl",
    }
    fake_db.store["tenants/global365/findings/f_g365"] = {
        "root_domain": "global365.cl",
        "subdomain": "app.global365.cl",
    }
    # Datos huérfanos de astralsalud.cl y de otro dominio ya eliminado (viejo.cl)
    fake_db.store["tenants/global365/assets/www_astralsalud_cl"] = {
        "root_domain": "astralsalud.cl",
        "subdomain": "www.astralsalud.cl",
    }
    fake_db.store["tenants/global365/findings/f_astral"] = {
        "subdomain": "login.astralsalud.cl",
    }
    fake_db.store["tenants/global365/assets/old_viejo_cl"] = {
        "root_domain": "viejo.cl",
        "subdomain": "old.viejo.cl",
    }
    fake_db.store["tenants/global365/audit_logs/keep_me"] = {
        "type": "PORTAL_ACTION",
        "action": "DOMAIN_DELETED",
        "details": {"fqdn": "astralsalud.cl"},
    }

    # 1. --dry-run con --domain astralsalud.cl: reporta conteos pero NO borra nada
    dry_res = run_cleanup_cli(
        ["--tenant-id", "global365", "--domain", "astralsalud.cl", "--dry-run"],
        db=fake_db,
    )
    assert dry_res["dry_run"] is True
    assert dry_res["mode"] == "TARGET_DOMAIN"
    assert dry_res["deleted_assets_count"] == 1
    assert dry_res["deleted_findings_count"] == 1
    assert dry_res["audit_logs_touched"] is False
    assert "tenants/global365/assets/www_astralsalud_cl" in fake_db.store
    assert "tenants/global365/findings/f_astral" in fake_db.store

    # 2. Purga real con --domain astralsalud.cl: borra solo astralsalud.cl
    purge_target = run_cleanup_cli(
        ["--tenant-id", "global365", "--domain", "astralsalud.cl"],
        db=fake_db,
    )
    assert purge_target["dry_run"] is False
    assert purge_target["deleted_assets_count"] == 1
    assert purge_target["deleted_findings_count"] == 1
    assert "tenants/global365/assets/www_astralsalud_cl" not in fake_db.store
    assert "tenants/global365/findings/f_astral" not in fake_db.store
    assert "tenants/global365/assets/old_viejo_cl" in fake_db.store

    # 3. Modo automático sin --domain: detecta y purga old.viejo.cl, preserva global365.cl y audit_logs
    auto_res = run_cleanup_cli(["--tenant-id", "global365"], db=fake_db)
    assert auto_res["mode"] == "AUTO_ORPHANS"
    assert auto_res["deleted_assets_count"] == 1
    assert auto_res["deleted_findings_count"] == 0
    assert "tenants/global365/assets/old_viejo_cl" not in fake_db.store
    assert "tenants/global365/assets/app_global365_cl" in fake_db.store
    assert "tenants/global365/findings/f_g365" in fake_db.store
    assert "tenants/global365/audit_logs/keep_me" in fake_db.store


# =====================================================================
# 3. Logo Oficial, Favicon, Sidebar Limpio y Cache-Busting
# =====================================================================

def test_logo_asset_endpoint_sidebar_cleanup_and_cache_busting():
    # El archivo debe estar en frontend/assets/ y no suelto en la raíz
    assert not (ROOT_DIR / "LogoSentinelRecon.jpeg").exists()
    assert (ROOT_DIR / "frontend" / "assets" / "LogoSentinelRecon.jpeg").is_file()

    logo_resp = client.get("/portal/static/assets/LogoSentinelRecon.jpeg")
    assert logo_resp.status_code == 200
    assert "image/jpeg" in logo_resp.headers.get("content-type", "")
    assert "no-cache" in logo_resp.headers.get("cache-control", "")
    assert len(logo_resp.content) > 1024

    html_resp = client.get("/portal")
    app_resp = client.get("/portal/static/js/app.js")
    assert html_resp.status_code == 200
    assert app_resp.status_code == 200

    html = html_resp.text
    app_js = app_resp.text

    # Favicon + logo en sidebar (w-11 h-11 con scale-125 + mix-blend-lighten) y en login/2FA (w-16 h-16)
    assert '<link rel="icon" type="image/jpeg" href="/portal/static/assets/LogoSentinelRecon.jpeg?v=20261229b"' in html
    assert 'class="w-11 h-11 overflow-hidden shrink-0 flex items-center justify-center"' in html
    assert 'src="/portal/static/assets/LogoSentinelRecon.jpeg?v=20261229b" alt="SentinelRecon" class="w-full h-full scale-125 object-contain mix-blend-lighten"' in html
    assert 'class="text-lg font-semibold tracking-tight leading-none text-white truncate">SentinelRecon</span>' in html
    assert 'src="/portal/static/assets/LogoSentinelRecon.jpeg?v=20261229b" alt="SentinelRecon" class="w-16 h-16 object-contain mix-blend-lighten mx-auto' in html
    assert "/portal/static/js/app.js?v=20261229b" in html

    # Subtítulo dinámico del tenant en sidebar eliminado sin referencias rotas
    assert "nav-tenant-id" not in html
    assert "nav-tenant-id" not in app_js

    # Invariantes de seguridad intactos
    assert "escapeHtml" in app_js
    assert "localStorage" not in app_js
