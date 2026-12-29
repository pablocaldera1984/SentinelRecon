# tests/test_portal_ux_ctem_polish.py
"""Pruebas unitarias 100% offline para el pulido UX/UI, copy profesional y KPIs CTEM en /portal."""
import json
import re
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch

from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import api
from routers.dashboard import calculate_posture_score

client = TestClient(api.app)

PORTAL_UTILS_PATH = ROOT_DIR / "frontend" / "js" / "portal_utils.js"

VALID_TOTP_CLAIMS = {
    "uid": "uid-portal-ux-test",
    "email": "ciso@empresa.cl",
    "tenant_id": "tenant_ux_demo",
    "tenant_role": "admin",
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

    def collection(self, name: str) -> "FakeCollectionRef":
        return FakeCollectionRef(self._store, f"{self._path}/{name}")


class FakeCollectionRef:
    def __init__(self, store: Dict[str, Dict[str, Any]], prefix: str):
        self._store = store
        self._prefix = prefix

    def document(self, doc_id: Optional[str] = None) -> FakeDocumentRef:
        final_id = doc_id or uuid.uuid4().hex
        return FakeDocumentRef(self._store, f"{self._prefix}/{final_id}", final_id)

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
    return {"Authorization": "Bearer valid-totp-token"}


def _eval_portal_utils_js(script_body: str) -> Any:
    """Ejecuta código JS puro importando frontend/js/portal_utils.js vía Node offline."""
    module_url = PORTAL_UTILS_PATH.resolve().as_uri()
    wrapper = f'import * as U from "{module_url}";\n{script_body}'
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", wrapper],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )
    return json.loads(proc.stdout.strip())


# =====================================================================
# 1. Fórmula Suavizada de Puntaje de Postura (0–100 pts)
# =====================================================================

def test_smoothed_posture_score_formula_rewards_remediation_and_avoids_premature_zero():
    result = _eval_portal_utils_js(
        """
        const out = {
          clean: U.calculatePostureScore(0, 0, 0, 0),
          oneCrit: U.calculatePostureScore(1, 0, 0, 0),
          oneCritFourHigh: U.calculatePostureScore(1, 4, 0, 0),
          oneCritThreeHigh: U.calculatePostureScore(1, 3, 0, 0),
          oneCritTwoHigh: U.calculatePostureScore(1, 2, 0, 0),
          prodScenario: U.calculatePostureScore(1, 4, 10, 6),
          prodAfterFixCrit: U.calculatePostureScore(0, 4, 10, 6),
          prodAfterFixOneHigh: U.calculatePostureScore(1, 3, 10, 6),
          prodAfterFixOneMed: U.calculatePostureScore(1, 4, 9, 6),
          fourteenMixed: U.calculatePostureScore(1, 4, 3, 6),
          afterFixingCrit: U.calculatePostureScore(0, 4, 3, 6),
          afterFixingCritAndTwoHigh: U.calculatePostureScore(0, 2, 3, 6),
          massiveCompromise: U.calculatePostureScore(15, 20, 10, 10),
          gradeClean: U.getPostureGrade(100, 0).gradeLabel,
          gradeOneCrit: U.getPostureGrade(U.calculatePostureScore(1, 0, 0, 0), 1).gradeLabel,
        };
        console.log(JSON.stringify(out));
        """
    )

    assert result["clean"] == 100
    assert result["gradeClean"] == "Óptima"

    # Paridad exacta entre Python (routers/dashboard.py) y JavaScript (portal_utils.js)
    assert calculate_posture_score(0, 0, 0, 0) == result["clean"]
    assert calculate_posture_score(1, 4, 10, 6) == result["prodScenario"]
    assert calculate_posture_score(0, 4, 10, 6) == result["prodAfterFixCrit"]
    assert calculate_posture_score(15, 20, 10, 10) == result["massiveCompromise"]

    # 1 crítico no colapsa ni aparece como "Óptima"
    assert 60 <= result["oneCrit"] < 75
    assert result["gradeOneCrit"] == "Atención"

    # Escenario real reportado (1 CRITICAL, 4 HIGH, 10 MEDIUM, 6 LOW): rango realista 25–40 pts
    assert 25 <= result["prodScenario"] <= 40
    # Remediar incluso 1 solo hallazgo mueve el gauge visiblemente
    assert result["prodAfterFixCrit"] - result["prodScenario"] >= 10
    assert result["prodAfterFixOneHigh"] > result["prodScenario"]
    assert result["prodAfterFixOneMed"] > result["prodScenario"]

    # 1 crítico + 4 altos y 14 hallazgos mixtos nunca caen a 0
    assert result["oneCritFourHigh"] >= 40
    assert result["fourteenMixed"] >= 35
    assert result["afterFixingCrit"] - result["fourteenMixed"] >= 10
    assert result["afterFixingCritAndTwoHigh"] - result["afterFixingCrit"] >= 10
    assert result["oneCritThreeHigh"] - result["oneCritFourHigh"] >= 5
    assert result["oneCritTwoHigh"] > result["oneCritThreeHigh"]

    # Solo un compromiso masivo acerca el índice a 0
    assert result["massiveCompromise"] == 0


# =====================================================================
# 2. Ordenamiento Descendente por Riesgo CTEM + Filtros (Frontend JS)
# =====================================================================

def test_sort_findings_by_risk_and_filters_in_portal_utils():
    result = _eval_portal_utils_js(
        """
        const sample = [
          { id: "low1", ctem_priority: "P3", severity: "LOW", domain_id: "empresa_cl", root_domain: "empresa.cl", subdomain: "www.empresa.cl", lifecycle_status: "CONFIRMED" },
          { id: "med1", ctem_priority: "P2", severity: "MEDIUM", domain_id: "otra_cl", root_domain: "otra.cl", subdomain: "blog.otra.cl", lifecycle_status: "CONFIRMED" },
          { id: "high_p0", ctem_priority: "P0", severity: "HIGH", domain_id: "empresa_cl", root_domain: "empresa.cl", subdomain: "api.empresa.cl", lifecycle_status: "PENDING_CONFIRMATION" },
          { id: "crit_p0", ctem_priority: "P0", severity: "CRITICAL", domain_id: "empresa_cl", root_domain: "empresa.cl", subdomain: "db.empresa.cl", lifecycle_status: "CONFIRMED" },
          { id: "high_p1", ctem_priority: "P1", severity: "HIGH", domain_id: "otra_cl", root_domain: "otra.cl", subdomain: "admin.otra.cl", lifecycle_status: "CONFIRMED" },
          { id: "legacy_crit", severity: "CRITICAL", domain_id: "otra_cl", root_domain: "otra.cl", subdomain: "mail.otra.cl" },
        ];
        const sortedIds = U.sortFindingsByRisk(sample).map((f) => f.id);
        const byDomain = U.filterFindings(sample, { domain: "empresa.cl" }).map((f) => f.id);
        const byPriorityP0 = U.filterFindings(sample, { priority: "P0" }).map((f) => f.id);
        const byCombo = U.filterFindings(sample, { domain: "otra.cl", priority: "P1", severity: "HIGH" }).map((f) => f.id);
        console.log(JSON.stringify({ sortedIds, byDomain, byPriorityP0, byCombo }));
        """
    )

    # P0 CRITICAL primero, luego P0 HIGH, luego P1 HIGH, P2 MEDIUM y P3 LOW al final
    sorted_ids = result["sortedIds"]
    assert sorted_ids.index("crit_p0") < sorted_ids.index("high_p0")
    assert sorted_ids.index("legacy_crit") < sorted_ids.index("high_p0")
    assert sorted_ids.index("high_p0") < sorted_ids.index("high_p1")
    assert sorted_ids.index("high_p1") < sorted_ids.index("med1")
    assert sorted_ids.index("med1") < sorted_ids.index("low1")
    assert sorted_ids[-1] == "low1"

    assert set(result["byDomain"]) == {"low1", "high_p0", "crit_p0"}
    assert set(result["byPriorityP0"]) == {"crit_p0", "high_p0", "legacy_crit"}
    assert result["byCombo"] == ["high_p1"]


def test_audit_log_and_assets_domain_filters_in_portal_utils():
    result = _eval_portal_utils_js(
        """
        const assets = [
          { asset_id: "astralsalud_cl", root_domain: "astralsalud.cl", subdomain: "astralsalud.cl" },
          { asset_id: "www_astralsalud_cl", root_domain: "astralsalud.cl", subdomain: "www.astralsalud.cl" },
          { asset_id: "api_sub", subdomain: "api.astralsalud.cl" },
          { asset_id: "lookalike", root_domain: "miastralsalud.cl", subdomain: "www.miastralsalud.cl" },
          { asset_id: "other", root_domain: "otra.cl", subdomain: "app.otra.cl" },
        ];
        const logs = [
          { id: "l_root_fqdn", type: "PORTAL_ACTION", action: "DOMAIN_CREATED", details: { fqdn: "astralsalud.cl" } },
          { id: "l_sub_asset", type: "PERIMETER_DIFF", action: "NEW_SUBDOMAIN", details: { asset: "www.astralsalud.cl" } },
          { id: "l_target_url", type: "PERIMETER_DIFF", action: "FINDING_CONFIRMED", details: { target: "https://login.astralsalud.cl/signin" } },
          { id: "l_domain_field", type: "PERIMETER_DIFF", action: "PASSIVE_SCAN_COMPLETED", domain: "astralsalud.cl", details: {} },
          { id: "l_lookalike", type: "PERIMETER_DIFF", action: "NEW_SUBDOMAIN", details: { subdomain: "www.miastralsalud.cl" } },
          { id: "l_other", type: "PORTAL_ACTION", action: "DOMAIN_CREATED", details: { fqdn: "otra.cl" } },
          { id: "l_global", type: "PORTAL_ACTION", action: "USER_MFA_ENROLLED", details: {} },
        ];

        const out = {
          assetsAll: U.filterAssets(assets, { domain: "" }).map((a) => a.asset_id),
          assetsAstral: U.filterAssets(assets, { domain: "astralsalud.cl" }).map((a) => a.asset_id),
          logsAll: U.filterAuditLogs(logs, { domain: "", type: "" }).map((l) => l.id),
          logsAstralAllTypes: U.filterAuditLogs(logs, { domain: "astralsalud.cl", type: "" }).map((l) => l.id),
          logsAstralDiffOnly: U.filterAuditLogs(logs, { domain: "astralsalud.cl", type: "PERIMETER_DIFF" }).map((l) => l.id),
          logsAstralPortalOnly: U.filterAuditLogs(logs, { domain: "astralsalud.cl", type: "PORTAL_ACTION" }).map((l) => l.id),
          logsPortalAllDomains: U.filterAuditLogs(logs, { domain: "", type: "PORTAL_ACTION" }).map((l) => l.id),
        };
        console.log(JSON.stringify(out));
        """
    )

    assert len(result["assetsAll"]) == 5
    # Incluye raíz y subdominios *.astralsalud.cl, excluye miastralsalud.cl y otra.cl
    assert result["assetsAstral"] == ["astralsalud_cl", "www_astralsalud_cl", "api_sub"]

    # "Todos los dominios" mantiene eventos globales del portal
    assert "l_global" in result["logsAll"]
    assert "l_global" in result["logsPortalAllDomains"]

    # Al elegir astralsalud.cl incluye fqdn, asset, target URL y domain; excluye global, lookalike y otra.cl
    assert result["logsAstralAllTypes"] == [
        "l_root_fqdn",
        "l_sub_asset",
        "l_target_url",
        "l_domain_field",
    ]
    # Combinación Dominio + Tipo
    assert result["logsAstralDiffOnly"] == ["l_sub_asset", "l_target_url", "l_domain_field"]
    assert result["logsAstralPortalOnly"] == ["l_root_fqdn"]


# =====================================================================
# 3. Pluralización Natural y Helpers de Humanización (Frontend JS)
# =====================================================================

def test_pluralize_and_humanization_helpers_in_portal_utils():
    now_ms = int(datetime(2026, 12, 28, 22, 0, 0, tzinfo=timezone.utc).timestamp() * 1000)
    eighteen_hours_ago = (datetime(2026, 12, 28, 22, 0, 0, tzinfo=timezone.utc) - timedelta(hours=18)).isoformat()
    ten_mins_ago = (datetime(2026, 12, 28, 22, 0, 0, tzinfo=timezone.utc) - timedelta(minutes=10)).isoformat()

    result = _eval_portal_utils_js(
        f"""
        const out = {{
          zero: U.pluralize(0, "cambio", "cambios"),
          one: U.pluralize(1, "hallazgo detectado", "hallazgos detectados"),
          fourteen: U.pluralize(14, "hallazgo detectado", "hallazgos detectados"),
          adjCrit: U.humanizeSeverityAdjective("CRITICAL"),
          adjHigh: U.humanizeSeverityAdjective("HIGH"),
          originDiff: U.humanizeAuditOrigin(true),
          originPortal: U.humanizeAuditOrigin(false),
          catDomain: U.humanizeAuditCategory("DOMAIN"),
          catScan: U.humanizeAuditCategory("SCAN"),
          noScan: U.formatRelativeScanTime(null, {now_ms}),
          ago18h: U.formatRelativeScanTime("{eighteen_hours_ago}", {now_ms}),
          ago10m: U.formatRelativeScanTime("{ten_mins_ago}", {now_ms}),
          normMulti: U.normalizeHistoricalAuditText("Escaneo activo completado en empresa.cl: 14 hallazgo(s) detectado(s) en 4 activo(s)"),
          normSingle: U.normalizeHistoricalAuditText("1 hallazgo(s) detectado(s) y 1 cambio(s)"),
          normZero: U.normalizeHistoricalAuditText("0 cambio(s)"),
          normConfirmed: U.normalizeHistoricalAuditText("Evento FINDING_CONFIRMED registrado en api.empresa.cl"),
        }};
        console.log(JSON.stringify(out));
        """
    )

    assert result["zero"] == "0 cambios"
    assert result["one"] == "1 hallazgo detectado"
    assert result["fourteen"] == "14 hallazgos detectados"
    assert result["adjCrit"] == "crítico"
    assert result["adjHigh"] == "alto"
    assert result["originDiff"] == "Perímetro"
    assert result["originPortal"] == "Portal"
    assert result["catDomain"] == "Dominio"
    assert result["catScan"] == "Escaneo"
    assert result["noScan"] == "Sin escaneos"
    assert result["ago18h"] == "hace 18h"
    assert result["ago10m"] == "hace 10m"
    assert (
        result["normMulti"]
        == "Escaneo activo completado en empresa.cl: 14 hallazgos detectados en 4 activos"
    )
    assert result["normSingle"] == "1 hallazgo detectado y 1 cambio"
    assert result["normZero"] == "0 cambios"
    assert result["normConfirmed"] == "Hallazgo confirmado en api.empresa.cl"


# =====================================================================
# 4. Endpoints Backend: Ordenamiento CTEM, Filtros, Último Escaneo y Conteos
# =====================================================================

def test_backend_summary_domains_and_findings_expose_ctem_sorting_and_metadata():
    fake_db = FakeFirestore()
    ts_older = datetime(2026, 12, 27, 10, 0, 0, tzinfo=timezone.utc)
    ts_latest = datetime(2026, 12, 28, 18, 30, 0, tzinfo=timezone.utc)

    fake_db.store["tenants/tenant_ux_demo"] = {
        "name": "Empresa Demo",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
    }
    fake_db.store["tenants/tenant_ux_demo/domains/empresa_cl"] = {
        "domain_id": "empresa_cl",
        "fqdn": "empresa.cl",
        "status": "VERIFIED",
        "verification_status": "VERIFIED",
        "verification_method": "DNS_TXT",
        "active_scan_enabled": True,
        "last_passive_scan_at": ts_older,
        "last_active_scan_at": ts_latest,
    }
    fake_db.store["tenants/tenant_ux_demo/domains/nueva_cl"] = {
        "domain_id": "nueva_cl",
        "fqdn": "nueva.cl",
        "status": "PENDING",
        "verification_status": "PENDING",
        "active_scan_enabled": False,
        "last_passive_scan_at": ts_older,
    }
    # Hallazgos desordenados a propósito
    fake_db.store["tenants/tenant_ux_demo/findings/f_low"] = {
        "finding_id": "f_low",
        "domain_id": "empresa_cl",
        "root_domain": "empresa.cl",
        "subdomain": "www.empresa.cl",
        "code": "CAA_MISSING",
        "severity": "LOW",
        "ctem_priority": "P3",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }
    fake_db.store["tenants/tenant_ux_demo/findings/f_crit"] = {
        "finding_id": "f_crit",
        "domain_id": "empresa_cl",
        "root_domain": "empresa.cl",
        "subdomain": "db.empresa.cl",
        "code": "DATA_SERVICE_UNAUTH_EXPOSED",
        "severity": "CRITICAL",
        "ctem_priority": "P0",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }
    fake_db.store["tenants/tenant_ux_demo/findings/f_high_pending"] = {
        "finding_id": "f_high_pending",
        "domain_id": "nueva_cl",
        "root_domain": "nueva.cl",
        "subdomain": "nueva.cl",
        "code": "DMARC_MISSING",
        "severity": "HIGH",
        "ctem_priority": "P1",
        "status": "OPEN",
        "lifecycle_status": "PENDING_CONFIRMATION",
    }
    fake_db.store["tenants/tenant_ux_demo/findings/f_resolved"] = {
        "finding_id": "f_resolved",
        "domain_id": "empresa_cl",
        "root_domain": "empresa.cl",
        "subdomain": "old.empresa.cl",
        "code": "SPF_MISSING",
        "severity": "HIGH",
        "ctem_priority": "P1",
        "status": "RESOLVED",
        "lifecycle_status": "AUTO_RESOLVED",
    }
    # Otro tenant (no debe filtrarse ni sumarse)
    fake_db.store["tenants/otro_tenant/findings/f_other"] = {
        "finding_id": "f_other",
        "domain_id": "empresa_cl",
        "root_domain": "empresa.cl",
        "severity": "CRITICAL",
        "ctem_priority": "P0",
        "status": "OPEN",
        "lifecycle_status": "CONFIRMED",
    }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_CLAIMS), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db), \
         patch("routers.domains.get_firestore_client", return_value=fake_db):

        # 1. Summary: last_scan_at y open_findings_by_lifecycle
        sum_resp = client.get("/api/v1/dashboard/summary", headers=_auth_headers())
        assert sum_resp.status_code == 200
        summary = sum_resp.json()
        assert summary["last_scan_at"] == ts_latest.isoformat()
        assert summary["open_findings_by_lifecycle"] == {
            "CONFIRMED": 2,
            "PENDING_CONFIRMATION": 1,
        }

        # 2. Domains: last_scan_at y open_findings_count aislado por tenant (ignorando RESOLVED)
        dom_resp = client.get("/api/v1/domains", headers=_auth_headers())
        assert dom_resp.status_code == 200
        dom_by_id = {d["domain_id"]: d for d in dom_resp.json()["domains"]}
        assert dom_by_id["empresa_cl"]["last_scan_at"] == ts_latest.isoformat()
        assert dom_by_id["empresa_cl"]["open_findings_count"] == 2
        assert dom_by_id["nueva_cl"]["last_scan_at"] == ts_older.isoformat()
        assert dom_by_id["nueva_cl"]["open_findings_count"] == 1

        # 3. Findings ordenados de mayor a menor riesgo (P0/CRITICAL primero, P3/LOW último)
        f_resp = client.get("/api/v1/dashboard/findings?status=OPEN", headers=_auth_headers())
        assert f_resp.status_code == 200
        ordered_ids = [f["finding_id"] for f in f_resp.json()["findings"]]
        assert ordered_ids == ["f_crit", "f_high_pending", "f_low"]

        # 4. Filtros por domain_id y ctem_priority
        f_dom = client.get("/api/v1/dashboard/findings?status=OPEN&domain_id=nueva.cl", headers=_auth_headers())
        assert [f["finding_id"] for f in f_dom.json()["findings"]] == ["f_high_pending"]

        f_p0 = client.get("/api/v1/dashboard/findings?status=OPEN&ctem_priority=P0", headers=_auth_headers())
        assert [f["finding_id"] for f in f_p0.json()["findings"]] == ["f_crit"]

        # 5. Filtrado por dominio en /assets y /audit-logs (raíz + subdominios, sin eventos globales)
        fake_db.store["tenants/tenant_ux_demo/assets/www_empresa_cl"] = {
            "asset_id": "www_empresa_cl",
            "domain_id": "empresa_cl",
            "root_domain": "empresa.cl",
            "subdomain": "www.empresa.cl",
        }
        fake_db.store["tenants/tenant_ux_demo/assets/api_nueva_cl"] = {
            "asset_id": "api_nueva_cl",
            "domain_id": "nueva_cl",
            "root_domain": "nueva.cl",
            "subdomain": "api.nueva.cl",
        }
        fake_db.store["tenants/tenant_ux_demo/audit_logs/l_emp"] = {
            "type": "PERIMETER_DIFF",
            "action": "NEW_SUBDOMAIN",
            "details": {"asset": "www.empresa.cl"},
            "timestamp": ts_latest,
        }
        fake_db.store["tenants/tenant_ux_demo/audit_logs/l_global"] = {
            "type": "PORTAL_ACTION",
            "action": "SETTINGS_UPDATED",
            "details": {},
            "timestamp": ts_older,
        }

        a_dom = client.get("/api/v1/dashboard/assets?domain=empresa.cl", headers=_auth_headers())
        assert a_dom.status_code == 200
        assert [a["asset_id"] for a in a_dom.json()["assets"]] == ["www_empresa_cl"]

        l_dom = client.get("/api/v1/dashboard/audit-logs?domain=empresa.cl", headers=_auth_headers())
        assert l_dom.status_code == 200
        assert [l["log_id"] for l in l_dom.json()["audit_logs"]] == ["l_emp"]

        l_all = client.get("/api/v1/dashboard/audit-logs", headers=_auth_headers())
        assert l_all.status_code == 200
        assert set(l["log_id"] for l in l_all.json()["audit_logs"]) == {"l_emp", "l_global"}


def test_backend_legacy_fallbacks_derive_last_scan_from_audit_logs_and_confirm_legacy_findings():
    """Verifica fallbacks reales para documentos históricos sin last_scan_at, lifecycle_status ni ctem_priority."""
    fake_db = FakeFirestore()
    ts_audit_scan = datetime(2026, 12, 28, 3, 15, 0, tzinfo=timezone.utc)

    fake_db.store["tenants/tenant_ux_demo"] = {
        "name": "Tenant Legacy",
        "ai_enabled": False,
    }
    # Dominio sin last_active_scan_at ni last_passive_scan_at en su doc
    fake_db.store["tenants/tenant_ux_demo/domains/legacy_cl"] = {
        "domain_id": "legacy_cl",
        "fqdn": "legacy.cl",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    # Evento SCAN en audit_logs como única fuente del último escaneo
    fake_db.store["tenants/tenant_ux_demo/audit_logs/log_scan_1"] = {
        "type": "PERIMETER_DIFF",
        "action": "ACTIVE_READONLY_SCAN_COMPLETED",
        "actor": "cloud-scheduler",
        "details": {"domain_id": "legacy_cl", "fqdn": "legacy.cl", "findings_count": 21},
        "timestamp": ts_audit_scan,
    }
    # Sembrar escenario exacto 1 CRITICAL, 4 HIGH, 10 MEDIUM, 6 LOW sin lifecycle_status ni ctem_priority
    # Mezclando status="OPEN" y status="CONFIRMED"
    legacy_specs = (
        [("CRITICAL", "OPEN")] * 1
        + [("HIGH", "CONFIRMED")] * 4
        + [("MEDIUM", "OPEN")] * 10
        + [("LOW", "OPEN")] * 6
    )
    for idx, (sev, st) in enumerate(legacy_specs):
        fake_db.store[f"tenants/tenant_ux_demo/findings/legacy_{idx}"] = {
            "finding_id": f"legacy_{idx}",
            "domain_id": "legacy_cl",
            "root_domain": "legacy.cl",
            "subdomain": f"svc{idx}.legacy.cl",
            "code": f"LEGACY_CODE_{idx}",
            "severity": sev,
            "status": st,
        }

    with patch("core.firebase_client.init_firebase_app"), \
         patch("core.firebase_client.auth.verify_id_token", return_value=VALID_TOTP_CLAIMS), \
         patch("routers.dashboard.get_firestore_client", return_value=fake_db), \
         patch("routers.domains.get_firestore_client", return_value=fake_db):

        sum_resp = client.get("/api/v1/dashboard/summary", headers=_auth_headers())
        assert sum_resp.status_code == 200
        summary = sum_resp.json()
        assert summary["last_scan_at"] == ts_audit_scan.isoformat()
        assert summary["open_findings_by_lifecycle"] == {
            "CONFIRMED": 21,
            "PENDING_CONFIRMATION": 0,
        }
        assert 25 <= summary["posture_score"] <= 40

        dom_resp = client.get("/api/v1/domains", headers=_auth_headers())
        assert dom_resp.status_code == 200
        dom = dom_resp.json()["domains"][0]
        assert dom["last_scan_at"] == ts_audit_scan.isoformat()
        assert dom["open_findings_count"] == 21

        # Cada hallazgo legacy debe salir enriquecido con ctem_priority y lifecycle_status=CONFIRMED, y P0 primero
        f_resp = client.get("/api/v1/dashboard/findings", headers=_auth_headers())
        assert f_resp.status_code == 200
        findings = f_resp.json()["findings"]
        assert len(findings) == 21
        assert findings[0]["ctem_priority"] == "P0"
        assert findings[0]["severity"] == "CRITICAL"
        assert findings[0]["lifecycle_status"] == "CONFIRMED"
        assert findings[-1]["ctem_priority"] == "P3"
        assert findings[-1]["severity"] == "LOW"


# =====================================================================
# 5. Copy Profesional, Limpieza de Redundancias y Guardas de Seguridad en /portal
# =====================================================================

def test_portal_html_and_js_polish_copy_ctem_controls_and_security_guards():
    html_resp = client.get("/portal")
    app_resp = client.get("/portal/static/js/app.js")
    utils_resp = client.get("/portal/static/js/portal_utils.js")

    assert html_resp.status_code == 200
    assert app_resp.status_code == 200
    assert utils_resp.status_code == 200

    # Cabeceras anti-caché activas para evitar JS stale en producción tras deploy
    assert "no-cache" in html_resp.headers.get("cache-control", "")
    assert "no-store" in html_resp.headers.get("cache-control", "")
    assert "no-cache" in app_resp.headers.get("cache-control", "")
    assert "no-store" in app_resp.headers.get("cache-control", "")

    html = html_resp.text
    app_js = app_resp.text
    utils_js = utils_resp.text

    # 1. Sidebar limpio sin línea truncada y manteniendo 2FA + banner en Resumen
    assert "2FA TOTP Activo" in html
    assert "nav-ai-badge" not in html
    assert "Modo 100% Determinista / Cero IA" not in html
    assert "Motor 100% Determinista (Cero IA)" in html

    # 2. Botón Refrescar único en header; sin botones duplicados internos
    assert 'id="btn-header-refresh"' in html
    for removed_id in (
        "btn-refresh-summary",
        "btn-refresh-domains",
        "btn-refresh-findings",
        "btn-refresh-audit",
    ):
        assert removed_id not in html
        assert removed_id not in app_js
    assert "Sincronizar KPIs" not in html

    # 3. Cero pluralización robótica "(s)" en textos de UI de los JS del portal
    assert re.search(r"[aeiouáéíóú]\(s\)", app_js, re.IGNORECASE) is None
    assert re.search(r"[aeiouáéíóú]\(s\)", utils_js, re.IGNORECASE) is None
    assert "pluralize(" in app_js

    # 4. Copy actualizado en Dominios y Audit Log sin códigos técnicos crudos en subtítulo
    assert (
        "Ingresa tu dominio (ej. empresa.cl). El escaneo pasivo es inmediato; el activo se habilita tras verificación."
        in html
    )
    assert "Cambios de infraestructura (Perímetro) y acciones operativas (Portal)." in html
    assert "Cambios de infraestructura (<code" not in html

    # 5. Humanización de FINDING_CONFIRMED y chips Perímetro / Portal
    assert 'case "FINDING_CONFIRMED":' in app_js
    assert "Hallazgo ${sevAdj} confirmado en" in app_js
    assert "Evento ${action} registrado" not in app_js
    assert "humanizeAuditOrigin" in app_js

    # 6. Controles y KPIs CTEM visibles (incluyendo selector de dominio en Audit Log y cache-busting)
    assert 'id="filter-finding-domain"' in html
    assert 'id="filter-finding-priority"' in html
    assert 'id="filter-audit-domain"' in html
    assert 'id="summary-last-scan"' in html
    assert 'id="kpi-lifecycle-confirmed"' in html
    assert 'id="kpi-lifecycle-pending"' in html
    assert "/portal/static/js/app.js?v=20261228b" in html
    assert "populateDomainFilters" in app_js
    assert "filterAssets" in app_js
    assert "filterAuditLogs" in app_js
    assert "No hay hallazgos para" in app_js
    assert "No hay activos para" in app_js
    assert "No hay eventos para" in app_js
    assert "En verificación (1/2)" in app_js
    assert "Confirmado" in app_js
    assert "Último escaneo:" in app_js
    assert "sortFindingsByRisk" in app_js
    assert "calculatePostureScore" in app_js
    assert "normalizeHistoricalAuditText" in app_js

    # 7. Invariantes de seguridad frontend intactos
    assert "escapeHtml" in app_js
    assert "localStorage" not in app_js
    assert "localStorage" not in utils_js
