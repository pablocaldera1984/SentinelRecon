# tests/test_phase_f_ctem_prioritization.py
"""Suite 100% offline para Fase F: Priorización Determinista CTEM (CISA KEV + FIRST EPSS v5 + SSVC Deployer).

Cubre:
- Carga y sincronización offline de CISA KEV (JSON) y FIRST EPSS v5 (.csv.gz en streaming) + caché/fallback
- Capa 1: Reglas duras automáticas a P0 (Shadow AI, Data sin auth, /.env, /.git/HEAD, Actuator, Takeover, SRI muerto, CVE en KEV)
- Capa 2: Árbol de decisión SSVC Deployer (P0..P3), umbral exacto EPSS 0.10 vs 0.099, exposure y criticality
- Guardarraíl anti-score-laundering (nunca EPSS x CVSS) + ssvc_vector y priority_reason reproducibles + Cero IA
- Integración con diff_engine.py (histéresis 2-de-2 en P0/P1) y compliance_profile
"""
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.ctem_prioritizer import (
    LAYER1_HARD_P0_CODES,
    evaluate_ssvc_deployer_tree,
    prioritize_finding,
)
from modules.threat_intel_feeds import (
    ThreatIntelFeedManager,
    ThreatIntelIndex,
    build_epss_csv_gz_bytes,
    parse_epss_csv_stream,
)
from services.deterministic_engine import build_deterministic_finding
from services.diff_engine import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_PENDING,
    compute_perimeter_diff,
    reconcile_findings_lifecycle,
)

# =====================================================================
# Snapshots Offline de CISA KEV y FIRST EPSS v5
# =====================================================================

KEV_SNAPSHOT = {
    "catalogVersion": "2026.12.23",
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-37032",
            "vendorProject": "Ollama",
            "product": "Ollama",
            "vulnerabilityName": "Ollama Path Traversal Vulnerability",
            "dateAdded": "2024-07-01",
            "dueDate": "2024-07-22",
            "knownRansomwareCampaignUse": "Unknown",
        },
        {
            "cveID": "CVE-2023-22515",
            "vendorProject": "Atlassian",
            "product": "Confluence Data Center",
            "vulnerabilityName": "Broken Access Control",
            "dateAdded": "2023-10-05",
            "dueDate": "2023-10-26",
            "knownRansomwareCampaignUse": "Known",
        },
    ],
}

EPSS_ROWS = [
    ("CVE-2024-37032", 0.87250, 0.99410),
    ("CVE-2025-10001", 0.10000, 0.92500),  # Umbral exacto >= 0.10 -> POC
    ("CVE-2025-10002", 0.09900, 0.91900),  # Justo debajo de 0.10 -> NONE
    ("CVE-2025-10003", 0.42000, 0.97100),  # EPSS alto sin estar en KEV -> POC
    ("CVE-2025-10004", 0.02500, 0.65000),  # EPSS bajo -> NONE
]


def _build_offline_ti_index() -> ThreatIntelIndex:
    gz_bytes = build_epss_csv_gz_bytes(EPSS_ROWS)
    return ThreatIntelIndex.from_snapshots(kev_json=KEV_SNAPSHOT, epss_csv_gz=gz_bytes)


# =====================================================================
# 1. Feeds Gratuitos Offline: CISA KEV + FIRST EPSS v5 (.csv.gz streaming) + Caché/Fallback
# =====================================================================

def test_kev_and_epss_v5_streaming_lookup_cache_and_safe_fallback(tmp_path):
    gz_bytes = build_epss_csv_gz_bytes(EPSS_ROWS)

    # Descompresión streaming fragmentada en trozos de 17 bytes para validar el buffer por líneas
    chunked = [gz_bytes[i : i + 17] for i in range(0, len(gz_bytes), 17)]
    stream_scores = parse_epss_csv_stream(chunked)
    assert len(stream_scores) == len(EPSS_ROWS)
    assert stream_scores["CVE-2025-10001"] == (0.1, 0.925)
    assert stream_scores["CVE-2025-10002"] == (0.099, 0.919)

    cache_file = tmp_path / "threat_intel_cache.json"

    def handler_ok(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        assert req.read() in (b"", None)
        if "known_exploited_vulnerabilities" in str(req.url):
            return httpx.Response(200, json=KEV_SNAPSHOT)
        return httpx.Response(200, content=gz_bytes, headers={"Content-Type": "application/gzip"})

    mgr = ThreatIntelFeedManager(cache_path=cache_file)
    sync1 = mgr.sync_feeds(transport=httpx.MockTransport(handler_ok))
    assert sync1["any_updated"] is True
    assert sync1["kev_count"] == 2
    assert sync1["epss_count"] == 5
    assert cache_file.is_file()

    # Nueva instancia carga desde caché local sin tocar red
    mgr_cached = ThreatIntelFeedManager(cache_path=cache_file)
    assert mgr_cached.load_cache() is True
    assert mgr_cached.index.is_in_kev("cve-2024-37032") is True
    assert mgr_cached.index.is_in_kev("CVE-9999-0000") is False
    assert mgr_cached.index.get_epss("CVE-2025-10001") == (0.1, 0.925)

    # Fallback seguro: si ambos endpoints fallan en la siguiente sincronización, se conserva caché vigente
    def handler_fail(req: httpx.Request) -> httpx.Response:
        if "known_exploited_vulnerabilities" in str(req.url):
            return httpx.Response(503, text="Upstream Unavailable")
        raise httpx.ConnectTimeout("simulated timeout")

    sync_fallback = mgr_cached.sync_feeds(transport=httpx.MockTransport(handler_fail))
    assert sync_fallback["any_updated"] is False
    assert sync_fallback["kev_status"] == "FALLBACK_HTTP_503"
    assert sync_fallback["epss_status"] == "FALLBACK_CACHE"
    assert mgr_cached.index.is_in_kev("CVE-2024-37032") is True
    assert mgr_cached.index.get_epss("CVE-2025-10003") == (0.42, 0.971)


# =====================================================================
# 2. Capa 1: Reglas Duras -> P0 (Acción Inmediata)
# =====================================================================

@pytest.mark.parametrize("hard_code", sorted(LAYER1_HARD_P0_CODES.keys()))
def test_layer1_hard_rules_promote_all_critical_exposures_to_p0(hard_code):
    ti_index = _build_offline_ti_index()
    res = prioritize_finding(
        {"code": hard_code, "subdomain": "api.example.com", "evidence": {}},
        asset_context={"criticality": "LOW", "waf_cdn_detected": True},
        threat_intel_index=ti_index,
    )
    assert res["ctem_priority"] == "P0"
    assert res["ssvc_decision"] == "IMMEDIATE"
    assert res["priority_layer"] == "LAYER_1_HARD_RULE"
    assert "Capa 1" in res["priority_reason"]
    assert set(res["ssvc_vector"].keys()) == {
        "exploitation",
        "system_exposure",
        "automatable",
        "asset_criticality",
    }


def test_layer1_cve_in_cisa_kev_on_exposed_asset_promotes_to_p0():
    ti_index = _build_offline_ti_index()

    # CVE en CISA KEV sobre activo expuesto (OPEN o CONTROLLED) -> Capa 1 P0
    res_open = prioritize_finding(
        {"code": "PERIMETER_CVE_EXPOSURE", "cve": "CVE-2023-22515", "subdomain": "wiki.example.com"},
        asset_context={"criticality": "LOW"},
        threat_intel_index=ti_index,
    )
    assert res_open["ctem_priority"] == "P0"
    assert res_open["priority_layer"] == "LAYER_1_HARD_RULE"
    assert res_open["ssvc_vector"]["exploitation"] == "ACTIVE"
    assert "CVE-2023-22515" in res_open["priority_reason"]
    assert "CISA KEV" in res_open["priority_reason"]

    # Mismo CVE en superficie interna/mínima (SMALL) -> pasa a Capa 2 SSVC (ACTIVE + SMALL -> P2)
    res_small = prioritize_finding(
        {"code": "PERIMETER_CVE_EXPOSURE", "cve": "CVE-2023-22515", "subdomain": "int.example.local"},
        asset_context={"internet_exposed": False, "criticality": "MEDIUM"},
        threat_intel_index=ti_index,
    )
    assert res_small["priority_layer"] == "LAYER_2_SSVC_TREE"
    assert res_small["ssvc_vector"]["system_exposure"] == "SMALL"
    assert res_small["ctem_priority"] == "P2"


# =====================================================================
# 3. Capa 2: Árbol de Decisión SSVC Deployer (P0..P3 y Umbral EPSS 0.10 vs 0.099)
# =====================================================================

def test_layer2_ssvc_tree_branches_epss_threshold_exposure_and_criticality():
    ti_index = _build_offline_ti_index()

    # Cobertura directa de hojas clave del árbol SSVC Deployer
    assert evaluate_ssvc_deployer_tree("ACTIVE", "OPEN", "NO", "LOW") == ("P0", "IMMEDIATE")
    assert evaluate_ssvc_deployer_tree("POC", "OPEN", "YES", "HIGH") == ("P0", "IMMEDIATE")
    assert evaluate_ssvc_deployer_tree("ACTIVE", "CONTROLLED", "YES", "LOW") == ("P1", "OUT_OF_CYCLE")
    assert evaluate_ssvc_deployer_tree("POC", "OPEN", "YES", "MEDIUM") == ("P1", "OUT_OF_CYCLE")
    assert evaluate_ssvc_deployer_tree("POC", "OPEN", "NO", "HIGH") == ("P1", "OUT_OF_CYCLE")
    assert evaluate_ssvc_deployer_tree("POC", "CONTROLLED", "YES", "HIGH") == ("P1", "OUT_OF_CYCLE")
    assert evaluate_ssvc_deployer_tree("POC", "CONTROLLED", "YES", "MEDIUM") == ("P2", "SCHEDULED")
    assert evaluate_ssvc_deployer_tree("POC", "SMALL", "YES", "HIGH") == ("P2", "SCHEDULED")
    assert evaluate_ssvc_deployer_tree("NONE", "OPEN", "NO", "MEDIUM") == ("P2", "SCHEDULED")
    assert evaluate_ssvc_deployer_tree("NONE", "OPEN", "NO", "HIGH") == ("P2", "SCHEDULED")
    assert evaluate_ssvc_deployer_tree("NONE", "OPEN", "NO", "LOW") == ("P3", "DEFER")
    assert evaluate_ssvc_deployer_tree("NONE", "CONTROLLED", "NO", "HIGH") == ("P3", "DEFER")

    # Umbral exacto EPSS == 0.10 -> POC + YES
    res_at_threshold_high = prioritize_finding(
        {"code": "SOFTWARE_CVE_SIGNAL", "cve": "CVE-2025-10001"},
        asset_context={"criticality": "HIGH"},
        threat_intel_index=ti_index,
    )
    assert res_at_threshold_high["ssvc_vector"] == {
        "exploitation": "POC",
        "system_exposure": "OPEN",
        "automatable": "YES",
        "asset_criticality": "HIGH",
    }
    assert res_at_threshold_high["ctem_priority"] == "P0"

    # Mismo EPSS == 0.10 con criticidad por defecto (MEDIUM) -> P1 (Out-of-Cycle)
    res_at_threshold_default = prioritize_finding(
        {"code": "SOFTWARE_CVE_SIGNAL", "cve": "CVE-2025-10001"},
        asset_context=None,
        threat_intel_index=ti_index,
    )
    assert res_at_threshold_default["ssvc_vector"]["asset_criticality"] == "MEDIUM"
    assert res_at_threshold_default["ctem_priority"] == "P1"

    # Mismo EPSS == 0.10 detrás de WAF (CONTROLLED) con criticidad MEDIUM -> P2
    res_controlled_med = prioritize_finding(
        {"code": "SOFTWARE_CVE_SIGNAL", "cve": "CVE-2025-10001"},
        asset_context={"waf_cdn_detected": True},
        threat_intel_index=ti_index,
    )
    assert res_controlled_med["ssvc_vector"]["system_exposure"] == "CONTROLLED"
    assert res_controlled_med["ctem_priority"] == "P2"

    # Justo debajo del umbral: EPSS == 0.099 -> exploitation = NONE
    res_below_threshold = prioritize_finding(
        {"code": "SOFTWARE_CVE_SIGNAL", "cve": "CVE-2025-10002"},
        asset_context={"waf_cdn_detected": True, "criticality": "HIGH"},
        threat_intel_index=ti_index,
    )
    assert res_below_threshold["ssvc_vector"]["exploitation"] == "NONE"
    assert res_below_threshold["ssvc_vector"]["automatable"] == "NO"
    assert res_below_threshold["ctem_priority"] == "P3"

    # Origin IP Bypass anula WAF -> system_exposure == OPEN (P1 en criticidad MEDIUM)
    res_bypass = prioritize_finding(
        {
            "code": "ORIGIN_IP_BYPASS_CONFIRMED",
            "evidence": {"waf_cdn_provider": "Cloudflare", "origin_ip": "45.33.32.156"},
        },
        asset_context={"waf_cdn_detected": True, "criticality": "MEDIUM"},
        threat_intel_index=ti_index,
    )
    assert res_bypass["ssvc_vector"]["system_exposure"] == "OPEN"
    assert res_bypass["ssvc_vector"]["exploitation"] == "POC"
    assert res_bypass["ctem_priority"] == "P1"


# =====================================================================
# 4. Guardarraíl Anti-Score-Laundering (Cero EPSS x CVSS) + Reproducibilidad + Cero IA
# =====================================================================

def test_no_score_laundering_cvss_multiplication_and_deterministic_reproducibility():
    ti_index = _build_offline_ti_index()

    # Variar un CVSS arbitrario (9.8 vs 3.1) con EPSS bajo (0.025) NO debe alterar P3 por multiplicación
    base_low_epss = {
        "code": "SOFTWARE_CVE_SIGNAL",
        "cve": "CVE-2025-10004",
        "subdomain": "portal.example.com",
    }
    with patch("google.genai.Client") as mock_genai:
        r_high_cvss = prioritize_finding(
            {**base_low_epss, "cvss": 9.8, "cvss_score": 9.8},
            asset_context={"waf_cdn_detected": True, "criticality": "MEDIUM"},
            threat_intel_index=ti_index,
        )
        r_low_cvss = prioritize_finding(
            {**base_low_epss, "cvss": 3.1, "cvss_score": 3.1},
            asset_context={"waf_cdn_detected": True, "criticality": "MEDIUM"},
            threat_intel_index=ti_index,
        )

    mock_genai.assert_not_called()
    assert r_high_cvss == r_low_cvss
    assert r_high_cvss["ctem_priority"] == "P3"
    assert r_high_cvss["ssvc_vector"]["exploitation"] == "NONE"
    assert r_high_cvss["priority_reason"].startswith("SSVC: exploitation=NONE")

    # Confirmar estáticamente que modules/ctem_prioritizer.py no multiplica cvss ni importa genai
    src_text = (ROOT_DIR / "modules" / "ctem_prioritizer.py").read_text(encoding="utf-8")
    assert "google.genai" not in src_text
    assert "epss * cvss" not in src_text.lower()
    assert "cvss * epss" not in src_text.lower()


# =====================================================================
# 5. Integración: deterministic_engine + compliance_profile + diff_engine (Histéresis P0/P1)
# =====================================================================

def test_integration_deterministic_engine_compliance_profile_and_diff_hysteresis_p0_p1():
    ti_index = _build_offline_ti_index()

    # Hallazgo con severidad estática MEDIUM pero CVE con EPSS=0.42 (>= 0.10) en activo OPEN -> CTEM P1
    raw_med_p1 = {
        "code": "SOFTWARE_CVE_SIGNAL",
        "severity": "MEDIUM",
        "subdomain": "api.example.com",
        "cve": "CVE-2025-10003",
        "evidence": {"cve": "CVE-2025-10003"},
    }

    with patch("google.genai.Client") as mock_genai:
        enriched_global = build_deterministic_finding(
            raw_med_p1,
            tenant_ai_enabled=False,
            compliance_profile="GLOBAL",
            threat_intel_index=ti_index,
        )
        enriched_cl = build_deterministic_finding(
            raw_med_p1,
            tenant_ai_enabled=False,
            compliance_profile="CL_ANCI",
            threat_intel_index=ti_index,
        )

    mock_genai.assert_not_called()
    assert enriched_global["severity"] == "MEDIUM"
    assert enriched_global["ctem_priority"] == "P1"
    assert enriched_global["ssvc_decision"] == "OUT_OF_CYCLE"
    assert enriched_global["ssvc_vector"]["exploitation"] == "POC"
    assert "SSVC:" in enriched_global["priority_reason"]
    assert "21.663" not in enriched_global["compliance_reference"]
    assert "ANCI" not in enriched_global["compliance_reference"]
    assert "21.663" in enriched_cl["compliance_reference"]

    # En diff_engine.py, aunque severity sea MEDIUM, ctem_priority == P1 activa Histéresis 2-de-2
    rec1 = reconcile_findings_lifecycle(
        tenant_id="tenant_ctem",
        domain_id="example_com",
        existing_findings=[],
        current_findings=[enriched_global],
    )
    assert len(rec1["newly_pending"]) == 1
    assert rec1["active_findings"][0]["lifecycle_status"] == LIFECYCLE_PENDING

    diff1 = compute_perimeter_diff([], [], rec1["active_findings"])
    assert len(diff1) == 1
    assert diff1[0]["event_type"] == "NEW_HIGH_RISK_FINDING"
    assert diff1[0]["notifiable"] is False
    assert diff1[0]["details"]["ctem_priority"] == "P1"

    # 2do avistamiento promueve P1 a CONFIRMED y emite FINDING_CONFIRMED notifiable=True
    rec2 = reconcile_findings_lifecycle(
        tenant_id="tenant_ctem",
        domain_id="example_com",
        existing_findings=rec1["upserts"],
        current_findings=[enriched_global],
    )
    assert len(rec2["newly_confirmed"]) == 1
    assert rec2["active_findings"][0]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    assert rec2["lifecycle_events"][0]["event_type"] == "FINDING_CONFIRMED"
    assert rec2["lifecycle_events"][0]["notifiable"] is True
    assert rec2["lifecycle_events"][0]["details"]["ctem_priority"] == "P1"

    # Hallazgo P3 (LOW sin CVE/EPSS detrás de WAF) NO activa histéresis y entra directo a CONFIRMED
    low_p3 = build_deterministic_finding(
        {"code": "HTTP_SERVER_BANNER_EXPOSED", "severity": "LOW", "subdomain": "api.example.com", "evidence": {"exposed_banners": {"Server": "nginx/1.24"}}},
        tenant_ai_enabled=False,
        compliance_profile="GLOBAL",
        asset_context={"waf_cdn_detected": True},
        threat_intel_index=ti_index,
    )
    assert low_p3["ctem_priority"] == "P3"
    rec_p3 = reconcile_findings_lifecycle(
        tenant_id="tenant_ctem",
        domain_id="example_com",
        existing_findings=[],
        current_findings=[low_p3],
    )
    assert rec_p3["newly_pending"] == []
    assert rec_p3["active_findings"][0]["lifecycle_status"] == LIFECYCLE_CONFIRMED
