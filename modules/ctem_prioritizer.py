# modules/ctem_prioritizer.py
"""Fase F: Motor de Priorización Determinista CTEM de 2 Capas (Reglas Duras P0 + Árbol SSVC Deployer).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo Python stdlib).
- Invariante matemático anti-score-laundering: PROHIBIDO multiplicar EPSS x CVSS
  o calcular promedios ponderados arbitrarios.
- Toda decisión emite ctem_priority (P0..P3), ssvc_decision, ssvc_vector (4 variables)
  y priority_reason auditable y 100% reproducible.
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from modules.threat_intel_feeds import ThreatIntelIndex, get_threat_intel_index, normalize_cve_id

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

EPSS_POC_THRESHOLD = 0.10  # Umbral estricto >= 0.10 (10%) -> exploitation = POC

VALID_PRIORITIES = ("P0", "P1", "P2", "P3")
SSVC_PRIORITY_TO_DECISION = {
    "P0": "IMMEDIATE",
    "P1": "OUT_OF_CYCLE",
    "P2": "SCHEDULED",
    "P3": "DEFER",
}

VALID_EXPLOITATION = ("ACTIVE", "POC", "NONE")
VALID_EXPOSURE = ("OPEN", "CONTROLLED", "SMALL")
VALID_AUTOMATABLE = ("YES", "NO")
VALID_CRITICALITY = ("HIGH", "MEDIUM", "LOW")

# Capa 1 — Códigos con promoción dura automática a P0 (Acción Inmediata)
LAYER1_HARD_P0_CODES: Dict[str, str] = {
    "DATA_SERVICE_UNAUTH_EXPOSED": "Servicio de datos expuesto sin autenticación",
    "SHADOW_AI_UNAUTH_EXPOSED": "Servicio Shadow AI expuesto sin autenticación",
    "ENV_FILE_EXPOSED": "Archivo /.env con secretos expuesto públicamente",
    "GIT_HEAD_EXPOSED": "Metadatos /.git/HEAD expuestos públicamente",
    "ACTUATOR_SENSITIVE_EXPOSED": "Endpoint sensible de Spring Boot Actuator expuesto",
    "DANGLING_NS": "Delegación NS huérfana (secuestro de subzona)",
    "DANGLING_CNAME_TAKEOVER": "CNAME takeover validado sin salvaguarda",
    "CLOUD_IP_TAKEOVER": "Cloud IP Takeover confirmado por SAN RFC 9525",
    "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING": "Script externo sin SRI en dominio expirado (NXDOMAIN)",
}

# Señales directas de exposición explotable (exploitation = POC en Capa 2)
DIRECT_POC_EXPOSURE_CODES = frozenset(
    {
        "AUTH_EXPOSED_OVER_HTTP",
        "HTTP_BASIC_AUTH_EXPOSED",
        "ORIGIN_IP_BYPASS_CONFIRMED",
        "POSSIBLE_DANGLING_IP_TAKEOVER",
        "EXTERNAL_REDIRECT_TAKEOVER_RISK",
        "DANGLING_CNAME_MITIGATED",
        "DANGLING_MX",
        "CRITICAL_DB_PORT_EXPOSED",
        "SSH_PORT_EXPOSED",
    }
)

# Códigos explotables de forma automatizable/masiva sin interacción humana
AUTOMATABLE_YES_CODES = frozenset(LAYER1_HARD_P0_CODES.keys()) | DIRECT_POC_EXPOSURE_CODES


def extract_cves_from_finding(finding: Dict[str, Any]) -> List[str]:
    """Extrae CVEs normalizados desde campos explícitos del hallazgo o su evidencia."""
    found: List[str] = []
    seen: Set[str] = set()

    def _collect(val: Any) -> None:
        if isinstance(val, str):
            for m in CVE_REGEX.findall(val):
                cve = normalize_cve_id(m)
                if cve and cve not in seen:
                    seen.add(cve)
                    found.append(cve)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _collect(item)

    ev = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    for container in (finding, ev):
        for key in ("cve", "cve_id", "cves", "reference_cves"):
            if key in container:
                _collect(container.get(key))

    return found


def _normalize_criticality(raw: Any) -> str:
    val = str(raw or "").strip().upper()
    if val in VALID_CRITICALITY:
        return val
    return "MEDIUM"


def _resolve_system_exposure(
    code: str,
    finding: Dict[str, Any],
    evidence: Dict[str, Any],
    asset_context: Optional[Dict[str, Any]],
) -> str:
    """Determina system_exposure (OPEN | CONTROLLED | SMALL) de forma determinista."""
    ctx = asset_context if isinstance(asset_context, dict) else {}

    # 1. Etiqueta explícita si fue provista
    explicit = str(
        finding.get("system_exposure")
        or ctx.get("system_exposure")
        or evidence.get("system_exposure")
        or ""
    ).strip().upper()
    if explicit in VALID_EXPOSURE:
        return explicit

    # 2. Activo marcado explícitamente como no expuesto a internet
    if finding.get("internet_exposed") is False or ctx.get("internet_exposed") is False:
        return "SMALL"

    # 3. Origin IP Bypass anula el blindaje del WAF/CDN -> OPEN
    if code == "ORIGIN_IP_BYPASS_CONFIRMED":
        return "OPEN"

    # 4. Detección de WAF/CDN o rate limiting en evidencia o contexto del activo -> CONTROLLED
    waf_present = bool(
        evidence.get("waf_cdn_detected")
        or evidence.get("waf_cdn_provider")
        or ctx.get("waf_cdn_detected")
        or ctx.get("waf_cdn_provider")
        or (isinstance(ctx.get("auth_surface"), dict) and ctx["auth_surface"].get("waf_cdn_detected"))
    )
    rate_limit_present = bool(
        evidence.get("rate_limit_headers_present")
        or ctx.get("rate_limit_headers_present")
        or (isinstance(ctx.get("auth_surface"), dict) and ctx["auth_surface"].get("rate_limit_headers_present"))
    )
    if waf_present or rate_limit_present:
        return "CONTROLLED"

    # 5. Superficie externa por defecto en EASM -> OPEN
    return "OPEN"


def _resolve_exploitation(
    code: str,
    finding: Dict[str, Any],
    evidence: Dict[str, Any],
    in_cisa_kev: bool,
    max_epss: Optional[float],
) -> str:
    """Determina exploitation (ACTIVE | POC | NONE) sin multiplicar ni mezclar con CVSS."""
    explicit = str(finding.get("exploitation") or "").strip().upper()
    if explicit in VALID_EXPLOITATION:
        return explicit

    if in_cisa_kev:
        return "ACTIVE"

    if max_epss is not None and max_epss >= EPSS_POC_THRESHOLD:
        return "POC"

    if code in DIRECT_POC_EXPOSURE_CODES or code in LAYER1_HARD_P0_CODES:
        return "POC"

    if code == "GRAPHQL_ENDPOINT_EXPOSED" and bool(evidence.get("introspection_enabled")):
        return "POC"

    return "NONE"


def _resolve_automatable(
    code: str,
    finding: Dict[str, Any],
    evidence: Dict[str, Any],
    in_cisa_kev: bool,
    max_epss: Optional[float],
) -> str:
    """Determina automatable (YES | NO) de forma estrictamente determinista."""
    explicit = finding.get("automatable")
    if isinstance(explicit, bool):
        return "YES" if explicit else "NO"
    explicit_str = str(explicit or "").strip().upper()
    if explicit_str in VALID_AUTOMATABLE:
        return explicit_str

    if code in AUTOMATABLE_YES_CODES:
        return "YES"
    if code == "GRAPHQL_ENDPOINT_EXPOSED" and bool(evidence.get("introspection_enabled")):
        return "YES"
    if in_cisa_kev or (max_epss is not None and max_epss >= EPSS_POC_THRESHOLD):
        return "YES"
    return "NO"


def evaluate_ssvc_deployer_tree(
    exploitation: str,
    system_exposure: str,
    automatable: str,
    asset_criticality: str,
) -> Tuple[str, str]:
    """Árbol de decisión determinista SSVC (Deployer) sobre las 4 variables categóricas.

    Retorna (ctem_priority, ssvc_decision) en {(P0, IMMEDIATE), (P1, OUT_OF_CYCLE),
    (P2, SCHEDULED), (P3, DEFER)} sin usar fórmulas numéricas ni CVSS.
    """
    exp = exploitation.strip().upper()
    exposure = system_exposure.strip().upper()
    auto = automatable.strip().upper()
    crit = _normalize_criticality(asset_criticality)

    # P0 (Immediate)
    if exp == "ACTIVE" and exposure == "OPEN":
        return "P0", SSVC_PRIORITY_TO_DECISION["P0"]
    if exp == "POC" and exposure == "OPEN" and auto == "YES" and crit == "HIGH":
        return "P0", SSVC_PRIORITY_TO_DECISION["P0"]

    # P1 (Out-of-Cycle)
    if exp == "ACTIVE" and exposure == "CONTROLLED":
        return "P1", SSVC_PRIORITY_TO_DECISION["P1"]
    if exp == "POC" and exposure == "OPEN":
        return "P1", SSVC_PRIORITY_TO_DECISION["P1"]
    if exp == "POC" and exposure == "CONTROLLED" and crit == "HIGH":
        return "P1", SSVC_PRIORITY_TO_DECISION["P1"]

    # P2 (Scheduled)
    if exp == "ACTIVE" and exposure == "SMALL":
        return "P2", SSVC_PRIORITY_TO_DECISION["P2"]
    if exp == "POC" and exposure in ("CONTROLLED", "SMALL"):
        return "P2", SSVC_PRIORITY_TO_DECISION["P2"]
    if exp == "NONE" and exposure == "OPEN" and crit in ("HIGH", "MEDIUM"):
        return "P2", SSVC_PRIORITY_TO_DECISION["P2"]

    # P3 (Defer)
    return "P3", SSVC_PRIORITY_TO_DECISION["P3"]


def prioritize_finding(
    finding: Dict[str, Any],
    asset_context: Optional[Dict[str, Any]] = None,
    threat_intel_index: Optional[ThreatIntelIndex] = None,
) -> Dict[str, Any]:
    """Asigna prioridad CTEM (P0..P3), ssvc_vector y priority_reason determinista a un hallazgo.

    Nunca multiplica EPSS x CVSS ni emplea promedios ponderados.
    """
    code = str(finding.get("code") or "PERIMETER_FINDING").strip().upper()
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), dict) else {}
    ctx = asset_context if isinstance(asset_context, dict) else {}
    ti_index = threat_intel_index if threat_intel_index is not None else get_threat_intel_index()

    # 1. Enriquecimiento determinista KEV + EPSS v5 (solo lookup O(1), sin red)
    cves = extract_cves_from_finding(finding)
    kev_cves: List[str] = [cve for cve in cves if ti_index.is_in_kev(cve)]
    in_cisa_kev = len(kev_cves) > 0 or bool(finding.get("in_cisa_kev") or evidence.get("in_cisa_kev"))

    max_epss: Optional[float] = None
    max_percentile: Optional[float] = None
    for cve in cves:
        epss_pair = ti_index.get_epss(cve)
        if epss_pair is not None:
            score, perc = epss_pair
            if max_epss is None or score > max_epss:
                max_epss = round(float(score), 6)
                max_percentile = round(float(perc), 6)

    # Soportar epss_score explícito en el hallazgo/evidencia cuando no viene en el índice
    if max_epss is None:
        raw_epss = finding.get("epss_score") if finding.get("epss_score") is not None else evidence.get("epss_score")
        if raw_epss is not None:
            try:
                max_epss = round(float(raw_epss), 6)
            except (TypeError, ValueError):
                max_epss = None

    # 2. Calcular las 4 variables categóricas SSVC
    system_exposure = _resolve_system_exposure(code, finding, evidence, ctx)
    exploitation = _resolve_exploitation(code, finding, evidence, in_cisa_kev, max_epss)
    automatable = _resolve_automatable(code, finding, evidence, in_cisa_kev, max_epss)
    asset_criticality = _normalize_criticality(
        finding.get("asset_criticality")
        or ctx.get("criticality")
        or ctx.get("asset_criticality")
        or evidence.get("asset_criticality")
    )

    ssvc_vector = {
        "exploitation": exploitation,
        "system_exposure": system_exposure,
        "automatable": automatable,
        "asset_criticality": asset_criticality,
    }
    threat_intel_context = {
        "cves": cves[:10],
        "in_cisa_kev": in_cisa_kev,
        "kev_cves": kev_cves[:10],
        "max_epss": max_epss,
        "max_epss_percentile": max_percentile,
    }

    # 3. Capa 1: Reglas Duras (P0 — Acción Inmediata)
    if code in LAYER1_HARD_P0_CODES:
        return {
            "ctem_priority": "P0",
            "ssvc_decision": SSVC_PRIORITY_TO_DECISION["P0"],
            "priority_layer": "LAYER_1_HARD_RULE",
            "ssvc_vector": ssvc_vector,
            "priority_reason": f"Capa 1: {LAYER1_HARD_P0_CODES[code]} ({code})",
            "threat_intel_context": threat_intel_context,
        }

    if in_cisa_kev and system_exposure != "SMALL":
        kev_label = ", ".join(kev_cves[:3]) if kev_cves else "CVE en catálogo KEV"
        return {
            "ctem_priority": "P0",
            "ssvc_decision": SSVC_PRIORITY_TO_DECISION["P0"],
            "priority_layer": "LAYER_1_HARD_RULE",
            "ssvc_vector": ssvc_vector,
            "priority_reason": f"Capa 1: {kev_label} en CISA KEV en activo expuesto ({system_exposure})",
            "threat_intel_context": threat_intel_context,
        }

    # 4. Capa 2: Árbol de Decisión SSVC Deployer (P0..P3)
    priority, decision = evaluate_ssvc_deployer_tree(
        exploitation=exploitation,
        system_exposure=system_exposure,
        automatable=automatable,
        asset_criticality=asset_criticality,
    )
    epss_suffix = f", epss={max_epss:.4f}" if max_epss is not None else ""
    reason = (
        f"SSVC: exploitation={exploitation}, exposure={system_exposure}, "
        f"automatable={automatable}, criticality={asset_criticality}{epss_suffix}"
    )

    return {
        "ctem_priority": priority,
        "ssvc_decision": decision,
        "priority_layer": "LAYER_2_SSVC_TREE",
        "ssvc_vector": ssvc_vector,
        "priority_reason": reason,
        "threat_intel_context": threat_intel_context,
    }
