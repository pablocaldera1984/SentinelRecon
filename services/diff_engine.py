# services/diff_engine.py
"""Motor determinista de detección de cambios cronológicos y ciclo de vida (Diff Engine — Fase B).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo stdlib).
- Deduplicación canónica SHA256(tenant_id|canonical_asset|check_id|proof_key).
- Histéresis 2-de-2 para severidades CRITICAL/HIGH (P0/P1):
  PENDING_CONFIRMATION -> CONFIRMED (o DISCARDED_TRANSIENT).
- Cierre automático tras 2 escaneos limpios consecutivos: AUTO_RESOLVED.
"""
import hashlib
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from services.audit_logger import log_audit_event

LIFECYCLE_PENDING = "PENDING_CONFIRMATION"
LIFECYCLE_CONFIRMED = "CONFIRMED"
LIFECYCLE_AUTO_RESOLVED = "AUTO_RESOLVED"
LIFECYCLE_DISCARDED_TRANSIENT = "DISCARDED_TRANSIENT"

VALID_LIFECYCLE_STATUSES = frozenset(
    {
        LIFECYCLE_PENDING,
        LIFECYCLE_CONFIRMED,
        LIFECYCLE_AUTO_RESOLVED,
        LIFECYCLE_DISCARDED_TRANSIENT,
    }
)

HYSTERESIS_SEVERITIES = frozenset({"CRITICAL", "HIGH", "P0", "P1"})
AUTO_RESOLVE_CLEAN_SCANS_THRESHOLD = 2
DEFAULT_REVERIFY_WINDOW_SECONDS = 180  # 3 minutos (ventana objetivo 3–5 min)


def get_reverify_window_seconds(override_seconds: Optional[int] = None) -> int:
    """Retorna la ventana mínima en segundos para re-verificar hallazgos PENDING_CONFIRMATION."""
    if override_seconds is not None:
        return max(0, int(override_seconds))
    raw = os.getenv("REVERIFY_WINDOW_SECONDS", str(DEFAULT_REVERIFY_WINDOW_SECONDS)).strip()
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_REVERIFY_WINDOW_SECONDS


def _utc_now(now_utc: Optional[datetime] = None) -> datetime:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def parse_iso_utc(value: Any) -> Optional[datetime]:
    """Parsea una marca temporal ISO-8601 o datetime a UTC de forma tolerante."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return _utc_now(value)
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        return _utc_now(dt)
    except Exception:
        return None


def _normalize_subdomain(asset: Dict[str, Any]) -> str:
    return str(asset.get("subdomain") or "").strip().lower().rstrip(".")


# =====================================================================
# 1. Deduplicación Canónica Determinista (SHA256)
# =====================================================================

def normalize_canonical_asset(
    asset: str,
    scheme: Optional[str] = None,
    port: Optional[int] = None,
) -> str:
    """Normaliza un activo (FQDN, URL, host:puerto o IP) a su forma canónica estable.

    - Minúsculas, sin espacios y sin punto DNS final.
    - Esquema/puerto consistentes (omite puertos por defecto :80 en http y :443 en https).
    """
    raw = str(asset or "").strip().lower()
    if not raw:
        return ""

    norm_scheme = str(scheme or "").strip().lower().rstrip(":/") or None
    parsed_port: Optional[int] = int(port) if port is not None else None
    host = raw

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme:
            norm_scheme = parsed.scheme.lower()
        if parsed.hostname:
            host = parsed.hostname.lower().rstrip(".")
        else:
            host = raw.split("://", 1)[1].split("/", 1)[0].rstrip(".")
        if parsed.port is not None and parsed_port is None:
            parsed_port = parsed.port
    else:
        # Eliminar ruta accidental si vino sin esquema (ej. "api.ejemplo.cl/login")
        host_part = raw.split("/", 1)[0]
        # Separar host:puerto solo para IPv4/FQDN (evitando romper IPv6 sin corchetes)
        if host_part.count(":") == 1:
            h_candidate, p_candidate = host_part.rsplit(":", 1)
            if p_candidate.isdigit():
                host = h_candidate.rstrip(".")
                if parsed_port is None:
                    parsed_port = int(p_candidate)
            else:
                host = host_part.rstrip(".")
        else:
            host = host_part.rstrip(".")

    host = host.strip().lower().rstrip(".")
    if not host:
        return ""

    # Omitir puertos estándar si hay esquema asociado
    if norm_scheme == "https" and parsed_port == 443:
        parsed_port = None
    elif norm_scheme == "http" and parsed_port == 80:
        parsed_port = None

    if norm_scheme:
        if parsed_port is not None:
            return f"{norm_scheme}://{host}:{parsed_port}"
        return f"{norm_scheme}://{host}"

    if parsed_port is not None:
        return f"{host}:{parsed_port}"
    return host


def derive_proof_key(check_id: str, evidence: Optional[Dict[str, Any]] = None) -> str:
    """Deriva un identificador estable de evidencia (nunca timestamps ni contadores volátiles)."""
    code = str(check_id or "PERIMETER_FINDING").strip().upper()
    ev = evidence if isinstance(evidence, dict) else {}

    # 0. Fase E: Shadow AI, Servicios de Datos Sin Auth y Cadena de Suministro (SRI)
    if code == "SHADOW_AI_UNAUTH_EXPOSED":
        svc = str(ev.get("service") or "ai").strip().lower()
        port_val = str(ev.get("port") or "").strip()
        return f"ai:{svc}:{port_val}" if port_val else f"ai:{svc}"

    if code == "DATA_SERVICE_UNAUTH_EXPOSED":
        svc = str(ev.get("service") or "data").strip().lower()
        bucket = str(ev.get("bucket_url") or "").strip().lower().rstrip("/")
        if bucket:
            return f"data:{svc}:{bucket}"
        ip_or_sub = str(ev.get("ip") or ev.get("subdomain") or "").strip().lower()
        port_val = str(ev.get("port") or "").strip()
        return f"data:{svc}:{ip_or_sub}:{port_val}"

    if code == "DEAD_SCRIPT_INFRASTRUCTURE_HIJACKING":
        s_dom = str(ev.get("script_domain") or "").strip().lower().rstrip(".")
        return f"dead_script={s_dom}" if s_dom else "dead_script"

    if code == "EXTERNAL_SCRIPT_MISSING_SRI":
        domains = ev.get("script_domains") or []
        if isinstance(domains, list) and domains:
            norm_doms = sorted({str(d).strip().lower().rstrip(".") for d in domains if str(d).strip()})
            if norm_doms:
                return "missing_sri=" + ",".join(norm_doms[:5])
        return "missing_sri"

    # 1. Puertos expuestos (TCP)
    if ev.get("ip") and ev.get("port") is not None:
        clean_ip = str(ev["ip"]).strip().lower()
        try:
            clean_port = int(ev["port"])
        except Exception:
            clean_port = str(ev["port"]).strip()
        return f"tcp:{clean_ip}:{clean_port}"

    # 2. Origin IP Bypass
    if code == "ORIGIN_IP_BYPASS_CONFIRMED":
        origin_ip = str(ev.get("origin_ip") or "").strip().lower()
        return f"origin:{origin_ip}" if origin_ip else "origin_bypass"

    # 3. Superficie de autenticación (Fase A)
    if code in (
        "AUTH_EXPOSED_OVER_HTTP",
        "HTTP_BASIC_AUTH_EXPOSED",
        "AUTH_LOCAL_NO_WAF_OR_RATELIMIT",
        "AUTH_SURFACE_INVENTORY",
    ):
        parts: List[str] = []
        raw_paths = (
            ev.get("http_paths")
            if code == "AUTH_EXPOSED_OVER_HTTP"
            else ev.get("basic_auth_paths")
            if code == "HTTP_BASIC_AUTH_EXPOSED"
            else ev.get("https_paths")
        )
        if isinstance(raw_paths, list) and raw_paths:
            norm_paths = sorted({str(p).strip().lower() for p in raw_paths if str(p).strip()})
            if norm_paths:
                parts.append("paths=" + ",".join(norm_paths))

        raw_panels = ev.get("detected_panels")
        if isinstance(raw_panels, list) and raw_panels:
            norm_panels = sorted({str(p).strip().lower() for p in raw_panels if str(p).strip()})
            if norm_panels:
                parts.append("panels=" + ",".join(norm_panels))

        auth_type = str(ev.get("auth_type") or "").strip().lower()
        if auth_type and not parts:
            parts.append(f"auth_type={auth_type}")

        return "|".join(parts) if parts else code.lower()

    # 3b. Shadow APIs y Endpoints de Depuración (Fase D)
    if code == "ENV_FILE_EXPOSED":
        return "path=/.env"
    if code == "GIT_HEAD_EXPOSED":
        return "path=/.git/head"
    if code in ("ACTUATOR_SENSITIVE_EXPOSED", "ACTUATOR_HEALTH_EXPOSED"):
        act_path = str(ev.get("path") or "/actuator").strip().lower()
        return f"actuator={act_path}"
    if code == "OPENAPI_SPEC_EXPOSED":
        spec_path = str(ev.get("path") or "/openapi.json").strip().lower()
        return f"openapi={spec_path}"
    if code == "GRAPHQL_ENDPOINT_EXPOSED":
        intro_suffix = ":introspection" if ev.get("introspection_enabled") else ""
        return f"graphql=/graphql{intro_suffix}"

    # 4. Dangling DNS (Fase C: Cloud IP Takeover, NS, CNAME, MX) y Dangling IP / Redirect
    if code == "CLOUD_IP_TAKEOVER":
        provider = str(ev.get("cloud_provider") or "cloud").strip().lower()
        ip_val = str(ev.get("ip") or "").strip().lower()
        return f"cloud:{provider}:{ip_val}" if ip_val else f"cloud:{provider}"

    if code == "DANGLING_NS":
        ns_list = ev.get("orphan_nameservers") or ev.get("nameservers") or []
        if isinstance(ns_list, list) and ns_list:
            norm_ns = sorted({str(n).strip().lower().rstrip(".") for n in ns_list if str(n).strip()})
            if norm_ns:
                return "ns=" + ",".join(norm_ns[:5])
        return "dangling_ns"

    if code in ("DANGLING_CNAME_TAKEOVER", "DANGLING_CNAME_MITIGATED"):
        terminal = str(ev.get("terminal_target") or "").strip().lower().rstrip(".")
        return f"cname={terminal}" if terminal else code.lower()

    if code == "DANGLING_MX":
        mx_list = ev.get("orphan_mx_targets") or []
        if isinstance(mx_list, list) and mx_list:
            norm_mx = sorted({str(m).strip().lower().rstrip(".") for m in mx_list if str(m).strip()})
            if norm_mx:
                return "mx=" + ",".join(norm_mx[:5])
        return "dangling_mx"

    if code == "POSSIBLE_DANGLING_IP_TAKEOVER":
        names: Set[str] = set()
        for field in ("cert_cn", "cert_san", "foreign_domains"):
            val = ev.get(field)
            if isinstance(val, list):
                for item in val:
                    s = str(item or "").strip().lower().rstrip(".")
                    if s:
                        names.add(s)
        return "tls=" + ",".join(sorted(names)[:5]) if names else "tls_mismatch"

    if code == "EXTERNAL_REDIRECT_TAKEOVER_RISK":
        loc_host = str(ev.get("location_host") or ev.get("redirect_domain") or "").strip().lower().rstrip(".")
        if not loc_host and ev.get("location"):
            parsed = urlparse(str(ev["location"]).strip())
            loc_host = (parsed.hostname or "").lower().rstrip(".")
        return f"redirect={loc_host}" if loc_host else "external_redirect"

    # 5. Cabeceras HTTP / Banners
    if code == "HTTP_SECURITY_HEADERS_MISSING":
        missing = ev.get("missing_headers")
        if isinstance(missing, list) and missing:
            return "missing=" + ",".join(sorted({str(h).strip().lower() for h in missing if str(h).strip()}))
        return "missing_headers"

    if code == "HTTP_SERVER_BANNER_EXPOSED":
        banners = ev.get("exposed_banners")
        if isinstance(banners, dict) and banners:
            return "banners=" + ",".join(sorted({str(k).strip().lower() for k in banners.keys() if str(k).strip()}))
        return "exposed_banners"

    # 6. SSL/TLS (jamás usar days_remaining ni valid_until)
    if code == "SSL_DEPRECATED_TLS":
        tls_ver = str(ev.get("tls_version") or "").strip().lower()
        return f"tls={tls_ver}" if tls_ver else "deprecated_tls"

    if code in ("SSL_EXPIRED", "SSL_EXPIRING_CRITICAL", "SSL_EXPIRING_SOON"):
        cert_type = str(ev.get("cert_type") or "certificate").strip().lower()
        return f"ssl={cert_type}"

    # 7. RDAP (jamás usar days_remaining ni expiration_date)
    if code in ("DOMAIN_EXPIRING_HIGH", "DOMAIN_EXPIRING_MEDIUM"):
        return "rdap_expiration"

    # 8. Email / DNS
    if code == "DMARC_POLICY_NONE":
        return "dmarc:p=none"
    if code in ("SPF_MISSING", "SPF_PERMISSIVE", "DMARC_MISSING", "CAA_MISSING", "DNSSEC_DISABLED"):
        return code.lower()

    return code.lower()


def compute_finding_key(
    tenant_id: str,
    canonical_asset: str,
    check_id: str,
    proof_key: str,
) -> str:
    """Función pura de hashing canónico: SHA256(f'{tenant_id}|{canonical_asset}|{check_id}|{proof_key}')."""
    norm_tenant = str(tenant_id or "").strip().lower()
    norm_asset = normalize_canonical_asset(canonical_asset)
    norm_check = str(check_id or "").strip().upper()
    norm_proof = str(proof_key or "").strip().lower()
    raw = f"{norm_tenant}|{norm_asset}|{norm_check}|{norm_proof}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_finding_key_from_dict(
    tenant_id: str,
    finding: Dict[str, Any],
) -> Tuple[str, str, str]:
    """Calcula (finding_key, canonical_asset, proof_key) de forma determinista para un hallazgo."""
    raw_asset = str(
        finding.get("canonical_asset")
        or finding.get("subdomain")
        or finding.get("target")
        or ""
    ).strip()
    canonical_asset = normalize_canonical_asset(raw_asset)
    check_id = str(finding.get("code") or finding.get("check_id") or "PERIMETER_FINDING").strip().upper()
    proof_key = str(finding.get("proof_key") or "").strip().lower()
    if not proof_key:
        proof_key = derive_proof_key(check_id, finding.get("evidence"))
    finding_key = compute_finding_key(
        tenant_id=tenant_id,
        canonical_asset=canonical_asset,
        check_id=check_id,
        proof_key=proof_key,
    )
    return finding_key, canonical_asset, proof_key


# =====================================================================
# 2. Máquina de Estados con Histéresis 2-de-2 y Auto-Cierre
# =====================================================================

def _is_hysteresis_severity(severity: Any) -> bool:
    return str(severity or "").strip().upper() in HYSTERESIS_SEVERITIES


def _requires_hysteresis(finding: Dict[str, Any]) -> bool:
    """Evalúa si un hallazgo requiere histéresis 2-de-2 (CRITICAL/HIGH o CTEM P0/P1)."""
    sev = str(finding.get("severity") or "").strip().upper()
    ctem_prio = str(finding.get("ctem_priority") or "").strip().upper()
    return sev in HYSTERESIS_SEVERITIES or ctem_prio in ("P0", "P1")


def _infer_existing_lifecycle(doc: Dict[str, Any]) -> str:
    explicit = str(doc.get("lifecycle_status") or "").strip().upper()
    if explicit in VALID_LIFECYCLE_STATUSES:
        return explicit
    status_val = str(doc.get("status") or "OPEN").strip().upper()
    if status_val == "RESOLVED":
        return LIFECYCLE_AUTO_RESOLVED
    if status_val == "DISCARDED":
        return LIFECYCLE_DISCARDED_TRANSIENT
    return LIFECYCLE_CONFIRMED


def is_pending_ready_for_reverification(
    finding: Dict[str, Any],
    now_utc: Optional[datetime] = None,
    min_age_seconds: Optional[int] = None,
    force: bool = False,
) -> bool:
    """Evalúa si un hallazgo en PENDING_CONFIRMATION ya cumplió la ventana de re-verificación."""
    if str(finding.get("lifecycle_status") or "").strip().upper() != LIFECYCLE_PENDING:
        return False
    if force:
        return True

    threshold = get_reverify_window_seconds(min_age_seconds)
    if threshold <= 0:
        return True

    pending_dt = parse_iso_utc(finding.get("pending_since")) or parse_iso_utc(finding.get("first_seen_at"))
    if pending_dt is None:
        return True

    current_dt = _utc_now(now_utc)
    elapsed = (current_dt - pending_dt).total_seconds()
    return elapsed >= threshold


def apply_reverification_outcome(
    pending_finding: Dict[str, Any],
    confirmed_in_recheck: bool,
    updated_evidence: Optional[Dict[str, Any]] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Aplica el resultado de la 2da verificación sobre un hallazgo en PENDING_CONFIRMATION.

    - Confirmado -> promueve a CONFIRMED, emite FINDING_CONFIRMED (notifiable=True).
    - Limpio     -> descarta como DISCARDED_TRANSIENT, emite FINDING_DISCARDED_TRANSIENT (notifiable=False).
    """
    now_iso = _utc_now(now_utc).isoformat()
    doc = dict(pending_finding or {})
    code = str(doc.get("code") or "HIGH_RISK_FINDING").strip().upper()
    sev = str(doc.get("severity") or "HIGH").strip().upper()
    sub = normalize_canonical_asset(str(doc.get("canonical_asset") or doc.get("subdomain") or ""))
    finding_key = str(doc.get("finding_key") or doc.get("finding_id") or "")

    if confirmed_in_recheck:
        prev_count = int(doc.get("confirmation_count") or 1)
        doc.update(
            {
                "lifecycle_status": LIFECYCLE_CONFIRMED,
                "status": "OPEN",
                "confirmed_at": now_iso,
                "last_seen_at": now_iso,
                "consecutive_clean_scans": 0,
                "confirmation_count": prev_count + 1,
                "just_confirmed": True,
                "notifiable": True,
            }
        )
        if isinstance(updated_evidence, dict):
            doc["evidence"] = updated_evidence

        audit_event = {
            "event_type": "FINDING_CONFIRMED",
            "severity": sev,
            "subdomain": sub,
            "notifiable": True,
            "details": {
                "finding_key": finding_key,
                "code": code,
                "severity": sev,
                "ctem_priority": doc.get("ctem_priority"),
                "priority_reason": doc.get("priority_reason"),
                "subdomain": sub,
                "title": doc.get("title") or code,
                "category": doc.get("category"),
                "lifecycle_status": LIFECYCLE_CONFIRMED,
                "confirmation_count": doc["confirmation_count"],
                "notifiable": True,
            },
            "detected_at": now_iso,
        }
        return {
            "outcome": LIFECYCLE_CONFIRMED,
            "updated_finding": doc,
            "audit_event": audit_event,
            "should_notify": True,
        }

    doc.update(
        {
            "lifecycle_status": LIFECYCLE_DISCARDED_TRANSIENT,
            "status": "DISCARDED",
            "discarded_at": now_iso,
            "last_clean_scan_at": now_iso,
            "consecutive_clean_scans": int(doc.get("consecutive_clean_scans") or 0) + 1,
            "just_confirmed": False,
            "notifiable": False,
        }
    )
    audit_event = {
        "event_type": "FINDING_DISCARDED_TRANSIENT",
        "severity": "INFO",
        "subdomain": sub,
        "notifiable": False,
        "details": {
            "finding_key": finding_key,
            "code": code,
            "severity": sev,
            "subdomain": sub,
            "title": doc.get("title") or code,
            "lifecycle_status": LIFECYCLE_DISCARDED_TRANSIENT,
            "reason": "TRANSIENT_CLEAN_ON_REVERIFY",
            "notifiable": False,
        },
        "detected_at": now_iso,
    }
    return {
        "outcome": LIFECYCLE_DISCARDED_TRANSIENT,
        "updated_finding": doc,
        "audit_event": audit_event,
        "should_notify": False,
    }


def reconcile_findings_lifecycle(
    tenant_id: str,
    domain_id: str,
    existing_findings: List[Dict[str, Any]],
    current_findings: List[Dict[str, Any]],
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Reconcilia hallazgos previos vs. actuales aplicando deduplicación SHA256, histéresis 2-de-2 y auto-cierre.

    Función 100% pura y determinista (no accede a Firestore ni red).
    """
    now_iso = _utc_now(now_utc).isoformat()

    # 1. Indexar hallazgos previos del dominio por finding_key (compatible con docs legacy sin finding_key)
    existing_by_key: Dict[str, Dict[str, Any]] = {}
    for raw_prev in existing_findings or []:
        if not isinstance(raw_prev, dict):
            continue
        prev_domain = raw_prev.get("domain_id")
        if domain_id and prev_domain and prev_domain != domain_id:
            continue
        prev_copy = dict(raw_prev)
        prev_key = str(prev_copy.get("finding_key") or "").strip()
        if not prev_key:
            prev_key, prev_asset, prev_proof = build_finding_key_from_dict(tenant_id, prev_copy)
            prev_copy["finding_key"] = prev_key
            prev_copy.setdefault("canonical_asset", prev_asset)
            prev_copy.setdefault("proof_key", prev_proof)
        prev_doc_id = str(prev_copy.get("doc_id") or prev_copy.get("finding_id") or prev_key)
        prev_copy["doc_id"] = prev_doc_id
        existing_by_key[prev_key] = prev_copy

    # 2. Deduplicar hallazgos del escaneo actual por finding_key canónico
    current_by_key: Dict[str, Dict[str, Any]] = {}
    for raw_curr in current_findings or []:
        if not isinstance(raw_curr, dict):
            continue
        fkey, canonical_asset, proof_key = build_finding_key_from_dict(tenant_id, raw_curr)
        if fkey in current_by_key:
            continue
        enriched_curr = dict(raw_curr)
        enriched_curr["finding_key"] = fkey
        enriched_curr["canonical_asset"] = canonical_asset
        enriched_curr["proof_key"] = proof_key
        current_by_key[fkey] = enriched_curr

    upserts: List[Dict[str, Any]] = []
    active_findings: List[Dict[str, Any]] = []
    newly_pending: List[Dict[str, Any]] = []
    newly_confirmed: List[Dict[str, Any]] = []
    auto_resolved: List[Dict[str, Any]] = []
    discarded_transient: List[Dict[str, Any]] = []
    lifecycle_events: List[Dict[str, Any]] = []

    # 3. Procesar hallazgos presentes en el escaneo actual
    for fkey, curr in current_by_key.items():
        prev = existing_by_key.get(fkey)
        needs_hysteresis = _requires_hysteresis(curr)
        doc_id = prev["doc_id"] if prev else fkey
        prev_lifecycle = _infer_existing_lifecycle(prev) if prev else None

        base_doc = dict(curr)
        base_doc["doc_id"] = doc_id
        base_doc["finding_id"] = doc_id
        base_doc["finding_key"] = fkey
        base_doc["domain_id"] = domain_id

        # Caso A: Nuevo hallazgo (o reaparición tras cierre/descarte previo)
        if prev is None or prev_lifecycle in (LIFECYCLE_AUTO_RESOLVED, LIFECYCLE_DISCARDED_TRANSIENT):
            if needs_hysteresis:
                base_doc.update(
                    {
                        "lifecycle_status": LIFECYCLE_PENDING,
                        "status": "OPEN",
                        "first_seen_at": now_iso,
                        "last_seen_at": now_iso,
                        "pending_since": now_iso,
                        "consecutive_clean_scans": 0,
                        "confirmation_count": 1,
                        "just_confirmed": False,
                        "notifiable": False,
                    }
                )
                newly_pending.append(base_doc)
            else:
                base_doc.update(
                    {
                        "lifecycle_status": LIFECYCLE_CONFIRMED,
                        "status": "OPEN",
                        "first_seen_at": now_iso,
                        "last_seen_at": now_iso,
                        "confirmed_at": now_iso,
                        "consecutive_clean_scans": 0,
                        "confirmation_count": 1,
                        "just_confirmed": False,
                        "notifiable": False,
                    }
                )
            upserts.append(base_doc)
            active_findings.append(base_doc)
            continue

        # Caso B: Estaba en PENDING_CONFIRMATION y se confirma en 2do avistamiento
        if prev_lifecycle == LIFECYCLE_PENDING:
            prev_first = prev.get("first_seen_at") or now_iso
            prev_pending = prev.get("pending_since") or prev_first
            base_doc["first_seen_at"] = prev_first
            base_doc["pending_since"] = prev_pending
            base_doc["confirmation_count"] = int(prev.get("confirmation_count") or 1)
            outcome = apply_reverification_outcome(
                pending_finding=base_doc,
                confirmed_in_recheck=True,
                updated_evidence=curr.get("evidence"),
                now_utc=_utc_now(now_utc),
            )
            promoted = outcome["updated_finding"]
            upserts.append(promoted)
            active_findings.append(promoted)
            newly_confirmed.append(promoted)
            lifecycle_events.append(outcome["audit_event"])
            continue

        # Caso C: Ya estaba CONFIRMED -> sigue CONFIRMED y resetea consecutive_clean_scans a 0
        base_doc.update(
            {
                "lifecycle_status": LIFECYCLE_CONFIRMED,
                "status": "OPEN",
                "first_seen_at": prev.get("first_seen_at") or now_iso,
                "confirmed_at": prev.get("confirmed_at") or prev.get("first_seen_at") or now_iso,
                "last_seen_at": now_iso,
                "consecutive_clean_scans": 0,
                "confirmation_count": int(prev.get("confirmation_count") or 1),
                "just_confirmed": False,
                "notifiable": False,
            }
        )
        upserts.append(base_doc)
        active_findings.append(base_doc)

    # 4. Procesar hallazgos previos ausentes en el escaneo actual (auto-cierre / descarte transitorio)
    for fkey, prev in existing_by_key.items():
        if fkey in current_by_key:
            continue

        prev_lifecycle = _infer_existing_lifecycle(prev)
        if prev_lifecycle in (LIFECYCLE_AUTO_RESOLVED, LIFECYCLE_DISCARDED_TRANSIENT):
            continue

        # Caso D: Estaba en PENDING_CONFIRMATION y salió limpio -> descartar como transitorio
        if prev_lifecycle == LIFECYCLE_PENDING:
            outcome = apply_reverification_outcome(
                pending_finding=prev,
                confirmed_in_recheck=False,
                now_utc=_utc_now(now_utc),
            )
            discarded = outcome["updated_finding"]
            upserts.append(discarded)
            discarded_transient.append(discarded)
            lifecycle_events.append(outcome["audit_event"])
            continue

        # Caso E: Estaba CONFIRMED y desapareció -> incrementar consecutive_clean_scans
        next_clean = int(prev.get("consecutive_clean_scans") or 0) + 1
        updated_prev = dict(prev)
        updated_prev["consecutive_clean_scans"] = next_clean
        updated_prev["last_clean_scan_at"] = now_iso
        updated_prev["just_confirmed"] = False
        updated_prev["notifiable"] = False

        if next_clean >= AUTO_RESOLVE_CLEAN_SCANS_THRESHOLD:
            updated_prev["lifecycle_status"] = LIFECYCLE_AUTO_RESOLVED
            updated_prev["status"] = "RESOLVED"
            updated_prev["resolved_at"] = now_iso
            upserts.append(updated_prev)
            auto_resolved.append(updated_prev)

            sub = normalize_canonical_asset(
                str(updated_prev.get("canonical_asset") or updated_prev.get("subdomain") or "")
            )
            code = str(updated_prev.get("code") or "PERIMETER_FINDING").strip().upper()
            lifecycle_events.append(
                {
                    "event_type": "FINDING_AUTO_RESOLVED",
                    "severity": "INFO",
                    "subdomain": sub,
                    "notifiable": False,
                    "details": {
                        "finding_key": fkey,
                        "code": code,
                        "previous_severity": str(updated_prev.get("severity") or "MEDIUM").upper(),
                        "subdomain": sub,
                        "title": updated_prev.get("title") or code,
                        "lifecycle_status": LIFECYCLE_AUTO_RESOLVED,
                        "consecutive_clean_scans": next_clean,
                        "resolved_at": now_iso,
                        "notifiable": False,
                    },
                    "detected_at": now_iso,
                }
            )
        else:
            # 1 escaneo limpio: mantener abierto (CONFIRMED) para evitar falsos cierres
            updated_prev["lifecycle_status"] = LIFECYCLE_CONFIRMED
            updated_prev["status"] = "OPEN"
            upserts.append(updated_prev)

    return {
        "upserts": upserts,
        "active_findings": active_findings,
        "newly_pending": newly_pending,
        "newly_confirmed": newly_confirmed,
        "auto_resolved": auto_resolved,
        "discarded_transient": discarded_transient,
        "lifecycle_events": lifecycle_events,
    }


# =====================================================================
# 3. Diff Cronológico de Perímetro (Activos, SSL, Auth Surface y Hallazgos)
# =====================================================================

def _extract_ssl_signature(asset: Dict[str, Any]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Extrae (expiry, issuer, cert_type) desde campos SSL anidados o planos del activo."""
    ssl_obj = asset.get("ssl_certificate") if isinstance(asset.get("ssl_certificate"), dict) else {}

    expiry = (
        ssl_obj.get("valid_until")
        or ssl_obj.get("not_after")
        or ssl_obj.get("expiry_date")
        or ssl_obj.get("expires_at")
        or asset.get("ssl_valid_until")
        or asset.get("ssl_expiry")
        or asset.get("ssl_not_after")
        or asset.get("cert_expiry")
    )
    issuer = (
        ssl_obj.get("issuer")
        or ssl_obj.get("issuer_cn")
        or asset.get("ssl_issuer")
        or asset.get("cert_issuer")
    )
    cert_type = ssl_obj.get("cert_type") or asset.get("ssl_cert_type")

    norm_expiry = str(expiry).strip() if expiry not in (None, "") else None
    norm_issuer = str(issuer).strip() if issuer not in (None, "") else None
    norm_type = str(cert_type).strip().upper() if cert_type not in (None, "") else None
    return norm_expiry, norm_issuer, norm_type


def compute_perimeter_diff(
    previous_assets: List[Dict[str, Any]],
    current_assets: List[Dict[str, Any]],
    new_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Compara estado anterior vs actual de activos y hallazgos, devolviendo eventos de diff."""
    detected_at = datetime.now(timezone.utc).isoformat()
    events: List[Dict[str, Any]] = []

    prev_map: Dict[str, Dict[str, Any]] = {}
    for asset in previous_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        sub = _normalize_subdomain(asset)
        if sub:
            prev_map[sub] = asset

    curr_map: Dict[str, Dict[str, Any]] = {}
    for asset in current_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        sub = _normalize_subdomain(asset)
        if sub:
            curr_map[sub] = asset

    # 1. NEW_SUBDOMAIN (excluye estrictamente activos con is_wildcard=True)
    for sub in sorted(curr_map.keys()):
        curr = curr_map[sub]
        if sub not in prev_map and curr.get("dns_active", True):
            events.append(
                {
                    "event_type": "NEW_SUBDOMAIN",
                    "severity": "MEDIUM",
                    "subdomain": sub,
                    "notifiable": True,
                    "details": {
                        "subdomain": sub,
                        "ips": curr.get("ips") or [],
                        "cname": curr.get("cname"),
                        "sources": curr.get("sources") or [],
                    },
                    "detected_at": detected_at,
                }
            )

    # 2. REMOVED_SUBDOMAIN (desapareció del inventario o dejó de resolver en DNS)
    for sub in sorted(prev_map.keys()):
        prev = prev_map[sub]
        prev_was_active = prev.get("dns_active", True)
        if sub not in curr_map:
            events.append(
                {
                    "event_type": "REMOVED_SUBDOMAIN",
                    "severity": "LOW",
                    "subdomain": sub,
                    "notifiable": True,
                    "details": {
                        "subdomain": sub,
                        "reason": "REMOVED_FROM_INVENTORY",
                        "previous_ips": prev.get("ips") or [],
                    },
                    "detected_at": detected_at,
                }
            )
        elif prev_was_active and curr_map[sub].get("dns_active", True) is False:
            events.append(
                {
                    "event_type": "REMOVED_SUBDOMAIN",
                    "severity": "LOW",
                    "subdomain": sub,
                    "notifiable": True,
                    "details": {
                        "subdomain": sub,
                        "reason": "DNS_STOPPED_RESOLVING",
                        "previous_ips": prev.get("ips") or [],
                    },
                    "detected_at": detected_at,
                }
            )

    # 3. SSL_CHANGED (cambio en fecha de expiración, emisor o tipo Wildcard/Individual)
    for sub in sorted(set(prev_map.keys()).intersection(curr_map.keys())):
        prev_expiry, prev_issuer, prev_type = _extract_ssl_signature(prev_map[sub])
        curr_expiry, curr_issuer, curr_type = _extract_ssl_signature(curr_map[sub])

        expiry_changed = bool(prev_expiry and curr_expiry and prev_expiry != curr_expiry)
        issuer_changed = bool(prev_issuer and curr_issuer and prev_issuer != curr_issuer)
        type_changed = bool(prev_type and curr_type and prev_type != curr_type)

        if expiry_changed or issuer_changed or type_changed:
            events.append(
                {
                    "event_type": "SSL_CHANGED",
                    "severity": "MEDIUM",
                    "subdomain": sub,
                    "notifiable": True,
                    "details": {
                        "subdomain": sub,
                        "expiry_changed": expiry_changed,
                        "issuer_changed": issuer_changed,
                        "cert_type_changed": type_changed,
                        "previous_ssl": {
                            "expiry": prev_expiry,
                            "issuer": prev_issuer,
                            "cert_type": prev_type,
                        },
                        "current_ssl": {
                            "expiry": curr_expiry,
                            "issuer": curr_issuer,
                            "cert_type": curr_type,
                        },
                    },
                    "detected_at": detected_at,
                }
            )

    # 4. Superficie de Autenticación (nuevo panel expuesto o degradación de blindaje)
    for sub in sorted(curr_map.keys()):
        curr_auth = curr_map[sub].get("auth_surface")
        if not isinstance(curr_auth, dict):
            continue
        prev_auth = prev_map.get(sub, {}).get("auth_surface")
        prev_auth_dict = prev_auth if isinstance(prev_auth, dict) else {}

        curr_has_auth = bool(curr_auth.get("auth_surface_detected"))
        prev_has_auth = bool(prev_auth_dict.get("auth_surface_detected"))

        curr_panels = set(curr_auth.get("detected_panels") or [])
        prev_panels = set(prev_auth_dict.get("detected_panels") or [])
        newly_exposed_panels = sorted(list(curr_panels - prev_panels))

        # 4a. Nuevo panel de autenticación o ruta de login expuesta
        if (curr_has_auth and not prev_has_auth) or newly_exposed_panels:
            is_high_risk = (
                bool(curr_auth.get("exposed_over_http"))
                or bool(curr_auth.get("basic_auth_detected"))
                or not bool(curr_auth.get("waf_cdn_detected"))
            )
            events.append(
                {
                    "event_type": "NEW_AUTH_SURFACE_EXPOSED",
                    "severity": "HIGH" if is_high_risk else "MEDIUM",
                    "subdomain": sub,
                    "notifiable": True,
                    "details": {
                        "subdomain": sub,
                        "auth_type": curr_auth.get("auth_type"),
                        "new_panels": newly_exposed_panels,
                        "detected_panels": sorted(list(curr_panels)),
                        "exposed_over_http": bool(curr_auth.get("exposed_over_http")),
                        "waf_cdn_provider": curr_auth.get("waf_cdn_provider"),
                    },
                    "detected_at": detected_at,
                }
            )

        # 4b. Degradación de blindaje (pérdida de WAF/CDN, paso a HTTP o aparición de Origin IP Bypass)
        if prev_auth_dict:
            degradations: List[str] = []
            prev_waf = prev_auth_dict.get("waf_cdn_provider")
            curr_waf = curr_auth.get("waf_cdn_provider")
            if prev_waf and not curr_waf:
                degradations.append("WAF_CDN_LOST")

            if not bool(prev_auth_dict.get("exposed_over_http")) and bool(curr_auth.get("exposed_over_http")):
                degradations.append("DOWNGRADED_TO_HTTP")

            prev_bypass = bool((prev_auth_dict.get("origin_ip_bypass") or {}).get("confirmed"))
            curr_bypass = bool((curr_auth.get("origin_ip_bypass") or {}).get("confirmed"))
            if not prev_bypass and curr_bypass:
                degradations.append("ORIGIN_IP_BYPASS_APPEARED")

            if degradations:
                events.append(
                    {
                        "event_type": "AUTH_SHIELDING_DEGRADED",
                        "severity": "HIGH",
                        "subdomain": sub,
                        "notifiable": True,
                        "details": {
                            "subdomain": sub,
                            "degradations": degradations,
                            "previous_waf_cdn": prev_waf,
                            "current_waf_cdn": curr_waf,
                            "exposed_over_http": bool(curr_auth.get("exposed_over_http")),
                            "origin_ip_bypass_confirmed": curr_bypass,
                        },
                        "detected_at": detected_at,
                    }
                )

    # 5. NEW_HIGH_RISK_FINDING (respeta histéresis 2-de-2 en CRITICAL/HIGH y CTEM P0/P1)
    for finding in new_findings or []:
        if not _requires_hysteresis(finding):
            continue
        sev = str(finding.get("severity") or "HIGH").strip().upper()

        lifecycle = str(finding.get("lifecycle_status") or "").strip().upper() or None
        just_confirmed = finding.get("just_confirmed")

        # Si ya estaba CONFIRMED o acaba de emitirse vía FINDING_CONFIRMED, evitar duplicar NEW_HIGH_RISK_FINDING
        if lifecycle == LIFECYCLE_CONFIRMED and just_confirmed is not None:
            continue

        is_pending = lifecycle == LIFECYCLE_PENDING
        is_notifiable = False if is_pending else True

        code = str(finding.get("code") or "HIGH_RISK_FINDING").strip().upper()
        sub = str(finding.get("subdomain") or finding.get("target") or "").strip().lower().rstrip(".")
        details: Dict[str, Any] = {
            "code": code,
            "severity": sev,
            "subdomain": sub,
            "title": finding.get("title") or code,
            "category": finding.get("category"),
            "notifiable": is_notifiable,
        }
        if lifecycle:
            details["lifecycle_status"] = lifecycle
        if finding.get("finding_key"):
            details["finding_key"] = finding["finding_key"]
        if finding.get("ctem_priority"):
            details["ctem_priority"] = finding["ctem_priority"]
        if finding.get("priority_reason"):
            details["priority_reason"] = finding["priority_reason"]

        events.append(
            {
                "event_type": "NEW_HIGH_RISK_FINDING",
                "severity": sev,
                "subdomain": sub,
                "notifiable": is_notifiable,
                "lifecycle_status": lifecycle,
                "details": details,
                "detected_at": detected_at,
            }
        )

    return events


def persist_perimeter_diff_events(
    db: Any,
    tenant_id: str,
    diff_events: List[Dict[str, Any]],
    actor: str = "system",
    domain_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Persiste cada evento de diff como registro inmutable en tenants/{tenant_id}/audit_logs."""
    persisted: List[Dict[str, Any]] = []
    for event in diff_events or []:
        details = dict(event.get("details") or {})
        if domain_id:
            details["domain_id"] = domain_id
        details["severity"] = event.get("severity", "INFO")
        if event.get("subdomain"):
            details.setdefault("subdomain", event["subdomain"])

        entry = log_audit_event(
            db=db,
            tenant_id=tenant_id,
            event_type="PERIMETER_DIFF",
            actor=actor,
            action=event["event_type"],
            details=details,
        )
        persisted.append(entry)
    return persisted
