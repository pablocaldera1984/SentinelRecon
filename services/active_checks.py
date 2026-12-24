# services/active_checks.py
"""Cinco módulos de escaneo activo de solo lectura 100% deterministas (Cero IA).

Todos operan con timeouts estrictos y manejo seguro de excepciones para evitar falsos positivos:
1. Postura de Correo y DNS (SPF, DMARC, CAA, DNSSEC) sobre el dominio raíz.
2. Inventario SSL/TLS por activo no-wildcard (expiración, TLS version, emisor, Wildcard vs Individual).
3. Cabeceras de Seguridad HTTP (HSTS, CSP, X-Frame-Options y banners Server / X-Powered-By).
4. Vencimiento de dominio vía RDAP público sobre el dominio raíz.
5. Puertos Críticos Expuestos [22, 3306, 5432, 6379, 27017] con deduplicación de IPs (TCP <= 1.5s).
"""
import asyncio
import re
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import dns.exception
import dns.resolver
import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

DNS_TIMEOUT = 3.0
DNS_LIFETIME = 4.0
SSL_TIMEOUT = 4.0
HTTP_TIMEOUT = 4.0
RDAP_TIMEOUT = 4.0
TCP_PORT_TIMEOUT = 1.5

USER_AGENT = "SentinelRecon-ActiveReadOnly/2.5"

CRITICAL_PORTS: Tuple[int, ...] = (22, 3306, 5432, 6379, 27017)
DATABASE_PORTS: Dict[int, str] = {
    3306: "MySQL / MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}
SSH_PORT = 22

DEPRECATED_TLS_VERSIONS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
BANNER_VERSION_REGEX = re.compile(r"[a-zA-Z0-9._-]+\s*/\s*\d+(?:\.\d+)*")


def _clean_host(value: str) -> str:
    return (value or "").strip().lower().rstrip(".")


def _normalize_txt_record(rdata: Any) -> str:
    strings = getattr(rdata, "strings", None)
    if isinstance(strings, (list, tuple)) and strings:
        chunks = [
            chunk.decode("utf-8", errors="ignore") if isinstance(chunk, bytes) else str(chunk)
            for chunk in strings
        ]
        return "".join(chunks).strip().strip('"').strip("'")

    raw = rdata.to_text() if hasattr(rdata, "to_text") else str(rdata)
    quoted = re.findall(r'"([^"]*)"', raw)
    if quoted:
        return "".join(quoted).strip()
    return raw.strip().strip('"').strip("'")


def _query_dns_records(
    resolver: dns.resolver.Resolver,
    qname: str,
    rdtype: str,
) -> Tuple[str, List[Any]]:
    """Ejecuta consulta DNS diferenciando ausencia real (ABSENT) de falla de red (UNREACHABLE)."""
    try:
        answers = resolver.resolve(qname, rdtype)
        return "OK", list(answers)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return "ABSENT", []
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException):
        return "UNREACHABLE", []
    except Exception:
        return "UNREACHABLE", []


# =====================================================================
# 1. Postura de Correo y DNS (SPF, DMARC, CAA, DNSSEC)
# =====================================================================

def check_email_dns_posture(domain: str) -> Dict[str, Any]:
    """Evalúa SPF, DMARC (_dmarc.<dominio>), CAA y DNSSEC (DS/DNSKEY) de forma determinista."""
    clean_domain = _clean_host(domain)
    findings: List[Dict[str, Any]] = []

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = DNS_TIMEOUT
        resolver.lifetime = DNS_LIFETIME
    except Exception:
        return {
            "domain": clean_domain,
            "spf": {"present": False, "record": None, "query_status": "UNREACHABLE"},
            "dmarc": {"present": False, "policy": None, "record": None, "query_status": "UNREACHABLE"},
            "caa": {"present": False, "records": [], "query_status": "UNREACHABLE"},
            "dnssec": {"enabled": False, "has_ds": False, "has_dnskey": False, "query_status": "UNREACHABLE"},
            "findings": [],
        }

    # --- SPF ---
    txt_status, txt_records = _query_dns_records(resolver, clean_domain, "TXT")
    spf_record: Optional[str] = None
    if txt_status == "OK":
        for rdata in txt_records:
            val = _normalize_txt_record(rdata)
            if val.lower().startswith("v=spf1"):
                spf_record = val
                break

    spf_info = {
        "present": spf_record is not None,
        "record": spf_record,
        "query_status": txt_status,
    }
    if txt_status in ("OK", "ABSENT"):
        if not spf_record:
            findings.append(
                {
                    "code": "SPF_MISSING",
                    "severity": "HIGH",
                    "subdomain": clean_domain,
                    "evidence": {"domain": clean_domain, "record_type": "TXT/SPF"},
                    "summary": (
                        f"El dominio '{clean_domain}' no publica un registro SPF (v=spf1), "
                        "facilitando la suplantación de correo corporativo (spoofing/phishing)."
                    ),
                }
            )
        elif re.search(r"(?:^|\s)\+all(?:\s|$)", spf_record, re.IGNORECASE):
            findings.append(
                {
                    "code": "SPF_PERMISSIVE",
                    "severity": "HIGH",
                    "subdomain": clean_domain,
                    "evidence": {"domain": clean_domain, "spf_record": spf_record},
                    "summary": (
                        f"El registro SPF de '{clean_domain}' usa '+all', permitiendo que cualquier "
                        "servidor en internet envíe correos suplantando el dominio."
                    ),
                }
            )

    # --- DMARC ---
    dmarc_qname = f"_dmarc.{clean_domain}"
    dmarc_status, dmarc_records = _query_dns_records(resolver, dmarc_qname, "TXT")
    dmarc_record: Optional[str] = None
    dmarc_policy: Optional[str] = None

    if dmarc_status == "OK":
        for rdata in dmarc_records:
            val = _normalize_txt_record(rdata)
            if val.lower().startswith("v=dmarc1"):
                dmarc_record = val
                m_pol = re.search(r"\bp\s*=\s*([a-zA-Z]+)", val, re.IGNORECASE)
                if m_pol:
                    dmarc_policy = m_pol.group(1).lower()
                break

    dmarc_info = {
        "present": dmarc_record is not None,
        "policy": dmarc_policy,
        "record": dmarc_record,
        "query_status": dmarc_status,
    }
    if dmarc_status in ("OK", "ABSENT"):
        if not dmarc_record:
            findings.append(
                {
                    "code": "DMARC_MISSING",
                    "severity": "HIGH",
                    "subdomain": clean_domain,
                    "evidence": {"domain": clean_domain, "query": dmarc_qname},
                    "summary": (
                        f"El dominio '{clean_domain}' carece de registro DMARC en '{dmarc_qname}', "
                        "exponiendo a clientes y empleados a ataques de suplantación (spoofing/BEC)."
                    ),
                }
            )
        elif dmarc_policy == "none":
            findings.append(
                {
                    "code": "DMARC_POLICY_NONE",
                    "severity": "MEDIUM",
                    "subdomain": clean_domain,
                    "evidence": {
                        "domain": clean_domain,
                        "policy": "none",
                        "dmarc_record": dmarc_record,
                    },
                    "summary": (
                        f"El registro DMARC de '{clean_domain}' está en modo monitoreo (p=none) y "
                        "no bloquea ni envía a cuarentena correos falsificados."
                    ),
                }
            )

    # --- CAA ---
    caa_status, caa_records = _query_dns_records(resolver, clean_domain, "CAA")
    caa_values = [
        (r.to_text() if hasattr(r, "to_text") else str(r)).strip()
        for r in caa_records
    ]
    caa_info = {
        "present": len(caa_values) > 0,
        "records": caa_values,
        "query_status": caa_status,
    }
    if caa_status == "ABSENT" or (caa_status == "OK" and not caa_values):
        findings.append(
            {
                "code": "CAA_MISSING",
                "severity": "LOW",
                "subdomain": clean_domain,
                "evidence": {"domain": clean_domain, "record_type": "CAA"},
                "summary": (
                    f"El dominio '{clean_domain}' no declara registros CAA para restringir qué "
                    "Autoridades Certificadoras pueden emitir certificados SSL/TLS."
                ),
            }
        )

    # --- DNSSEC (DS / DNSKEY) ---
    ds_status, ds_records = _query_dns_records(resolver, clean_domain, "DS")
    dnskey_status, dnskey_records = _query_dns_records(resolver, clean_domain, "DNSKEY")
    has_ds = ds_status == "OK" and len(ds_records) > 0
    has_dnskey = dnskey_status == "OK" and len(dnskey_records) > 0
    dnssec_enabled = has_ds or has_dnskey

    dnssec_info = {
        "enabled": dnssec_enabled,
        "has_ds": has_ds,
        "has_dnskey": has_dnskey,
        "query_status": "OK" if (ds_status != "UNREACHABLE" or dnskey_status != "UNREACHABLE") else "UNREACHABLE",
    }
    if (
        not dnssec_enabled
        and ds_status in ("OK", "ABSENT")
        and dnskey_status in ("OK", "ABSENT")
    ):
        findings.append(
            {
                "code": "DNSSEC_DISABLED",
                "severity": "LOW",
                "subdomain": clean_domain,
                "evidence": {"domain": clean_domain, "has_ds": False, "has_dnskey": False},
                "summary": (
                    f"La zona DNS de '{clean_domain}' no tiene registros DS ni DNSKEY (DNSSEC deshabilitado), "
                    "sin validación criptográfica contra envenenamiento de caché DNS."
                ),
            }
        )

    return {
        "domain": clean_domain,
        "spf": spf_info,
        "dmarc": dmarc_info,
        "caa": caa_info,
        "dnssec": dnssec_info,
        "findings": findings,
    }


# =====================================================================
# 2. Inventario SSL/TLS por activo (puerto 443, solo no-wildcard)
# =====================================================================

def _extract_issuer_label(cert: x509.Certificate) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            val = str(attrs[0].value).strip()
            if val:
                return val
    return "Emisor desconocido"


def _extract_not_after_utc(cert: x509.Certificate) -> datetime:
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    dt_naive = cert.not_valid_after
    if dt_naive.tzinfo is None:
        return dt_naive.replace(tzinfo=timezone.utc)
    return dt_naive.astimezone(timezone.utc)


def _fetch_ssl_handshake(subdomain: str, port: int = 443, timeout: float = SSL_TIMEOUT) -> Optional[Tuple[bytes, str]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((subdomain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=subdomain) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version() or "UNKNOWN"
                if not der_cert:
                    return None
                return der_cert, tls_version
    except Exception:
        return None


def inspect_asset_ssl_tls(
    subdomain: str,
    port: int = 443,
    timeout: float = SSL_TIMEOUT,
) -> Dict[str, Any]:
    """Inspecciona certificado SSL/TLS en :443 clasificando Wildcard vs Individual y expiración."""
    clean_sub = _clean_host(subdomain)
    handshake = _fetch_ssl_handshake(clean_sub, port=port, timeout=timeout)
    if not handshake:
        return {
            "subdomain": clean_sub,
            "reachable": False,
            "has_ssl": False,
            "findings": [],
        }

    der_cert, tls_version = handshake
    try:
        cert = x509.load_der_x509_certificate(der_cert, default_backend())
    except Exception:
        return {
            "subdomain": clean_sub,
            "reachable": True,
            "has_ssl": False,
            "findings": [],
        }

    not_after = _extract_not_after_utc(cert)
    now_utc = datetime.now(timezone.utc)
    days_remaining = int((not_after - now_utc).total_seconds() // 86400)
    issuer = _extract_issuer_label(cert)

    cn_list = [
        str(attr.value).strip().lower()
        for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if str(attr.value).strip()
    ]
    san_list: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_list = [
            str(name).strip().lower()
            for name in san_ext.value.get_values_for_type(x509.DNSName)
            if str(name).strip()
        ]
    except x509.ExtensionNotFound:
        pass

    all_names = list(dict.fromkeys(san_list + cn_list))
    is_wildcard_cert = any(name.startswith("*.") for name in all_names)
    cert_type = "WILDCARD" if is_wildcard_cert else "INDIVIDUAL"

    findings: List[Dict[str, Any]] = []
    base_evidence = {
        "subdomain": clean_sub,
        "issuer": issuer,
        "tls_version": tls_version,
        "valid_until": not_after.isoformat(),
        "days_remaining": days_remaining,
        "cert_type": cert_type,
        "is_wildcard_cert": is_wildcard_cert,
    }

    if days_remaining < 0:
        findings.append(
            {
                "code": "SSL_EXPIRED",
                "severity": "CRITICAL",
                "subdomain": clean_sub,
                "evidence": base_evidence,
                "summary": (
                    f"El certificado SSL/TLS ({cert_type}) de '{clean_sub}' está vencido "
                    f"(hace {abs(days_remaining)} días; emisor: {issuer})."
                ),
            }
        )
    elif days_remaining <= 15:
        findings.append(
            {
                "code": "SSL_EXPIRING_CRITICAL",
                "severity": "CRITICAL",
                "subdomain": clean_sub,
                "evidence": base_evidence,
                "summary": (
                    f"El certificado SSL/TLS ({cert_type}) de '{clean_sub}' vence en {days_remaining} días "
                    f"(<= 15 días; emisor: {issuer})."
                ),
            }
        )
    elif days_remaining <= 30:
        findings.append(
            {
                "code": "SSL_EXPIRING_SOON",
                "severity": "HIGH",
                "subdomain": clean_sub,
                "evidence": base_evidence,
                "summary": (
                    f"El certificado SSL/TLS ({cert_type}) de '{clean_sub}' vence en {days_remaining} días "
                    f"(<= 30 días; emisor: {issuer})."
                ),
            }
        )

    if tls_version in DEPRECATED_TLS_VERSIONS:
        findings.append(
            {
                "code": "SSL_DEPRECATED_TLS",
                "severity": "HIGH",
                "subdomain": clean_sub,
                "evidence": base_evidence,
                "summary": (
                    f"El activo '{clean_sub}' negoció un protocolo criptográfico obsoleto ({tls_version} < TLSv1.2)."
                ),
            }
        )

    return {
        "subdomain": clean_sub,
        "reachable": True,
        "has_ssl": True,
        "cert_type": cert_type,
        "is_wildcard_cert": is_wildcard_cert,
        "issuer": issuer,
        "tls_version": tls_version,
        "valid_until": not_after.isoformat(),
        "days_remaining": days_remaining,
        "cn": cn_list,
        "san": san_list,
        "findings": findings,
    }


# =====================================================================
# 3. Cabeceras de Seguridad HTTP (activos web no-wildcard)
# =====================================================================

def check_http_security_headers(
    subdomain: str,
    timeout: float = HTTP_TIMEOUT,
) -> Dict[str, Any]:
    """Inspecciona HSTS, CSP, X-Frame-Options y fuga de versión en Server / X-Powered-By."""
    clean_sub = _clean_host(subdomain)
    headers_req = {"User-Agent": USER_AGENT}
    response: Optional[httpx.Response] = None
    probed_url: Optional[str] = None

    with httpx.Client(
        verify=False,
        follow_redirects=True,
        timeout=timeout,
        headers=headers_req,
    ) as client:
        for scheme in ("https", "http"):
            url = f"{scheme}://{clean_sub}"
            try:
                resp = client.head(url)
                if resp.status_code in (405, 501):
                    resp = client.get(url)
                response = resp
                probed_url = url
                break
            except Exception:
                continue

    if response is None:
        return {
            "subdomain": clean_sub,
            "reachable": False,
            "url": None,
            "missing_headers": [],
            "exposed_banners": {},
            "findings": [],
        }

    header_map = {k.lower(): v.strip() for k, v in response.headers.items()}
    required_headers = (
        ("strict-transport-security", "Strict-Transport-Security"),
        ("content-security-policy", "Content-Security-Policy"),
        ("x-frame-options", "X-Frame-Options"),
    )

    missing_headers: List[str] = []
    present_headers: List[str] = []
    for key_lower, display_name in required_headers:
        if header_map.get(key_lower):
            present_headers.append(display_name)
        else:
            missing_headers.append(display_name)

    exposed_banners: Dict[str, str] = {}
    server_val = header_map.get("server", "")
    if server_val and BANNER_VERSION_REGEX.search(server_val):
        exposed_banners["Server"] = server_val

    powered_by = header_map.get("x-powered-by", "")
    if powered_by:
        exposed_banners["X-Powered-By"] = powered_by

    findings: List[Dict[str, Any]] = []
    if missing_headers:
        sev = (
            "MEDIUM"
            if ("Strict-Transport-Security" in missing_headers or "Content-Security-Policy" in missing_headers)
            else "LOW"
        )
        findings.append(
            {
                "code": "HTTP_SECURITY_HEADERS_MISSING",
                "severity": sev,
                "subdomain": clean_sub,
                "evidence": {
                    "url": probed_url,
                    "status_code": response.status_code,
                    "missing_headers": missing_headers,
                    "present_headers": present_headers,
                },
                "summary": (
                    f"El activo web '{clean_sub}' omite cabeceras de endurecimiento HTTP: "
                    f"{', '.join(missing_headers)}."
                ),
            }
        )

    if exposed_banners:
        banner_list = [f"{k}: {v}" for k, v in exposed_banners.items()]
        findings.append(
            {
                "code": "HTTP_SERVER_BANNER_EXPOSED",
                "severity": "LOW",
                "subdomain": clean_sub,
                "evidence": {
                    "url": probed_url,
                    "exposed_banners": exposed_banners,
                },
                "summary": (
                    f"El activo web '{clean_sub}' expone información de versión/tecnología en cabeceras HTTP: "
                    f"{', '.join(banner_list)}."
                ),
            }
        )

    return {
        "subdomain": clean_sub,
        "reachable": True,
        "url": probed_url,
        "status_code": response.status_code,
        "missing_headers": missing_headers,
        "present_headers": present_headers,
        "exposed_banners": exposed_banners,
        "findings": findings,
    }


# =====================================================================
# 4. Vencimiento de Dominio vía RDAP (dominio raíz)
# =====================================================================

def _parse_iso_datetime_utc(raw_date: str) -> Optional[datetime]:
    if not raw_date or not isinstance(raw_date, str):
        return None
    cleaned = raw_date.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def check_domain_rdap_expiration(
    domain: str,
    timeout: float = RDAP_TIMEOUT,
) -> Dict[str, Any]:
    """Consulta RDAP público para obtener fecha de expiración y alertas <= 30 / <= 60 días."""
    clean_domain = _clean_host(domain)
    rdap_url = f"https://rdap.org/domain/{clean_domain}"

    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=timeout,
            headers={
                "Accept": "application/rdap+json, application/json",
                "User-Agent": USER_AGENT,
            },
        ) as client:
            resp = client.get(rdap_url)
            if resp.status_code != 200:
                return {
                    "domain": clean_domain,
                    "available": False,
                    "expiration_date": None,
                    "days_remaining": None,
                    "findings": [],
                }
            payload = resp.json()
    except Exception:
        return {
            "domain": clean_domain,
            "available": False,
            "expiration_date": None,
            "days_remaining": None,
            "findings": [],
        }

    events = payload.get("events") if isinstance(payload, dict) else None
    expiration_dt: Optional[datetime] = None
    if isinstance(events, list):
        for ev in events:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction") or "").strip().lower()
            if action == "expiration":
                expiration_dt = _parse_iso_datetime_utc(str(ev.get("eventDate") or ""))
                if expiration_dt:
                    break

    if expiration_dt is None:
        return {
            "domain": clean_domain,
            "available": False,
            "expiration_date": None,
            "days_remaining": None,
            "findings": [],
        }

    now_utc = datetime.now(timezone.utc)
    days_remaining = int((expiration_dt - now_utc).total_seconds() // 86400)
    findings: List[Dict[str, Any]] = []

    evidence = {
        "domain": clean_domain,
        "rdap_url": rdap_url,
        "expiration_date": expiration_dt.isoformat(),
        "days_remaining": days_remaining,
    }

    if days_remaining <= 30:
        findings.append(
            {
                "code": "DOMAIN_EXPIRING_HIGH",
                "severity": "HIGH",
                "subdomain": clean_domain,
                "evidence": evidence,
                "summary": (
                    f"El registro del dominio '{clean_domain}' vence en {days_remaining} días "
                    f"(fecha RDAP: {expiration_dt.date().isoformat()}), con riesgo alto de pérdida o secuestro del dominio."
                ),
            }
        )
    elif days_remaining <= 60:
        findings.append(
            {
                "code": "DOMAIN_EXPIRING_MEDIUM",
                "severity": "MEDIUM",
                "subdomain": clean_domain,
                "evidence": evidence,
                "summary": (
                    f"El registro del dominio '{clean_domain}' vence en {days_remaining} días "
                    f"(fecha RDAP: {expiration_dt.date().isoformat()}). Se recomienda programar la renovación."
                ),
            }
        )

    return {
        "domain": clean_domain,
        "available": True,
        "expiration_date": expiration_dt.isoformat(),
        "days_remaining": days_remaining,
        "findings": findings,
    }


# =====================================================================
# 5. Puertos Críticos Expuestos (TCP connect solo lectura, timeout <= 1.5s)
# =====================================================================

def _probe_tcp_port(ip: str, port: int, timeout: float = TCP_PORT_TIMEOUT) -> bool:
    bounded_timeout = min(float(timeout), 1.5)
    try:
        with socket.create_connection((ip, port), timeout=bounded_timeout):
            return True
    except Exception:
        return False


def check_critical_ports_exposed(
    ip_to_subdomains: Dict[str, List[str]],
    timeout: float = TCP_PORT_TIMEOUT,
) -> Dict[str, Any]:
    """Evalúa únicamente [22, 3306, 5432, 6379, 27017] sobre IPs deduplicadas (timeout <= 1.5s)."""
    dedup_map: Dict[str, List[str]] = {}
    for raw_ip, subs in (ip_to_subdomains or {}).items():
        clean_ip = str(raw_ip or "").strip()
        if not clean_ip:
            continue
        existing = dedup_map.setdefault(clean_ip, [])
        for s in subs or []:
            cs = _clean_host(s)
            if cs and cs not in existing:
                existing.append(cs)

    unique_ips = sorted(dedup_map.keys())
    if not unique_ips:
        return {
            "checked_ips": [],
            "ports_evaluated": list(CRITICAL_PORTS),
            "open_ports": [],
            "findings": [],
        }

    tasks: List[Tuple[str, int]] = [(ip, port) for ip in unique_ips for port in CRITICAL_PORTS]
    open_results: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    max_workers = min(16, max(1, len(tasks)))
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_probe_tcp_port, ip, port, min(timeout, 1.5)): (ip, port)
            for ip, port in tasks
        }
        for fut, (ip, port) in futures.items():
            try:
                is_open = bool(fut.result())
            except Exception:
                is_open = False
            if not is_open:
                continue

            affected_subs = dedup_map[ip]
            primary_target = affected_subs[0] if affected_subs else ip

            if port in DATABASE_PORTS:
                service = DATABASE_PORTS[port]
                open_results.append(
                    {"ip": ip, "port": port, "service": service, "subdomains": affected_subs}
                )
                findings.append(
                    {
                        "code": "CRITICAL_DB_PORT_EXPOSED",
                        "severity": "CRITICAL",
                        "subdomain": primary_target,
                        "evidence": {
                            "ip": ip,
                            "port": port,
                            "service": service,
                            "affected_subdomains": affected_subs,
                        },
                        "summary": (
                            f"Puerto de base de datos {port}/TCP ({service}) expuesto públicamente "
                            f"en la IP {ip} (activos: {', '.join(affected_subs) or ip})."
                        ),
                    }
                )
            elif port == SSH_PORT:
                open_results.append(
                    {"ip": ip, "port": port, "service": "SSH", "subdomains": affected_subs}
                )
                findings.append(
                    {
                        "code": "SSH_PORT_EXPOSED",
                        "severity": "HIGH",
                        "subdomain": primary_target,
                        "evidence": {
                            "ip": ip,
                            "port": port,
                            "service": "SSH",
                            "affected_subdomains": affected_subs,
                        },
                        "summary": (
                            f"Puerto administrativo SSH (22/TCP) expuesto públicamente en la IP {ip} "
                            f"(activos: {', '.join(affected_subs) or ip})."
                        ),
                    }
                )

    open_results.sort(key=lambda item: (item["ip"], item["port"]))
    return {
        "checked_ips": unique_ips,
        "ports_evaluated": list(CRITICAL_PORTS),
        "open_ports": open_results,
        "findings": findings,
    }


# =====================================================================
# Orquestador de los 5 módulos activos deterministas
# =====================================================================

async def run_active_checks_suite(
    fqdn: str,
    non_wildcard_assets: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Ejecuta en paralelo los 5 chequeos activos solo lectura sobre activos no-wildcard."""
    clean_fqdn = _clean_host(fqdn)

    # Extraer subdominios únicos no-wildcard e IPs únicas deduplicadas
    unique_subdomains: List[str] = []
    ip_to_subdomains: Dict[str, List[str]] = {}

    for asset in non_wildcard_assets or []:
        if asset.get("is_wildcard") is True:
            continue
        sub = _clean_host(asset.get("subdomain") or "")
        if not sub:
            continue
        if sub not in unique_subdomains:
            unique_subdomains.append(sub)
        for ip in asset.get("ips") or []:
            clean_ip = str(ip or "").strip()
            if clean_ip:
                ip_to_subdomains.setdefault(clean_ip, [])
                if sub not in ip_to_subdomains[clean_ip]:
                    ip_to_subdomains[clean_ip].append(sub)

    if clean_fqdn and clean_fqdn not in unique_subdomains:
        unique_subdomains.insert(0, clean_fqdn)

    sem = asyncio.Semaphore(8)

    async def _run_ssl(sub: str) -> Tuple[str, Dict[str, Any]]:
        async with sem:
            return sub, await asyncio.to_thread(inspect_asset_ssl_tls, sub)

    async def _run_http(sub: str) -> Tuple[str, Dict[str, Any]]:
        async with sem:
            return sub, await asyncio.to_thread(check_http_security_headers, sub)

    email_dns_res, rdap_res, ports_res, ssl_pairs, http_pairs = await asyncio.gather(
        asyncio.to_thread(check_email_dns_posture, clean_fqdn),
        asyncio.to_thread(check_domain_rdap_expiration, clean_fqdn),
        asyncio.to_thread(check_critical_ports_exposed, ip_to_subdomains),
        asyncio.gather(*[_run_ssl(sub) for sub in unique_subdomains]),
        asyncio.gather(*[_run_http(sub) for sub in unique_subdomains]),
    )

    ssl_by_subdomain: Dict[str, Dict[str, Any]] = {}
    http_by_subdomain: Dict[str, Dict[str, Any]] = {}
    raw_findings: List[Dict[str, Any]] = []

    raw_findings.extend(email_dns_res.get("findings") or [])
    raw_findings.extend(rdap_res.get("findings") or [])
    raw_findings.extend(ports_res.get("findings") or [])

    for sub, ssl_res in ssl_pairs:
        ssl_by_subdomain[sub] = {k: v for k, v in ssl_res.items() if k != "findings"}
        raw_findings.extend(ssl_res.get("findings") or [])

    for sub, http_res in http_pairs:
        http_by_subdomain[sub] = {k: v for k, v in http_res.items() if k != "findings"}
        raw_findings.extend(http_res.get("findings") or [])

    return {
        "domain": clean_fqdn,
        "email_dns": {k: v for k, v in email_dns_res.items() if k != "findings"},
        "rdap": {k: v for k, v in rdap_res.items() if k != "findings"},
        "ports": {k: v for k, v in ports_res.items() if k != "findings"},
        "ssl_by_subdomain": ssl_by_subdomain,
        "http_headers_by_subdomain": http_by_subdomain,
        "raw_findings": raw_findings,
    }
