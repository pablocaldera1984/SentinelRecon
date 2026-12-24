# modules/dangling_dns_scanner.py
"""Fase C: Endurecimiento de Dangling DNS (CNAME/NS/MX) y Cloud IP Takeover (RFC 9525).

Invariantes obligatorios:
- 100% Determinista (Cero IA).
- Solo Lectura Estricta: prohibido reclamar recursos huérfanos; conexiones TLS solo lectura
  (timeout <= 8s) y consultas DNS acotadas (timeout <= 5s).
- Exclusión Wildcard DNS: 0 consultas DNS y 0 conexiones TLS si is_wildcard == True.
- Cero retención de secretos ni PII: evidencia acotada a <= 4 KB y redactada en memoria.
"""
import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import dns.exception
import dns.rcode
import dns.resolver
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

from modules.auth_surface_scanner import MAX_EVIDENCE_BYTES, sanitize_evidence_payload
from modules.cloud_ip_ranges import CloudIPRangeIndex, get_cloud_ip_range_manager

TLS_TIMEOUT_SEC = 8.0
DNS_TIMEOUT_SEC = 3.0
DNS_LIFETIME_SEC = 4.0
MAX_CNAME_HOPS = 10

# Sufijos conocidos de servicios cloud/PaaS reclamables mediante CNAME huérfano
CLAIMABLE_CLOUD_CNAME_SUFFIXES: Tuple[Tuple[str, str], ...] = (
    # Microsoft Azure
    (".azurewebsites.net", "Azure"),
    (".cloudapp.azure.com", "Azure"),
    (".cloudapp.net", "Azure"),
    (".trafficmanager.net", "Azure"),
    (".blob.core.windows.net", "Azure"),
    (".azureedge.net", "Azure"),
    (".azurefd.net", "Azure"),
    (".azurecontainer.io", "Azure"),
    (".azure-api.net", "Azure"),
    (".azurecr.io", "Azure"),
    # AWS
    (".s3.amazonaws.com", "AWS"),
    (".s3-website.amazonaws.com", "AWS"),
    (".elasticbeanstalk.com", "AWS"),
    (".cloudfront.net", "AWS"),
    (".elb.amazonaws.com", "AWS"),
    # GCP
    (".storage.googleapis.com", "GCP"),
    (".ghs.googlehosted.com", "GCP"),
    # DigitalOcean
    (".ondigitalocean.app", "DigitalOcean"),
    # Otros PaaS/SaaS clásicos de takeover
    (".github.io", "GitHub Pages"),
    (".herokuapp.com", "Heroku"),
    (".herokudns.com", "Heroku"),
    (".myshopify.com", "Shopify"),
    (".pantheonsite.io", "Pantheon"),
    (".surge.sh", "Surge"),
)
AWS_S3_WEBSITE_REGION_RE = re.compile(r"\.s3-website[-.][a-z0-9-]+\.amazonaws\.com$", re.IGNORECASE)


def _clean_fqdn(value: str) -> str:
    return str(value or "").strip().lower().rstrip(".")


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# =====================================================================
# 1. Validación TLS/SNI Estricta por SAN dNSName (RFC 9525 — ignora CN)
# =====================================================================

def _is_valid_rfc9525_dnsname_pattern(pattern: str) -> bool:
    """Valida sintaxis estricta de un dNSName RFC 9525 (exacto o wildcard simple izquierdo)."""
    p = _clean_fqdn(pattern)
    if not p or " " in p or ".." in p or p.startswith(".") or _is_ip_literal(p):
        return False

    if "*" not in p:
        return all(bool(lbl) for lbl in p.split("."))

    # RFC 9525 §6.3: solo un wildcard, exclusivamente en la etiqueta izquierda completa
    if p.count("*") != 1:
        return False
    labels = p.split(".")
    if labels[0] != "*":
        return False
    # Exigir al menos 3 etiquetas (*.ejemplo.com); rechazar *.com / *
    if len(labels) < 3:
        return False
    if any(not lbl for lbl in labels[1:]):
        return False
    return True


def match_dnsname_rfc9525(hostname: str, pattern: str) -> bool:
    """Evalúa coincidencia de hostname contra un SAN dNSName según RFC 9525 §6.3.

    - Exact match case-insensitive.
    - Wildcard permitido SOLO como etiqueta completa más a la izquierda (*.ejemplo.com),
      coincidiendo con exactamente un nivel (api.ejemplo.com SÍ; ejemplo.com y a.b.ejemplo.com NO).
    - Rechaza wildcards inválidos (*.*.ejemplo.com, sub.*.ejemplo.com, *.com, parciales).
    """
    h = _clean_fqdn(hostname)
    p = _clean_fqdn(pattern)
    if not h or not p or " " in h or ".." in h or h.startswith(".") or _is_ip_literal(h):
        return False
    if not _is_valid_rfc9525_dnsname_pattern(p):
        return False

    if "*" not in p:
        return h == p

    h_labels = h.split(".")
    p_labels = p.split(".")
    if len(h_labels) != len(p_labels):
        return False
    if not h_labels[0]:
        return False
    return h_labels[1:] == p_labels[1:]


def _san_belongs_to_tenant_rfc9525(san_pattern: str, tenant_root_domains: List[str]) -> bool:
    """Determina si un dNSName SAN válido pertenece a alguno de los dominios raíz del tenant."""
    if not _is_valid_rfc9525_dnsname_pattern(san_pattern):
        return False
    p = _clean_fqdn(san_pattern)
    base = p[2:] if p.startswith("*.") else p

    for raw_root in tenant_root_domains or []:
        root = _clean_fqdn(raw_root)
        if not root:
            continue
        if base == root or base.endswith(f".{root}"):
            return True
    return False


def extract_san_dns_names_from_der(der_bytes: bytes) -> Dict[str, List[str]]:
    """Extrae SAN dNSName (autoritativo RFC 9525) y CN (solo informativo, jamás usado para match)."""
    cert = x509.load_der_x509_certificate(der_bytes, default_backend())

    san_dns_names: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for dns_name in san_ext.value.get_values_for_type(x509.DNSName):
            val = str(dns_name).strip().lower()
            if val and val not in san_dns_names:
                san_dns_names.append(val)
    except x509.ExtensionNotFound:
        pass

    cn_values: List[str] = []
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        val = str(attr.value).strip().lower()
        if val and val not in cn_values:
            cn_values.append(val)

    return {
        "san_dns_names": san_dns_names,
        "cn_values": cn_values,
    }


def verify_certificate_san_rfc9525(
    der_bytes: bytes,
    hostname: str,
    tenant_root_domains: List[str],
) -> Dict[str, Any]:
    """Evalúa un certificado X.509 estrictamente contra SAN dNSName (RFC 9525), ignorando CN."""
    extracted = extract_san_dns_names_from_der(der_bytes)
    san_names = extracted["san_dns_names"]
    clean_host = _clean_fqdn(hostname)

    hostname_matched = any(match_dnsname_rfc9525(clean_host, san) for san in san_names)
    tenant_matched = hostname_matched or any(
        _san_belongs_to_tenant_rfc9525(san, tenant_root_domains) for san in san_names
    )
    valid_sans = [san for san in san_names if _is_valid_rfc9525_dnsname_pattern(san)]
    third_party_san_detected = bool(valid_sans and not hostname_matched and not tenant_matched)

    return {
        "hostname": clean_host,
        "san_dns_names": san_names,
        "cn_values": extracted["cn_values"],
        "cn_ignored_per_rfc9525": True,
        "san_matched": hostname_matched,
        "tenant_san_matched": tenant_matched,
        "third_party_san_detected": third_party_san_detected,
    }


def _fetch_tls_der_on_ip(
    ip: str,
    sni_hostname: str,
    port: int = 443,
    timeout: float = TLS_TIMEOUT_SEC,
) -> Optional[bytes]:
    """Conecta por TCP/TLS solo lectura a (ip, 443) con SNI=sni_hostname y obtiene el DER."""
    bounded_timeout = min(float(timeout), TLS_TIMEOUT_SEC)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((ip, port), timeout=bounded_timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni_hostname) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                return der_cert if der_cert else None
    except Exception:
        return None


# =====================================================================
# 2. Adaptador DNS Solo Lectura Inyectable (dnspython / Mockable Offline)
# =====================================================================

class DNSLookupAdapter:
    """Encapsula consultas DNS read-only (A, AAAA, CNAME, NS, SOA, MX, TXT) con manejo de rcodes."""

    def __init__(
        self,
        timeout: float = DNS_TIMEOUT_SEC,
        lifetime: float = DNS_LIFETIME_SEC,
    ) -> None:
        self.timeout = min(float(timeout), 5.0)
        self.lifetime = min(float(lifetime), 5.0)

    def _build_resolver(self) -> dns.resolver.Resolver:
        res = dns.resolver.Resolver()
        res.timeout = self.timeout
        res.lifetime = self.lifetime
        return res

    def resolve_records(self, qname: str, rdtype: str) -> Tuple[str, List[Any]]:
        """Retorna (status, values) donde status in {OK, NXDOMAIN, NO_ANSWER, SERVFAIL, REFUSED, UNREACHABLE}."""
        clean_qname = _clean_fqdn(qname)
        if not clean_qname:
            return "NXDOMAIN", []

        try:
            resolver = self._build_resolver()
            # Para CNAME, no seguir automáticamente; queremos inspeccionar salto a salto
            answers = resolver.resolve(clean_qname, rdtype, raise_on_no_answer=True)
            values: List[Any] = []
            for rdata in answers:
                if rdtype == "TXT":
                    strings = getattr(rdata, "strings", None)
                    if isinstance(strings, (list, tuple)) and strings:
                        txt = "".join(
                            c.decode("utf-8", errors="ignore") if isinstance(c, bytes) else str(c)
                            for c in strings
                        ).strip()
                    else:
                        txt = str(rdata.to_text() if hasattr(rdata, "to_text") else rdata).strip().strip('"')
                    if txt:
                        values.append(txt)
                elif rdtype == "MX":
                    exchange = _clean_fqdn(str(getattr(rdata, "exchange", "")))
                    pref = int(getattr(rdata, "preference", 0))
                    values.append({"preference": pref, "exchange": exchange})
                elif rdtype in ("CNAME", "NS"):
                    target = _clean_fqdn(str(getattr(rdata, "target", rdata.to_text())))
                    if target:
                        values.append(target)
                elif rdtype in ("A", "AAAA"):
                    addr = str(getattr(rdata, "address", rdata.to_text())).strip()
                    if addr:
                        values.append(addr)
                else:
                    values.append(str(rdata.to_text() if hasattr(rdata, "to_text") else rdata).strip())
            return ("OK", values) if values else ("NO_ANSWER", [])
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN", []
        except dns.resolver.NoAnswer:
            return "NO_ANSWER", []
        except dns.resolver.NoNameservers as exc:
            msg = str(exc).upper()
            if "REFUSED" in msg:
                return "REFUSED", []
            if "SERVFAIL" in msg:
                return "SERVFAIL", []
            return "UNREACHABLE", []
        except (dns.exception.Timeout, dns.exception.DNSException, OSError):
            return "UNREACHABLE", []
        except Exception:
            return "UNREACHABLE", []


# =====================================================================
# 3. Cloud IP Takeover (AWS, GCP, Azure, DigitalOcean + RFC 9525 SAN)
# =====================================================================

def check_cloud_ip_takeover(
    subdomain: str,
    resolved_ips: List[str],
    tenant_root_domains: List[str],
    cloud_index: Optional[CloudIPRangeIndex] = None,
    is_wildcard: bool = False,
    tls_fetcher: Optional[Callable[[str, str], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Evalúa Cloud IP Takeover cuando A/AAAA apunta a AWS, GCP, Azure o DigitalOcean."""
    clean_sub = _clean_fqdn(subdomain)
    checked_at = datetime.now(timezone.utc).isoformat()

    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "cloud_ips_checked": [],
            "findings": [],
            "checked_at": checked_at,
        }

    index = cloud_index if cloud_index is not None else get_cloud_ip_range_manager().index
    fetch_der = tls_fetcher if tls_fetcher is not None else _fetch_tls_der_on_ip

    normalized_roots = list(dict.fromkeys(_clean_fqdn(d) for d in (tenant_root_domains or []) if _clean_fqdn(d)))
    if not normalized_roots and clean_sub:
        normalized_roots = [clean_sub]

    unique_ips = list(dict.fromkeys(str(ip).strip() for ip in (resolved_ips or []) if str(ip).strip()))
    cloud_ips_checked: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for ip in unique_ips:
        cloud_meta = index.classify_ip(ip)
        if not cloud_meta:
            continue

        cloud_ips_checked.append(cloud_meta)
        der_bytes = fetch_der(ip, clean_sub)
        if not der_bytes:
            continue

        try:
            san_eval = verify_certificate_san_rfc9525(der_bytes, clean_sub, normalized_roots)
        except Exception:
            continue

        if san_eval["third_party_san_detected"]:
            evidence = sanitize_evidence_payload(
                {
                    "subdomain": clean_sub,
                    "ip": ip,
                    "ip_version": cloud_meta["ip_version"],
                    "cloud_provider": cloud_meta["provider"],
                    "cloud_region": cloud_meta["region"],
                    "cloud_service": cloud_meta["service"],
                    "cidr": cloud_meta["cidr"],
                    "observed_san_dns_names": san_eval["san_dns_names"][:10],
                    "rfc9525_san_matched": False,
                    "cn_ignored_per_rfc9525": True,
                },
                max_bytes=MAX_EVIDENCE_BYTES,
            )
            findings.append(
                {
                    "code": "CLOUD_IP_TAKEOVER",
                    "severity": "CRITICAL",
                    "subdomain": clean_sub,
                    "evidence": evidence,
                    "summary": (
                        f"El subdominio '{clean_sub}' apunta a la IP {ip} de {cloud_meta['provider']} "
                        f"({cloud_meta['region']} / {cloud_meta['service']}), la cual sirve un certificado TLS "
                        f"con SAN dNSName de terceros ({', '.join(san_eval['san_dns_names'][:4])}) sin coincidencia "
                        f"RFC 9525 para el tenant (posible IP reciclada asignada a terceros)."
                    ),
                }
            )

    return {
        "subdomain": clean_sub,
        "status": "ALERT" if findings else "OK",
        "cloud_ips_checked": cloud_ips_checked,
        "findings": findings,
        "checked_at": checked_at,
    }


# =====================================================================
# 4. Resolución Recursiva CNAME + Salvaguarda Azure asuid.<subdominio>
# =====================================================================

def classify_claimable_cloud_cname(hostname: str) -> Optional[Tuple[str, str]]:
    """Retorna (provider, suffix) si el hostname pertenece a un servicio cloud reclamable."""
    clean = _clean_fqdn(hostname)
    if not clean:
        return None
    for suffix, provider in CLAIMABLE_CLOUD_CNAME_SUFFIXES:
        if clean.endswith(suffix):
            return provider, suffix
    if AWS_S3_WEBSITE_REGION_RE.search(clean):
        return "AWS", ".s3-website.*.amazonaws.com"
    return None


def _check_azure_domain_verification_safeguard(
    subdomain: str,
    dns_adapter: DNSLookupAdapter,
) -> Dict[str, Any]:
    """Verifica presencia de TXT asuid.<subdominio> o _dnsauth.<subdominio> (anti-falso positivo Azure)."""
    clean_sub = _clean_fqdn(subdomain)
    for prefix in ("asuid", "_dnsauth"):
        qname = f"{prefix}.{clean_sub}"
        txt_status, txt_values = dns_adapter.resolve_records(qname, "TXT")
        if txt_status == "OK" and len(txt_values) > 0:
            # Jamás almacenar el valor crudo del token de verificación (Invariante #4)
            return {
                "safeguard_detected": True,
                "safeguard_type": "AZURE_DOMAIN_VERIFICATION_TXT",
                "safeguard_record": qname,
                "records_count": len(txt_values),
            }
    return {
        "safeguard_detected": False,
        "safeguard_type": None,
        "safeguard_record": None,
        "records_count": 0,
    }


def check_dangling_cname(
    subdomain: str,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    is_wildcard: bool = False,
    max_hops: int = MAX_CNAME_HOPS,
) -> Dict[str, Any]:
    """Resuelve cadena CNAME recursiva (anti-bucle) y detecta takeover con salvaguarda Azure."""
    clean_sub = _clean_fqdn(subdomain)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "cname_chain": [],
            "loop_detected": False,
            "findings": [],
        }

    adapter = dns_adapter or DNSLookupAdapter()
    chain: List[str] = [clean_sub]
    visited: Set[str] = {clean_sub}
    current = clean_sub
    loop_detected = False
    max_hops_exceeded = False
    hop_nxdomain = False

    for _ in range(max(1, int(max_hops))):
        cname_status, cname_targets = adapter.resolve_records(current, "CNAME")
        if cname_status == "OK" and cname_targets:
            next_target = _clean_fqdn(cname_targets[0])
            if not next_target:
                break
            if next_target in visited:
                chain.append(next_target)
                loop_detected = True
                break
            chain.append(next_target)
            visited.add(next_target)
            current = next_target
        elif cname_status == "NXDOMAIN" and len(chain) > 1:
            hop_nxdomain = True
            break
        else:
            break
    else:
        # Verificar si aún existe un salto adicional tras alcanzar max_hops
        extra_status, extra_targets = adapter.resolve_records(current, "CNAME")
        if extra_status == "OK" and extra_targets:
            max_hops_exceeded = True

    if len(chain) <= 1:
        return {
            "subdomain": clean_sub,
            "status": "NO_CNAME",
            "cname_chain": chain,
            "loop_detected": False,
            "max_hops_exceeded": False,
            "findings": [],
        }

    terminal = chain[-1]
    resolved_ips: List[str] = []
    terminal_status = "LOOP" if loop_detected else ("MAX_HOPS_EXCEEDED" if max_hops_exceeded else "UNKNOWN")

    if not loop_detected and not max_hops_exceeded:
        if hop_nxdomain:
            terminal_status = "NXDOMAIN"
        else:
            a_status, a_vals = adapter.resolve_records(terminal, "A")
            aaaa_status, aaaa_vals = adapter.resolve_records(terminal, "AAAA")
            resolved_ips = list(dict.fromkeys((a_vals or []) + (aaaa_vals or [])))

            if resolved_ips:
                terminal_status = "RESOLVED"
            elif a_status == "NXDOMAIN" or aaaa_status == "NXDOMAIN":
                terminal_status = "NXDOMAIN"
            elif a_status == "NO_ANSWER" and aaaa_status in ("NO_ANSWER", "NXDOMAIN", "UNREACHABLE"):
                terminal_status = "NO_ANSWER"
            else:
                terminal_status = "UNREACHABLE"

    # Buscar si algún target de la cadena pertenece a un servicio cloud reclamable
    matched_provider: Optional[str] = None
    matched_suffix: Optional[str] = None
    for hop in chain[1:]:
        match = classify_claimable_cloud_cname(hop)
        if match:
            matched_provider, matched_suffix = match
            break

    findings: List[Dict[str, Any]] = []
    is_dangling_terminal = terminal_status == "NXDOMAIN" or (
        terminal_status == "NO_ANSWER" and matched_provider is not None
    )

    if is_dangling_terminal:
        safeguard_info = {
            "safeguard_detected": False,
            "safeguard_type": None,
            "safeguard_record": None,
        }
        if matched_provider == "Azure":
            safeguard_info = _check_azure_domain_verification_safeguard(clean_sub, adapter)

        evidence = sanitize_evidence_payload(
            {
                "subdomain": clean_sub,
                "cname_chain": chain,
                "terminal_target": terminal,
                "terminal_status": terminal_status,
                "cloud_provider": matched_provider,
                "claimable_suffix": matched_suffix,
                "safeguard_detected": safeguard_info["safeguard_detected"],
                "safeguard_type": safeguard_info["safeguard_type"],
                "safeguard_record": safeguard_info["safeguard_record"],
            },
            max_bytes=MAX_EVIDENCE_BYTES,
        )

        if matched_provider == "Azure" and safeguard_info["safeguard_detected"]:
            # Salvaguarda asuid.<subdominio> presente -> degradar severidad y documentar mitigación
            findings.append(
                {
                    "code": "DANGLING_CNAME_MITIGATED",
                    "severity": "HIGH",
                    "subdomain": clean_sub,
                    "evidence": evidence,
                    "summary": (
                        f"CNAME huérfano en '{clean_sub}' hacia '{terminal}' ({terminal_status}, Azure), "
                        f"mitigado parcialmente por salvaguarda de verificación TXT '{safeguard_info['safeguard_record']}'. "
                        "Debe eliminarse el registro CNAME obsoleto para cerrar el riesgo residual."
                    ),
                }
            )
        elif matched_provider is not None:
            # Takeover confirmable en servicio cloud sin salvaguarda -> CRITICAL
            findings.append(
                {
                    "code": "DANGLING_CNAME_TAKEOVER",
                    "severity": "CRITICAL",
                    "subdomain": clean_sub,
                    "evidence": evidence,
                    "summary": (
                        f"CNAME huérfano crítico en '{clean_sub}' apuntando a '{terminal}' "
                        f"({matched_provider}, {terminal_status}) sin salvaguarda de propiedad verificada."
                    ),
                }
            )
        else:
            # CNAME apuntando a dominio NXDOMAIN genérico -> HIGH (pendiente validación de propiedad)
            findings.append(
                {
                    "code": "DANGLING_CNAME_MITIGATED",
                    "severity": "HIGH",
                    "subdomain": clean_sub,
                    "evidence": evidence,
                    "summary": (
                        f"CNAME huérfano en '{clean_sub}' resolviendo a '{terminal}' ({terminal_status}). "
                        "Pendiente validación de propiedad del dominio destino; eliminar el CNAME si está en desuso."
                    ),
                }
            )

    return {
        "subdomain": clean_sub,
        "status": terminal_status,
        "cname_chain": chain,
        "terminal_target": terminal,
        "resolved_ips": resolved_ips,
        "cloud_provider": matched_provider,
        "loop_detected": loop_detected,
        "max_hops_exceeded": max_hops_exceeded,
        "findings": findings,
    }


# =====================================================================
# 5. Delegación NS Huérfana (CRITICAL) y Registros MX Huérfanos (HIGH)
# =====================================================================

def check_dangling_ns(
    subdomain: str,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    is_wildcard: bool = False,
) -> Dict[str, Any]:
    """Detecta delegaciones NS huérfanas (NS en NXDOMAIN o subzona SERVFAIL/REFUSED) -> CRITICAL."""
    clean_sub = _clean_fqdn(subdomain)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "nameservers": [],
            "orphan_nameservers": [],
            "findings": [],
        }

    adapter = dns_adapter or DNSLookupAdapter()
    ns_status, ns_hosts = adapter.resolve_records(clean_sub, "NS")
    if ns_status != "OK" or not ns_hosts:
        return {
            "subdomain": clean_sub,
            "status": ns_status,
            "nameservers": [],
            "orphan_nameservers": [],
            "findings": [],
        }

    orphan_ns: List[str] = []
    reasons: List[str] = []
    for ns_host in ns_hosts:
        a_status, a_vals = adapter.resolve_records(ns_host, "A")
        aaaa_status, aaaa_vals = adapter.resolve_records(ns_host, "AAAA")
        if not a_vals and not aaaa_vals and (a_status == "NXDOMAIN" or aaaa_status == "NXDOMAIN"):
            if ns_host not in orphan_ns:
                orphan_ns.append(ns_host)
                if "NS_HOST_NXDOMAIN" not in reasons:
                    reasons.append("NS_HOST_NXDOMAIN")

    # Evaluar autoridad de la subzona (SOA SERVFAIL / REFUSED consistente con delegación huérfana)
    soa_status, _ = adapter.resolve_records(clean_sub, "SOA")
    lame_delegation = soa_status in ("SERVFAIL", "REFUSED")
    if lame_delegation:
        reasons.append(f"SOA_{soa_status}")

    findings: List[Dict[str, Any]] = []
    if orphan_ns or lame_delegation:
        evidence = sanitize_evidence_payload(
            {
                "subdomain": clean_sub,
                "nameservers": ns_hosts[:10],
                "orphan_nameservers": orphan_ns[:10],
                "soa_status": soa_status,
                "reasons": reasons,
            },
            max_bytes=MAX_EVIDENCE_BYTES,
        )
        findings.append(
            {
                "code": "DANGLING_NS",
                "severity": "CRITICAL",
                "subdomain": clean_sub,
                "evidence": evidence,
                "summary": (
                    f"Delegación NS huérfana en '{clean_sub}' "
                    f"(NS afectados: {', '.join(orphan_ns or ns_hosts[:4])}; causas: {', '.join(reasons)}). "
                    "Impacto crítico: riesgo de secuestro total de la subzona DNS."
                ),
            }
        )

    return {
        "subdomain": clean_sub,
        "status": "ALERT" if findings else "OK",
        "nameservers": ns_hosts,
        "orphan_nameservers": orphan_ns,
        "soa_status": soa_status,
        "findings": findings,
    }


def check_dangling_mx(
    subdomain: str,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    is_wildcard: bool = False,
) -> Dict[str, Any]:
    """Detecta registros MX apuntando a destinos NXDOMAIN / infraestructura inexistente -> HIGH."""
    clean_sub = _clean_fqdn(subdomain)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "mx_targets": [],
            "orphan_mx_targets": [],
            "findings": [],
        }

    adapter = dns_adapter or DNSLookupAdapter()
    mx_status, mx_records = adapter.resolve_records(clean_sub, "MX")
    if mx_status != "OK" or not mx_records:
        return {
            "subdomain": clean_sub,
            "status": mx_status,
            "mx_targets": [],
            "orphan_mx_targets": [],
            "findings": [],
        }

    mx_targets: List[str] = []
    orphan_mx: List[str] = []

    for rec in mx_records:
        exchange = _clean_fqdn(rec.get("exchange", "") if isinstance(rec, dict) else str(rec))
        # Ignorar RFC 7505 Null MX ("0 .")
        if not exchange or exchange == ".":
            continue
        if exchange not in mx_targets:
            mx_targets.append(exchange)

        a_status, a_vals = adapter.resolve_records(exchange, "A")
        aaaa_status, aaaa_vals = adapter.resolve_records(exchange, "AAAA")
        if a_vals or aaaa_vals:
            continue

        # Si el target MX tiene CNAME, seguirlo para evaluar si el destino final es NXDOMAIN
        if a_status != "NXDOMAIN":
            cname_res = check_dangling_cname(exchange, dns_adapter=adapter, is_wildcard=False)
            if cname_res.get("status") == "NXDOMAIN" and exchange not in orphan_mx:
                orphan_mx.append(exchange)
                continue

        if a_status == "NXDOMAIN" or aaaa_status == "NXDOMAIN":
            if exchange not in orphan_mx:
                orphan_mx.append(exchange)

    findings: List[Dict[str, Any]] = []
    if orphan_mx:
        evidence = sanitize_evidence_payload(
            {
                "subdomain": clean_sub,
                "mx_targets": mx_targets[:10],
                "orphan_mx_targets": orphan_mx[:10],
            },
            max_bytes=MAX_EVIDENCE_BYTES,
        )
        findings.append(
            {
                "code": "DANGLING_MX",
                "severity": "HIGH",
                "subdomain": clean_sub,
                "evidence": evidence,
                "summary": (
                    f"El dominio/subzona '{clean_sub}' publica registros MX apuntando a infraestructura inexistente "
                    f"(NXDOMAIN: {', '.join(orphan_mx[:5])}), exponiendo la recepción de correo a interceptación."
                ),
            }
        )

    return {
        "subdomain": clean_sub,
        "status": "ALERT" if findings else "OK",
        "mx_targets": mx_targets,
        "orphan_mx_targets": orphan_mx,
        "findings": findings,
    }


# =====================================================================
# 6. Auditoría Consolidada por Activo y Batch Async para Orquestador
# =====================================================================

def audit_dangling_dns_and_cloud_ip(
    subdomain: str,
    tenant_root_domains: List[str],
    resolved_ips: Optional[List[str]] = None,
    is_wildcard: bool = False,
    cloud_index: Optional[CloudIPRangeIndex] = None,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    tls_fetcher: Optional[Callable[[str, str], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Ejecuta en conjunto CNAME recursivo, NS huérfano, MX huérfano y Cloud IP Takeover (RFC 9525)."""
    clean_sub = _clean_fqdn(subdomain)
    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "findings": [],
        }

    adapter = dns_adapter or DNSLookupAdapter()
    cname_res = check_dangling_cname(clean_sub, dns_adapter=adapter, is_wildcard=False)
    ns_res = check_dangling_ns(clean_sub, dns_adapter=adapter, is_wildcard=False)
    mx_res = check_dangling_mx(clean_sub, dns_adapter=adapter, is_wildcard=False)

    # Reunir IPs A/AAAA conocidas + resueltas desde DNS/CNAME para evaluar Cloud IP Takeover
    combined_ips: List[str] = list(resolved_ips or [])
    for ip in cname_res.get("resolved_ips") or []:
        if ip not in combined_ips:
            combined_ips.append(ip)
    if not combined_ips:
        _, a_ips = adapter.resolve_records(clean_sub, "A")
        _, aaaa_ips = adapter.resolve_records(clean_sub, "AAAA")
        for ip in (a_ips or []) + (aaaa_ips or []):
            if ip not in combined_ips:
                combined_ips.append(ip)

    cloud_res = check_cloud_ip_takeover(
        subdomain=clean_sub,
        resolved_ips=combined_ips,
        tenant_root_domains=tenant_root_domains,
        cloud_index=cloud_index,
        is_wildcard=False,
        tls_fetcher=tls_fetcher,
    )

    all_findings: List[Dict[str, Any]] = []
    for sub_res in (ns_res, cname_res, mx_res, cloud_res):
        all_findings.extend(sub_res.get("findings") or [])

    return {
        "subdomain": clean_sub,
        "status": "ALERT" if all_findings else "OK",
        "cname": cname_res,
        "ns": ns_res,
        "mx": mx_res,
        "cloud_ip": cloud_res,
        "findings": all_findings,
    }


async def run_dangling_dns_and_cloud_takeover_batch(
    non_wildcard_assets: List[Dict[str, Any]],
    tenant_root_domains: List[str],
    cloud_index: Optional[CloudIPRangeIndex] = None,
    dns_adapter: Optional[DNSLookupAdapter] = None,
    tls_fetcher: Optional[Callable[[str, str], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """Ejecuta auditoría de Fase C en paralelo y de forma acotada sobre activos no-wildcard."""
    sem = asyncio.Semaphore(8)

    async def _run_one(asset: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        sub = _clean_fqdn(asset.get("subdomain") or "")
        is_wc = asset.get("is_wildcard") is True
        ips = [str(ip).strip() for ip in (asset.get("ips") or []) if str(ip).strip()]
        async with sem:
            res = await asyncio.to_thread(
                audit_dangling_dns_and_cloud_ip,
                sub,
                tenant_root_domains,
                ips,
                is_wc,
                cloud_index,
                dns_adapter,
                tls_fetcher,
            )
            return sub, res

    valid_assets = [a for a in (non_wildcard_assets or []) if _clean_fqdn(a.get("subdomain") or "")]
    pairs = await asyncio.gather(*[_run_one(a) for a in valid_assets])

    by_subdomain: Dict[str, Dict[str, Any]] = {}
    raw_findings: List[Dict[str, Any]] = []
    for sub, res in pairs:
        by_subdomain[sub] = {k: v for k, v in res.items() if k != "findings"}
        raw_findings.extend(res.get("findings") or [])

    return {
        "by_subdomain": by_subdomain,
        "raw_findings": raw_findings,
    }
