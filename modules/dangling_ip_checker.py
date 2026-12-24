# modules/dangling_ip_checker.py
"""Detector activo de solo lectura (100% determinista) de Dangling IP / Subdomain Takeover."""
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

from modules.dangling_dns_scanner import (
    _san_belongs_to_tenant_rfc9525,
    match_dnsname_rfc9525,
)

TLS_TIMEOUT = 5.0
HTTP_TIMEOUT = 5.0
USER_AGENT = "SentinelRecon-ReadOnlyAudit/2.4"


def _normalize_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    return host


def _host_belongs_to_tenant(host: str, tenant_root_domains: List[str]) -> bool:
    clean_host = _normalize_host(host)
    if not clean_host:
        return False
    for root in tenant_root_domains:
        clean_root = _normalize_host(root)
        if not clean_root:
            continue
        if clean_host == clean_root or clean_host.endswith(f".{clean_root}"):
            return True
    return False


def _extract_cert_domains_from_der(der_bytes: bytes) -> Dict[str, List[str]]:
    cert = x509.load_der_x509_certificate(der_bytes, default_backend())

    cn_values: List[str] = []
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        val = str(attr.value).strip().lower()
        if val and val not in cn_values:
            cn_values.append(val)

    san_values: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        for dns_name in san_ext.value.get_values_for_type(x509.DNSName):
            val = str(dns_name).strip().lower()
            if val and val not in san_values:
                san_values.append(val)
    except x509.ExtensionNotFound:
        pass

    all_domains = list(dict.fromkeys(san_values + cn_values))
    return {
        "cn": cn_values,
        "san": san_values,
        "domains": all_domains,
    }


def _inspect_tls_certificate(
    subdomain: str,
    port: int = 443,
    timeout: float = TLS_TIMEOUT,
) -> Optional[Dict[str, List[str]]]:
    """Obtiene CN y SAN del certificado servido en :443 con SNI=subdomain sin validar hostname."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((subdomain, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=subdomain) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                if not der_cert:
                    return None
                return _extract_cert_domains_from_der(der_cert)
    except Exception:
        return None


def _probe_http_redirects(
    subdomain: str,
    timeout: float = HTTP_TIMEOUT,
) -> List[Dict[str, Any]]:
    """Envía HEAD (fallback GET en 405/501) a https:// y http:// sin seguir redirecciones."""
    redirects: List[Dict[str, Any]] = []
    headers = {"User-Agent": USER_AGENT}

    with httpx.Client(verify=False, follow_redirects=False, timeout=timeout, headers=headers) as client:
        for scheme in ("https", "http"):
            url = f"{scheme}://{subdomain}"
            try:
                resp = client.head(url)
                if resp.status_code in (405, 501):
                    resp = client.get(url)
            except Exception:
                continue

            if 300 <= resp.status_code < 400:
                location = (resp.headers.get("location") or "").strip()
                if not location:
                    continue
                parsed = urlparse(location)
                redirect_host = (parsed.hostname or "").strip().lower().rstrip(".")
                if redirect_host:
                    redirects.append(
                        {
                            "probe_url": url,
                            "status_code": resp.status_code,
                            "location": location,
                            "redirect_host": redirect_host,
                        }
                    )

    return redirects


def check_dangling_ip(
    subdomain: str,
    tenant_root_domains: List[str],
    is_wildcard: bool = False,
) -> Dict[str, Any]:
    """Evalúa de forma determinista y solo lectura indicios de Dangling IP / Takeover.

    - Protege contra falsos positivos omitiendo activos wildcard (is_wildcard=True).
    - Regla 1 (TLS/SNI :443): detecta certificados con CN/SAN completamente ajenos al tenant.
    - Regla 2 (HTTP Redirect): detecta redirecciones 3xx hacia dominios externos ajenos al tenant.
    """
    clean_sub = _normalize_host(subdomain)
    checked_at = datetime.now(timezone.utc).isoformat()

    if is_wildcard:
        return {
            "subdomain": clean_sub,
            "status": "SKIPPED_WILDCARD",
            "alert": False,
            "severity": "NONE",
            "tls_mismatch": False,
            "external_redirect": False,
            "findings": [],
            "checked_at": checked_at,
        }

    normalized_roots = list(
        dict.fromkeys(_normalize_host(d) for d in (tenant_root_domains or []) if _normalize_host(d))
    )
    if not normalized_roots and clean_sub:
        normalized_roots = [clean_sub]

    findings: List[Dict[str, Any]] = []
    tls_mismatch = False
    external_redirect = False

    # Regla 1: Verificación TLS/SNI estricta contra SAN dNSName (RFC 9525; ignora CN)
    cert_info = _inspect_tls_certificate(clean_sub)
    if cert_info and cert_info.get("san"):
        san_names = cert_info["san"]
        cert_matches_tenant = any(
            match_dnsname_rfc9525(clean_sub, san_name)
            or _san_belongs_to_tenant_rfc9525(san_name, normalized_roots)
            for san_name in san_names
        )
        if not cert_matches_tenant:
            tls_mismatch = True
            findings.append(
                {
                    "code": "POSSIBLE_DANGLING_IP_TAKEOVER",
                    "severity": "HIGH",
                    "evidence": {
                        "subdomain": clean_sub,
                        "cert_cn": cert_info["cn"],
                        "cert_san": san_names,
                        "tenant_root_domains": normalized_roots,
                        "cn_ignored_per_rfc9525": True,
                    },
                    "summary": (
                        f"El certificado TLS en {clean_sub}:443 presenta SAN dNSName ajenos al tenant "
                        f"({', '.join(san_names[:5])}) conforme a RFC 9525."
                    ),
                }
            )

    # Regla 2: Verificación HTTP Host / Redirect externo
    seen_external_hosts = set()
    for redir in _probe_http_redirects(clean_sub):
        redirect_host = redir["redirect_host"]
        if not _host_belongs_to_tenant(redirect_host, normalized_roots):
            external_redirect = True
            if redirect_host not in seen_external_hosts:
                seen_external_hosts.add(redirect_host)
                findings.append(
                    {
                        "code": "EXTERNAL_REDIRECT_TAKEOVER_RISK",
                        "severity": "HIGH",
                        "evidence": {
                            "subdomain": clean_sub,
                            "probe_url": redir["probe_url"],
                            "status_code": redir["status_code"],
                            "location": redir["location"],
                            "redirect_host": redirect_host,
                            "tenant_root_domains": normalized_roots,
                        },
                        "summary": (
                            f"{redir['probe_url']} respondió HTTP {redir['status_code']} redirigiendo "
                            f"al dominio externo '{redirect_host}' ajeno al tenant."
                        ),
                    }
                )

    has_alert = len(findings) > 0
    return {
        "subdomain": clean_sub,
        "status": "ALERT" if has_alert else "OK",
        "alert": has_alert,
        "severity": "HIGH" if has_alert else "NONE",
        "tls_mismatch": tls_mismatch,
        "external_redirect": external_redirect,
        "tls_certificate": cert_info,
        "findings": findings,
        "checked_at": checked_at,
    }
