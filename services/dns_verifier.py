# services/dns_verifier.py
import re
import secrets
from typing import Any, List

import dns.exception
import dns.resolver

TOKEN_PREFIX = "sentinel-verify="
DNS_TXT_TIMEOUT = 5.0
FQDN_REGEX = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_and_validate_fqdn(raw_fqdn: str) -> str:
    """Valida y normaliza un FQDN sin protocolos, puertos, rutas ni wildcards."""
    if not isinstance(raw_fqdn, str):
        raise ValueError("INVALID_FQDN")

    candidate = raw_fqdn.strip().lower().rstrip(".")
    if (
        not candidate
        or len(candidate) > 253
        or "://" in candidate
        or "/" in candidate
        or "\\" in candidate
        or ":" in candidate
        or "@" in candidate
        or "*" in candidate
        or "?" in candidate
        or "#" in candidate
        or " " in candidate
    ):
        raise ValueError("INVALID_FQDN")

    if not FQDN_REGEX.fullmatch(candidate):
        raise ValueError("INVALID_FQDN")

    return candidate


def generate_verification_token() -> str:
    """Genera un token criptográfico seguro con formato sentinel-verify=<32_hex_chars>."""
    return f"{TOKEN_PREFIX}{secrets.token_hex(16)}"


def _normalize_txt_rdata(rdata: Any) -> str:
    """Normaliza comillas y fragmentos de un registro TXT de dnspython."""
    strings = getattr(rdata, "strings", None)
    if isinstance(strings, (list, tuple)) and strings:
        parts: List[str] = []
        for chunk in strings:
            if isinstance(chunk, bytes):
                parts.append(chunk.decode("utf-8", errors="ignore"))
            else:
                parts.append(str(chunk))
        return "".join(parts).strip().strip('"').strip("'")

    raw_text = rdata.to_text() if hasattr(rdata, "to_text") else str(rdata)
    raw_text = raw_text.strip()
    quoted_chunks = re.findall(r'"([^"]*)"', raw_text)
    if quoted_chunks:
        return "".join(quoted_chunks).strip()
    return raw_text.strip('"').strip("'").strip()


def check_domain_txt_status(fqdn: str, expected_token: str) -> str:
    """Consulta registros TXT en vivo diferenciando VERIFIED, REVOKED y UNREACHABLE.

    - 'VERIFIED': registro TXT encontrado con coincidencia exacta en fqdn o _sentinel-verify.<fqdn>.
    - 'REVOKED': el resolver DNS respondió autoritativamente sin coincidencia (NoAnswer/NXDOMAIN/TXT distinto).
    - 'UNREACHABLE': entorno sin configuración DNS local o timeout/fallo transitorio de red.
    """
    clean_token = (expected_token or "").strip()
    if not clean_token:
        return "REVOKED"

    try:
        clean_fqdn = normalize_and_validate_fqdn(fqdn)
    except ValueError:
        return "REVOKED"

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = DNS_TXT_TIMEOUT
        resolver.lifetime = DNS_TXT_TIMEOUT
    except Exception:
        return "UNREACHABLE"

    candidates = [clean_fqdn, f"_sentinel-verify.{clean_fqdn}"]
    authoritative_miss = False
    unreachable_seen = False

    for target in candidates:
        try:
            answers = resolver.resolve(target, "TXT")
            for rdata in answers:
                if _normalize_txt_rdata(rdata) == clean_token:
                    return "VERIFIED"
            authoritative_miss = True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            authoritative_miss = True
            continue
        except (
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            unreachable_seen = True
            continue
        except Exception:
            unreachable_seen = True
            continue

    if authoritative_miss and not unreachable_seen:
        return "REVOKED"
    if unreachable_seen:
        return "UNREACHABLE"
    return "REVOKED"


def verify_domain_txt(fqdn: str, expected_token: str) -> bool:
    """Consulta registros TXT en vivo para fqdn y _sentinel-verify.<fqdn> buscando coincidencia exacta."""
    return check_domain_txt_status(fqdn, expected_token) == "VERIFIED"
