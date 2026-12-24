# tests/test_phase_c_dangling_and_cloud_takeover.py
"""Suite 100% offline para Fase C:
- Inventario CIDR Cloud (AWS, GCP, Azure, DigitalOcean — IPv4/IPv6 + caché/fallback)
- Validación TLS/SNI estricta por SAN dNSName (RFC 9525 — ignora CN, rechaza wildcards inválidos)
- Cloud IP Takeover (CRITICAL) en los 4 proveedores cloud
- Resolución recursiva CNAME (anti-bucle + salvaguarda Azure asuid.<subdominio>), NS huérfano (CRITICAL) y MX huérfano (HIGH)
- Integración con compliance_profile, deduplicación canónica e histéresis 2-de-2 (Fase B) + Cero IA
"""
import asyncio
import datetime as dt
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from modules.cloud_ip_ranges import (
    CloudIPRangeIndex,
    CloudIPRangeManager,
)
from modules.dangling_dns_scanner import (
    DNSLookupAdapter,
    audit_dangling_dns_and_cloud_ip,
    check_cloud_ip_takeover,
    check_dangling_cname,
    check_dangling_mx,
    check_dangling_ns,
    match_dnsname_rfc9525,
    verify_certificate_san_rfc9525,
)
from services.deterministic_engine import build_deterministic_finding
from services.diff_engine import (
    LIFECYCLE_CONFIRMED,
    LIFECYCLE_PENDING,
    build_finding_key_from_dict,
)
from services.notifier import _assert_zero_exposure
from services.orchestrator import reverify_pending_findings, run_active_readonly_scan


# =====================================================================
# Fixtures Offline (Cloud CIDR Snapshots, X.509 Certs, Fake DNS & Firestore)
# =====================================================================

AWS_FIXTURE = {
    "prefixes": [
        {"ip_prefix": "52.94.76.0/22", "region": "us-east-1", "service": "EC2"},
    ],
    "ipv6_prefixes": [
        {"ipv6_prefix": "2600:1f18::/32", "region": "us-east-1", "service": "EC2"},
    ],
}

GCP_FIXTURE = {
    "prefixes": [
        {"ipv4Prefix": "34.117.0.0/16", "scope": "us-central1", "service": "Google Cloud"},
        {"ipv6Prefix": "2600:1900:4000::/40", "scope": "us-central1", "service": "Google Cloud"},
    ]
}

AZURE_FIXTURE = {
    "values": [
        {
            "name": "AzureCloud.eastus",
            "properties": {
                "region": "eastus",
                "systemService": "AzureAppService",
                "addressPrefixes": [
                    "20.42.0.0/16",
                    "2603:1030:200::/40",
                ],
            },
        }
    ]
}

DO_CSV_FIXTURE = "\n".join(
    [
        "# DigitalOcean Geofeed Snapshot",
        "143.198.0.0/16,US,US-NY,New York,10001",
        "2604:a880:400::/48,US,US-NY,New York,10001",
    ]
)


def _build_fixture_cloud_index() -> CloudIPRangeIndex:
    return CloudIPRangeIndex.from_raw_sources(
        aws_json=AWS_FIXTURE,
        gcp_json=GCP_FIXTURE,
        azure_json=AZURE_FIXTURE,
        digitalocean_csv=DO_CSV_FIXTURE,
    )


def _generate_der_cert(cn: str, sans: Optional[List[str]] = None) -> bytes:
    """Genera un certificado X.509 DER real en memoria (con o sin extensión SAN)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
    )
    if sans is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    cert = builder.sign(private_key=key, algorithm=hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


class FakeDNSAdapter(DNSLookupAdapter):
    """Adaptador DNS determinista 100% en memoria para pruebas offline."""

    def __init__(self, table: Dict[Tuple[str, str], Tuple[str, List[Any]]]) -> None:
        super().__init__()
        self._table = {(q.lower().rstrip("."), r.upper()): v for (q, r), v in table.items()}
        self.queries: List[Tuple[str, str]] = []

    def resolve_records(self, qname: str, rdtype: str) -> Tuple[str, List[Any]]:
        key = (qname.lower().rstrip("."), rdtype.upper())
        self.queries.append(key)
        return self._table.get(key, ("NO_ANSWER", []))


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


# =====================================================================
# 1. Clasificación CIDR Cloud (AWS, GCP, Azure, DigitalOcean + Caché/Fallback)
# =====================================================================

def test_cloud_ip_ranges_classifies_aws_gcp_azure_do_ipv4_and_ipv6():
    index = _build_fixture_cloud_index()
    assert index.total_prefixes == 8

    # IPv4 por los 4 proveedores
    aws_v4 = index.classify_ip("52.94.77.12")
    assert aws_v4 and aws_v4["provider"] == "AWS" and aws_v4["region"] == "us-east-1" and aws_v4["ip_version"] == 4

    gcp_v4 = index.classify_ip("34.117.10.25")
    assert gcp_v4 and gcp_v4["provider"] == "GCP" and gcp_v4["region"] == "us-central1"

    az_v4 = index.classify_ip("20.42.100.5")
    assert az_v4 and az_v4["provider"] == "Azure" and az_v4["service"] == "AzureAppService"

    do_v4 = index.classify_ip("143.198.12.99")
    assert do_v4 and do_v4["provider"] == "DigitalOcean" and "US-NY" in do_v4["region"]

    # IPv6 por los 4 proveedores
    assert index.classify_ip("2600:1f18:abcd::1")["provider"] == "AWS"
    assert index.classify_ip("2600:1900:4000::5")["provider"] == "GCP"
    assert index.classify_ip("2603:1030:200::8")["provider"] == "Azure"
    assert index.classify_ip("2604:a880:400::12")["provider"] == "DigitalOcean"

    # IP externa no perteneciente a los 4 rangos -> None
    assert index.classify_ip("198.51.100.42") is None
    assert index.classify_ip("not-an-ip") is None


def test_cloud_ip_range_manager_sync_cache_and_safe_fallback(tmp_path):
    cache_file = tmp_path / "cloud_ranges_cache.json"
    requests_seen: List[str] = []

    def handler_ok(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        assert req.read() in (b"", None)
        requests_seen.append(str(req.url))
        if "amazonaws" in str(req.url):
            return httpx.Response(200, json=AWS_FIXTURE)
        if "gstatic" in str(req.url):
            return httpx.Response(200, json=GCP_FIXTURE)
        if "azure-tags" in str(req.url):
            return httpx.Response(200, json=AZURE_FIXTURE)
        return httpx.Response(200, text=DO_CSV_FIXTURE)

    manager = CloudIPRangeManager(
        cache_path=cache_file,
        azure_url="https://azure-tags.local/ServiceTags.json",
    )
    sync_res = manager.sync_ranges(transport=httpx.MockTransport(handler_ok))
    assert sync_res["any_updated"] is True
    assert sync_res["total_prefixes"] == 8
    assert cache_file.is_file()
    assert len(requests_seen) == 4

    # Nueva instancia carga directamente desde caché local sin red
    manager_cached = CloudIPRangeManager(
        cache_path=cache_file,
        azure_url="https://azure-tags.local/ServiceTags.json",
    )
    assert manager_cached.classify_ip("52.94.77.12")["provider"] == "AWS"
    assert manager_cached.classify_ip("143.198.12.99")["provider"] == "DigitalOcean"

    # Fallback seguro: si AWS y DO fallan en la siguiente sincronización, se preservan sus rangos previos
    def handler_partial_fail(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        if "amazonaws" in str(req.url):
            return httpx.Response(503, text="Service Unavailable")
        if "digitalocean" in str(req.url):
            raise httpx.ConnectTimeout("simulated timeout")
        if "gstatic" in str(req.url):
            return httpx.Response(200, json=GCP_FIXTURE)
        return httpx.Response(200, json=AZURE_FIXTURE)

    sync_fallback = manager_cached.sync_ranges(transport=httpx.MockTransport(handler_partial_fail))
    assert sync_fallback["providers"]["AWS"].startswith("FALLBACK")
    assert sync_fallback["providers"]["DigitalOcean"] == "FALLBACK_CACHE"
    assert manager_cached.classify_ip("52.94.77.12")["provider"] == "AWS"
    assert manager_cached.classify_ip("143.198.12.99")["provider"] == "DigitalOcean"
    assert manager_cached.classify_ip("34.117.10.25")["provider"] == "GCP"


# =====================================================================
# 2. Validación TLS/SNI Estricta por SAN (dNSName, RFC 9525) y Cloud IP Takeover
# =====================================================================

def test_rfc9525_san_matching_ignores_cn_and_enforces_strict_single_level_wildcards():
    # Wildcard válido de 1 nivel
    assert match_dnsname_rfc9525("api.ejemplo.com", "*.ejemplo.com") is True
    assert match_dnsname_rfc9525("API.EJEMPLO.COM.", "*.ejemplo.com") is True
    assert match_dnsname_rfc9525("ejemplo.com", "*.ejemplo.com") is False
    assert match_dnsname_rfc9525("a.b.ejemplo.com", "*.ejemplo.com") is False  # multinivel rechazado

    # Wildcards inválidos rechazados
    assert match_dnsname_rfc9525("a.b.ejemplo.com", "*.*.ejemplo.com") is False
    assert match_dnsname_rfc9525("sub.x.ejemplo.com", "sub.*.ejemplo.com") is False
    assert match_dnsname_rfc9525("ejemplo.com", "*.com") is False
    assert match_dnsname_rfc9525("api.ejemplo.com", "a*.ejemplo.com") is False

    # Certificado con coincidencia SOLO en CN y SIN SAN -> NO coincidente (RFC 9525)
    cn_only_der = _generate_der_cert(cn="app.ejemplo.com", sans=None)
    eval_cn_only = verify_certificate_san_rfc9525(cn_only_der, "app.ejemplo.com", ["ejemplo.com"])
    assert eval_cn_only["san_matched"] is False
    assert eval_cn_only["tenant_san_matched"] is False
    assert eval_cn_only["cn_ignored_per_rfc9525"] is True

    # Certificado con CN coincidente pero SAN de un tercero -> NO coincidente y tercero detectado
    cn_match_foreign_san_der = _generate_der_cert(cn="app.ejemplo.com", sans=["evil-third-party.io"])
    eval_foreign = verify_certificate_san_rfc9525(cn_match_foreign_san_der, "app.ejemplo.com", ["ejemplo.com"])
    assert eval_foreign["san_matched"] is False
    assert eval_foreign["tenant_san_matched"] is False
    assert eval_foreign["third_party_san_detected"] is True

    # Certificado con wildcard inválido en SAN (*.*.ejemplo.com) -> rechazado
    bad_wc_der = _generate_der_cert(cn="a.b.ejemplo.com", sans=["*.*.ejemplo.com"])
    eval_bad_wc = verify_certificate_san_rfc9525(bad_wc_der, "a.b.ejemplo.com", ["ejemplo.com"])
    assert eval_bad_wc["san_matched"] is False
    assert eval_bad_wc["tenant_san_matched"] is False

    # Certificado con wildcard válido en SAN (*.ejemplo.com) -> válido para api.ejemplo.com
    good_wc_der = _generate_der_cert(cn="ignored.other", sans=["*.ejemplo.com"])
    eval_good_wc = verify_certificate_san_rfc9525(good_wc_der, "api.ejemplo.com", ["ejemplo.com"])
    assert eval_good_wc["san_matched"] is True
    assert eval_good_wc["tenant_san_matched"] is True
    assert eval_good_wc["third_party_san_detected"] is False


@pytest.mark.parametrize(
    "expected_provider,cloud_ip",
    [
        ("AWS", "52.94.77.12"),
        ("GCP", "34.117.10.25"),
        ("Azure", "20.42.100.5"),
        ("DigitalOcean", "143.198.12.99"),
        ("AWS", "2600:1f18:abcd::1"),
    ],
)
def test_cloud_ip_takeover_triggers_critical_for_third_party_san_across_all_4_clouds(
    expected_provider,
    cloud_ip,
):
    index = _build_fixture_cloud_index()
    # Incluso si CN coincide con el cliente, SAN pertenece a tercero -> CLOUD_IP_TAKEOVER CRITICAL
    third_party_der = _generate_der_cert(
        cn="legacy.ejemplo.com",
        sans=["recycled-owner.net", "*.recycled-owner.net"],
    )

    sni_seen: List[Tuple[str, str]] = []

    def fake_tls_fetch(ip: str, sni_host: str) -> Optional[bytes]:
        sni_seen.append((ip, sni_host))
        return third_party_der

    res = check_cloud_ip_takeover(
        subdomain="legacy.ejemplo.com",
        resolved_ips=[cloud_ip],
        tenant_root_domains=["ejemplo.com"],
        cloud_index=index,
        is_wildcard=False,
        tls_fetcher=fake_tls_fetch,
    )

    assert sni_seen == [(cloud_ip, "legacy.ejemplo.com")]
    assert res["status"] == "ALERT"
    assert len(res["findings"]) == 1
    finding = res["findings"][0]
    assert finding["code"] == "CLOUD_IP_TAKEOVER"
    assert finding["severity"] == "CRITICAL"
    assert finding["evidence"]["cloud_provider"] == expected_provider
    assert finding["evidence"]["ip"] == cloud_ip
    assert "recycled-owner.net" in finding["evidence"]["observed_san_dns_names"]
    assert finding["evidence"]["cn_ignored_per_rfc9525"] is True


# =====================================================================
# 3. CNAME Recursivo, Salvaguarda Azure asuid, NS Huérfano, MX Huérfano y Wildcard
# =====================================================================

def test_recursive_cname_chain_loop_detection_and_azure_asuid_safeguard():
    # 3a. Cadena CNAME multi-salto hacia servicio cloud reclamable sin salvaguarda -> CRITICAL
    dns_claimable = FakeDNSAdapter(
        {
            ("shop.ejemplo.com", "CNAME"): ("OK", ["edge.ejemplo.com"]),
            ("edge.ejemplo.com", "CNAME"): ("OK", ["old-shop-2024.azurewebsites.net"]),
            ("old-shop-2024.azurewebsites.net", "A"): ("NXDOMAIN", []),
            ("old-shop-2024.azurewebsites.net", "AAAA"): ("NXDOMAIN", []),
            ("asuid.shop.ejemplo.com", "TXT"): ("NXDOMAIN", []),
            ("_dnsauth.shop.ejemplo.com", "TXT"): ("NXDOMAIN", []),
        }
    )
    res_crit = check_dangling_cname("shop.ejemplo.com", dns_adapter=dns_claimable)
    assert res_crit["cname_chain"] == [
        "shop.ejemplo.com",
        "edge.ejemplo.com",
        "old-shop-2024.azurewebsites.net",
    ]
    assert res_crit["loop_detected"] is False
    assert len(res_crit["findings"]) == 1
    f_crit = res_crit["findings"][0]
    assert f_crit["code"] == "DANGLING_CNAME_TAKEOVER"
    assert f_crit["severity"] == "CRITICAL"
    assert f_crit["evidence"]["cloud_provider"] == "Azure"
    assert f_crit["evidence"]["safeguard_detected"] is False

    # 3b. Salvaguarda Azure asuid.<subdominio> presente -> degrada a HIGH (elimina falso positivo crítico)
    dns_azure_mitigated = FakeDNSAdapter(
        {
            ("portal.ejemplo.com", "CNAME"): ("OK", ["old-portal.trafficmanager.net"]),
            ("old-portal.trafficmanager.net", "A"): ("NXDOMAIN", []),
            ("old-portal.trafficmanager.net", "AAAA"): ("NXDOMAIN", []),
            ("asuid.portal.ejemplo.com", "TXT"): ("OK", ["SUPER_SECRET_AZURE_VERIFICATION_HASH_999"]),
        }
    )
    res_mit = check_dangling_cname("portal.ejemplo.com", dns_adapter=dns_azure_mitigated)
    assert len(res_mit["findings"]) == 1
    f_mit = res_mit["findings"][0]
    assert f_mit["code"] == "DANGLING_CNAME_MITIGATED"
    assert f_mit["severity"] == "HIGH"
    assert f_mit["evidence"]["safeguard_detected"] is True
    assert f_mit["evidence"]["safeguard_record"] == "asuid.portal.ejemplo.com"
    # Jamás retener el valor crudo del token TXT (Invariante #4)
    assert "SUPER_SECRET_AZURE_VERIFICATION_HASH_999" not in json.dumps(f_mit)

    # 3c. Detección de bucle infinito CNAME (anti-loop)
    dns_loop = FakeDNSAdapter(
        {
            ("loop1.ejemplo.com", "CNAME"): ("OK", ["loop2.ejemplo.com"]),
            ("loop2.ejemplo.com", "CNAME"): ("OK", ["loop1.ejemplo.com"]),
        }
    )
    res_loop = check_dangling_cname("loop1.ejemplo.com", dns_adapter=dns_loop, max_hops=10)
    assert res_loop["loop_detected"] is True
    assert res_loop["status"] == "LOOP"
    assert res_loop["findings"] == []


def test_dangling_ns_critical_dangling_mx_high_and_wildcard_exclusion():
    # 1. Delegación NS huérfana por NXDOMAIN en el nameserver -> CRITICAL
    dns_ns_nx = FakeDNSAdapter(
        {
            ("subzona.ejemplo.com", "NS"): ("OK", ["ns1.expired-dns-provider.org"]),
            ("ns1.expired-dns-provider.org", "A"): ("NXDOMAIN", []),
            ("ns1.expired-dns-provider.org", "AAAA"): ("NXDOMAIN", []),
            ("subzona.ejemplo.com", "SOA"): ("SERVFAIL", []),
        }
    )
    ns_res = check_dangling_ns("subzona.ejemplo.com", dns_adapter=dns_ns_nx)
    assert len(ns_res["findings"]) == 1
    assert ns_res["findings"][0]["code"] == "DANGLING_NS"
    assert ns_res["findings"][0]["severity"] == "CRITICAL"
    assert "ns1.expired-dns-provider.org" in ns_res["findings"][0]["evidence"]["orphan_nameservers"]

    # 2. Delegación NS huérfana por SOA REFUSED (lame delegation) -> CRITICAL
    dns_ns_refused = FakeDNSAdapter(
        {
            ("delegada.ejemplo.com", "NS"): ("OK", ["ns-123.awsdns-45.org"]),
            ("ns-123.awsdns-45.org", "A"): ("OK", ["205.251.192.1"]),
            ("delegada.ejemplo.com", "SOA"): ("REFUSED", []),
        }
    )
    ns_refused_res = check_dangling_ns("delegada.ejemplo.com", dns_adapter=dns_ns_refused)
    assert len(ns_refused_res["findings"]) == 1
    assert ns_refused_res["findings"][0]["code"] == "DANGLING_NS"
    assert ns_refused_res["findings"][0]["severity"] == "CRITICAL"

    # 3. Registro MX huérfano -> HIGH (y Null MX "0 ." ignorado)
    dns_mx = FakeDNSAdapter(
        {
            ("ejemplo.com", "MX"): (
                "OK",
                [
                    {"preference": 10, "exchange": "mx.expired-mail.net"},
                    {"preference": 0, "exchange": "."},
                ],
            ),
            ("mx.expired-mail.net", "A"): ("NXDOMAIN", []),
            ("mx.expired-mail.net", "AAAA"): ("NXDOMAIN", []),
        }
    )
    mx_res = check_dangling_mx("ejemplo.com", dns_adapter=dns_mx)
    assert len(mx_res["findings"]) == 1
    assert mx_res["findings"][0]["code"] == "DANGLING_MX"
    assert mx_res["findings"][0]["severity"] == "HIGH"
    assert mx_res["findings"][0]["evidence"]["orphan_mx_targets"] == ["mx.expired-mail.net"]

    # 4. Exclusión Wildcard DNS: 0 consultas DNS y 0 conexiones TLS
    spy_dns = FakeDNSAdapter({})
    tls_called = []

    def fail_tls(ip: str, sni: str):
        tls_called.append((ip, sni))
        return None

    wc_res = audit_dangling_dns_and_cloud_ip(
        subdomain="pr-77.dev.ejemplo.com",
        tenant_root_domains=["ejemplo.com"],
        resolved_ips=["52.94.77.12"],
        is_wildcard=True,
        cloud_index=_build_fixture_cloud_index(),
        dns_adapter=spy_dns,
        tls_fetcher=fail_tls,
    )
    assert wc_res["status"] == "SKIPPED_WILDCARD"
    assert spy_dns.queries == []
    assert tls_called == []


# =====================================================================
# 4. Integración compliance_profile, Histéresis 2-de-2, Deduplicación y Cero IA
# =====================================================================

def test_phase_c_compliance_profiles_hysteresis_2_of_2_and_zero_exposure():
    # 4a. compliance_profile: GLOBAL y US_NIST_SOC2 sin leyes chilenas; CL_ANCI con Ley 21.663
    sample_raw_findings = [
        ("DANGLING_NS", "CRITICAL", {"orphan_nameservers": ["ns1.dead.org"]}),
        ("DANGLING_CNAME_TAKEOVER", "CRITICAL", {"terminal_target": "dead.azurewebsites.net", "cloud_provider": "Azure"}),
        ("CLOUD_IP_TAKEOVER", "CRITICAL", {"cloud_provider": "AWS", "ip": "52.94.77.12", "observed_san_dns_names": ["other.io"]}),
        ("DANGLING_MX", "HIGH", {"orphan_mx_targets": ["mail.dead.net"]}),
        ("DANGLING_CNAME_MITIGATED", "HIGH", {"terminal_target": "old.trafficmanager.net", "safeguard_record": "asuid.app.ejemplo.com"}),
    ]

    with patch("google.genai.Client") as mock_genai:
        for code, expected_sev, ev in sample_raw_findings:
            f_glob = build_deterministic_finding(
                {"code": code, "subdomain": "app.ejemplo.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="GLOBAL",
            )
            f_us = build_deterministic_finding(
                {"code": code, "subdomain": "app.ejemplo.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="US_NIST_SOC2",
            )
            f_cl = build_deterministic_finding(
                {"code": code, "subdomain": "app.ejemplo.com", "evidence": ev},
                tenant_ai_enabled=False,
                compliance_profile="CL_ANCI",
            )

            assert f_glob["severity"] == expected_sev
            assert f_glob["category"] == "DANGLING_IP"
            assert "21.663" not in f_glob["compliance_reference"]
            assert "ANCI" not in f_glob["compliance_reference"]
            assert "21.663" not in f_us["compliance_reference"]
            assert "ANCI" not in f_us["compliance_reference"]
            assert "21.663" in f_cl["compliance_reference"]

            # Todos los códigos técnicos de Fase C bloqueados por el guardián Cero Exposición
            with pytest.raises(ValueError, match="ZERO_EXPOSURE_VIOLATION"):
                _assert_zero_exposure(f"Hallazgo detectado: {code}")

            # Deduplicación canónica estable
            k1, _, _ = build_finding_key_from_dict("tenant_x", f_glob)
            k2, _, _ = build_finding_key_from_dict("TENANT_X", {**f_glob, "subdomain": "APP.EJEMPLO.COM."})
            assert k1 == k2

    mock_genai.assert_not_called()

    # 4b. Integración end-to-end con Orchestrator + Histéresis 2-de-2 (PENDING -> CONFIRMED + 1 alerta)
    fake_db = FakeFirestore()
    fake_db.store["tenants/corp_global"] = {
        "name": "Corp Global",
        "status": "ACTIVE",
        "ai_enabled": False,
        "compliance_profile": "GLOBAL",
        "alert_email": "soc@corp.example",
        "alert_phone": "+15551234567",
    }
    fake_db.store["tenants/corp_global/domains/ejemplo_com"] = {
        "domain_id": "ejemplo_com",
        "fqdn": "ejemplo.com",
        "verification_status": "VERIFIED",
        "active_scan_enabled": True,
    }
    fake_db.store["tenants/corp_global/assets/subzona_ejemplo_com"] = {
        "asset_id": "subzona_ejemplo_com",
        "domain_id": "ejemplo_com",
        "root_domain": "ejemplo.com",
        "subdomain": "subzona.ejemplo.com",
        "dns_active": True,
        "is_wildcard": False,
        "ips": ["52.94.77.12"],
    }

    t0 = dt.datetime(2026, 12, 23, 21, 0, 0, tzinfo=dt.timezone.utc)
    fake_phase_c_batch = {
        "by_subdomain": {"subzona.ejemplo.com": {"status": "ALERT"}},
        "raw_findings": [
            {
                "code": "DANGLING_NS",
                "severity": "CRITICAL",
                "subdomain": "subzona.ejemplo.com",
                "evidence": {
                    "subdomain": "subzona.ejemplo.com",
                    "orphan_nameservers": ["ns1.expired-dns.org"],
                    "reasons": ["NS_HOST_NXDOMAIN"],
                },
            }
        ],
    }

    with patch("services.orchestrator.scan_dns_email", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.get_ssl_certificate_info", return_value={"has_ssl": True}), \
         patch("services.orchestrator.check_dangling_ip", return_value={"subdomain": "subzona.ejemplo.com", "alert": False, "findings": []}), \
         patch("services.orchestrator.run_active_checks_suite", new_callable=AsyncMock, return_value={
             "email_dns": {}, "rdap": {}, "ports": {}, "ssl_by_subdomain": {}, "http_headers_by_subdomain": {}, "raw_findings": []
         }), \
         patch("services.orchestrator.scan_auth_surface_batch", new_callable=AsyncMock, return_value={}), \
         patch("services.orchestrator.run_dangling_dns_and_cloud_takeover_batch", new_callable=AsyncMock, return_value=fake_phase_c_batch), \
         patch("google.genai.Client") as mock_genai_orch:
        scan1 = asyncio.run(
            run_active_readonly_scan(fake_db, "corp_global", "ejemplo_com", actor="scheduler", now_utc=t0)
        )

    mock_genai_orch.assert_not_called()
    assert scan1["pending_confirmation_count"] == 1
    assert scan1["findings"][0]["code"] == "DANGLING_NS"
    assert scan1["findings"][0]["severity"] == "CRITICAL"
    assert scan1["findings"][0]["lifecycle_status"] == LIFECYCLE_PENDING
    assert "21.663" not in scan1["findings"][0]["compliance_reference"]

    # 2da verificación focalizada vía reverify_pending_findings confirma DANGLING_NS y alerta 1 vez Cero Exposición
    mock_webhook_post = AsyncMock(return_value=httpx.Response(status_code=200, json={"status": "sent"}))
    recheck_ns_confirmed = {
        "subdomain": "subzona.ejemplo.com",
        "status": "ALERT",
        "findings": fake_phase_c_batch["raw_findings"],
    }
    with patch("services.orchestrator.check_dangling_ns", return_value=recheck_ns_confirmed), \
         patch("services.notifier.httpx.AsyncClient.post", mock_webhook_post), \
         patch("google.genai.Client") as mock_genai_rev:
        rev_res = asyncio.run(
            reverify_pending_findings(
                db=fake_db,
                tenant_id="corp_global",
                min_age_seconds=180,
                now_utc=t0 + dt.timedelta(minutes=4),
            )
        )

    mock_genai_rev.assert_not_called()
    assert rev_res["checked"] == 1
    assert rev_res["confirmed"] == 1
    assert rev_res["alerts_sent"] == 1
    mock_webhook_post.assert_awaited_once()

    fkey = scan1["findings"][0]["finding_key"]
    assert fake_db.store[f"tenants/corp_global/findings/{fkey}"]["lifecycle_status"] == LIFECYCLE_CONFIRMED
    sent_json = json.dumps(mock_webhook_post.call_args.kwargs["json"])
    assert "CRITICAL" in sent_json
    for forbidden in ("subzona.ejemplo.com", "ejemplo.com", "DANGLING_NS", "ns1.expired-dns.org"):
        assert forbidden not in sent_json
