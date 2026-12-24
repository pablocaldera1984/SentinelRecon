# modules/cloud_ip_ranges.py
"""Inventario determinista de rangos CIDR oficiales de nube (AWS, GCP, Azure, DigitalOcean).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo stdlib ipaddress/csv/json + httpx GET).
- Sincronización diaria con caché local/persistente y fallback seguro por proveedor.
- Nunca realiza descargas implícitas en classify_ip/lookup_ip (apto para pytest 100% offline).
"""
import csv
import io
import ipaddress
import json
import os
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import httpx

AWS_IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_IP_RANGES_URL = "https://www.gstatic.com/ipranges/cloud.json"
DIGITALOCEAN_GEO_CSV_URL = "https://digitalocean.com/geo/google.csv"
# Microsoft actualiza la URL semanal de Service Tags; parametrizable por entorno
DEFAULT_AZURE_SERVICE_TAGS_URL = os.getenv("AZURE_SERVICE_TAGS_URL", "").strip()

DEFAULT_CACHE_TTL_SECONDS = 86400  # 24 horas (sincronización diaria)
DEFAULT_CACHE_PATH = os.getenv(
    "CLOUD_IP_RANGES_CACHE_PATH",
    os.path.join(tempfile.gettempdir(), "sentinelrecon_cloud_ip_ranges_cache.json"),
)
SYNC_TIMEOUT_SEC = 8.0
USER_AGENT = "SentinelRecon-CloudRangeSync/2.7"

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


@dataclass(frozen=True)
class CloudCIDREntry:
    provider: str
    cidr: str
    region: str = "global"
    service: str = "cloud"
    ip_version: int = 4

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _safe_parse_network(raw_cidr: str) -> Optional[IPNetwork]:
    clean = str(raw_cidr or "").strip()
    if not clean:
        return None
    try:
        return ipaddress.ip_network(clean, strict=False)
    except ValueError:
        return None


# =====================================================================
# 1. Parsers Puros por Proveedor (100% testeables offline)
# =====================================================================

def parse_aws_ip_ranges(payload: Dict[str, Any]) -> List[CloudCIDREntry]:
    """Parsea el formato oficial AWS ip-ranges.json (IPv4 e IPv6)."""
    if not isinstance(payload, dict):
        return []
    entries: List[CloudCIDREntry] = []

    for item in payload.get("prefixes") or []:
        if not isinstance(item, dict):
            continue
        net = _safe_parse_network(item.get("ip_prefix", ""))
        if net is None:
            continue
        entries.append(
            CloudCIDREntry(
                provider="AWS",
                cidr=str(net),
                region=str(item.get("region") or "global").strip(),
                service=str(item.get("service") or "AMAZON").strip(),
                ip_version=net.version,
            )
        )

    for item in payload.get("ipv6_prefixes") or []:
        if not isinstance(item, dict):
            continue
        net = _safe_parse_network(item.get("ipv6_prefix", ""))
        if net is None:
            continue
        entries.append(
            CloudCIDREntry(
                provider="AWS",
                cidr=str(net),
                region=str(item.get("region") or "global").strip(),
                service=str(item.get("service") or "AMAZON").strip(),
                ip_version=net.version,
            )
        )

    return entries


def parse_gcp_ip_ranges(payload: Dict[str, Any]) -> List[CloudCIDREntry]:
    """Parsea el formato oficial GCP cloud.json (IPv4 e IPv6)."""
    if not isinstance(payload, dict):
        return []
    entries: List[CloudCIDREntry] = []

    for item in payload.get("prefixes") or []:
        if not isinstance(item, dict):
            continue
        raw_prefix = item.get("ipv4Prefix") or item.get("ipv6Prefix") or ""
        net = _safe_parse_network(raw_prefix)
        if net is None:
            continue
        entries.append(
            CloudCIDREntry(
                provider="GCP",
                cidr=str(net),
                region=str(item.get("scope") or "global").strip(),
                service=str(item.get("service") or "Google Cloud").strip(),
                ip_version=net.version,
            )
        )

    return entries


def parse_azure_service_tags(payload: Dict[str, Any]) -> List[CloudCIDREntry]:
    """Parsea el formato oficial Microsoft Azure Service Tags JSON (IPv4 e IPv6)."""
    if not isinstance(payload, dict):
        return []
    entries: List[CloudCIDREntry] = []

    for tag in payload.get("values") or []:
        if not isinstance(tag, dict):
            continue
        props = tag.get("properties") if isinstance(tag.get("properties"), dict) else {}
        tag_name = str(tag.get("name") or "AzureCloud").strip()
        region = str(props.get("region") or "global").strip() or "global"
        service = str(props.get("systemService") or tag_name).strip() or "AzureCloud"

        for raw_prefix in props.get("addressPrefixes") or []:
            net = _safe_parse_network(raw_prefix)
            if net is None:
                continue
            entries.append(
                CloudCIDREntry(
                    provider="Azure",
                    cidr=str(net),
                    region=region,
                    service=service,
                    ip_version=net.version,
                )
            )

    return entries


def parse_digitalocean_csv(csv_text: str) -> List[CloudCIDREntry]:
    """Parsea el geofeed oficial DigitalOcean google.csv (RFC 8805, IPv4 e IPv6)."""
    if not csv_text or not isinstance(csv_text, str):
        return []
    entries: List[CloudCIDREntry] = []
    reader = csv.reader(io.StringIO(csv_text))

    for row in reader:
        if not row:
            continue
        first = (row[0] or "").strip()
        if not first or first.startswith("#"):
            continue
        net = _safe_parse_network(first)
        if net is None:
            continue
        country = (row[1] if len(row) > 1 else "").strip()
        region_code = (row[2] if len(row) > 2 else "").strip()
        city = (row[3] if len(row) > 3 else "").strip()
        region_parts = [p for p in (region_code or country, city) if p]
        region_label = " / ".join(region_parts) if region_parts else "global"
        entries.append(
            CloudCIDREntry(
                provider="DigitalOcean",
                cidr=str(net),
                region=region_label,
                service="DigitalOcean Cloud",
                ip_version=net.version,
            )
        )

    return entries


# =====================================================================
# 2. Índice Determinista de Prefijos IPv4/IPv6 (Longest-Prefix Match O(k))
# =====================================================================

class CloudIPRangeIndex:
    """Índice en memoria respaldado por stdlib ipaddress para clasificación rápida de A/AAAA."""

    def __init__(self, entries: Optional[List[CloudCIDREntry]] = None) -> None:
        self._v4_buckets: Dict[int, Dict[int, CloudCIDREntry]] = {}
        self._v6_buckets: Dict[int, Dict[int, CloudCIDREntry]] = {}
        self._v4_prefixlens: List[int] = []
        self._v6_prefixlens: List[int] = []
        self._count = 0

        if entries:
            self.add_entries(entries)

    @property
    def total_prefixes(self) -> int:
        return self._count

    def add_entries(self, entries: List[CloudCIDREntry]) -> None:
        for entry in entries or []:
            net = _safe_parse_network(entry.cidr)
            if net is None:
                continue
            net_int = int(net.network_address)
            plen = net.prefixlen
            if net.version == 4:
                bucket = self._v4_buckets.setdefault(plen, {})
            else:
                bucket = self._v6_buckets.setdefault(plen, {})
            if net_int not in bucket:
                self._count += 1
            bucket[net_int] = entry

        # Ordenar longitudes de prefijo de mayor a menor (longest-prefix match primero)
        self._v4_prefixlens = sorted(self._v4_buckets.keys(), reverse=True)
        self._v6_prefixlens = sorted(self._v6_buckets.keys(), reverse=True)

    def classify_ip(self, ip_str: str) -> Optional[Dict[str, Any]]:
        """Clasifica una dirección IPv4 o IPv6 en proveedor cloud + región/servicio."""
        clean = str(ip_str or "").strip()
        if not clean:
            return None
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError:
            return None

        ip_int = int(ip_obj)
        if ip_obj.version == 4:
            total_bits = 32
            prefixlens = self._v4_prefixlens
            buckets = self._v4_buckets
        else:
            total_bits = 128
            prefixlens = self._v6_prefixlens
            buckets = self._v6_buckets

        full_mask = (1 << total_bits) - 1
        for plen in prefixlens:
            shift = total_bits - plen
            mask = (full_mask << shift) & full_mask if plen > 0 else 0
            net_int = ip_int & mask
            entry = buckets[plen].get(net_int)
            if entry is not None:
                return {
                    "matched": True,
                    "ip": str(ip_obj),
                    "provider": entry.provider,
                    "cidr": entry.cidr,
                    "region": entry.region,
                    "service": entry.service,
                    "ip_version": entry.ip_version,
                }
        return None

    def to_entries(self) -> List[CloudCIDREntry]:
        result: List[CloudCIDREntry] = []
        for buckets in (self._v4_buckets, self._v6_buckets):
            for plen in sorted(buckets.keys(), reverse=True):
                result.extend(buckets[plen].values())
        return result

    @classmethod
    def from_raw_sources(
        cls,
        aws_json: Optional[Dict[str, Any]] = None,
        gcp_json: Optional[Dict[str, Any]] = None,
        azure_json: Optional[Dict[str, Any]] = None,
        digitalocean_csv: Optional[str] = None,
    ) -> "CloudIPRangeIndex":
        entries: List[CloudCIDREntry] = []
        if aws_json:
            entries.extend(parse_aws_ip_ranges(aws_json))
        if gcp_json:
            entries.extend(parse_gcp_ip_ranges(gcp_json))
        if azure_json:
            entries.extend(parse_azure_service_tags(azure_json))
        if digitalocean_csv:
            entries.extend(parse_digitalocean_csv(digitalocean_csv))
        return cls(entries)


# =====================================================================
# 3. Gestor con Sincronización Diaria, Caché Local y Fallback Seguro
# =====================================================================

class CloudIPRangeManager:
    """Gestiona caché persistente diaria y sincronización GET solo lectura de rangos cloud."""

    def __init__(
        self,
        cache_path: Optional[Union[str, Path]] = None,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        aws_url: str = AWS_IP_RANGES_URL,
        gcp_url: str = GCP_IP_RANGES_URL,
        azure_url: Optional[str] = None,
        digitalocean_url: str = DIGITALOCEAN_GEO_CSV_URL,
    ) -> None:
        self.cache_path = Path(cache_path or DEFAULT_CACHE_PATH)
        self.ttl_seconds = max(60, int(ttl_seconds))
        self.aws_url = aws_url
        self.gcp_url = gcp_url
        self.azure_url = (azure_url if azure_url is not None else os.getenv("AZURE_SERVICE_TAGS_URL", "")).strip()
        self.digitalocean_url = digitalocean_url

        self._entries_by_provider: Dict[str, List[CloudCIDREntry]] = {
            "AWS": [],
            "GCP": [],
            "Azure": [],
            "DigitalOcean": [],
        }
        self._synced_at_epoch: float = 0.0
        self._index: CloudIPRangeIndex = CloudIPRangeIndex()

    @property
    def index(self) -> CloudIPRangeIndex:
        return self._index

    @property
    def is_stale(self) -> bool:
        if self._synced_at_epoch <= 0:
            return True
        return (time.time() - self._synced_at_epoch) >= self.ttl_seconds

    def _rebuild_index(self) -> None:
        all_entries: List[CloudCIDREntry] = []
        for provider in ("AWS", "GCP", "Azure", "DigitalOcean"):
            all_entries.extend(self._entries_by_provider.get(provider) or [])
        self._index = CloudIPRangeIndex(all_entries)

    def load_cache(self) -> bool:
        """Carga snapshot JSON desde caché local si existe y es válido."""
        if not self.cache_path.is_file():
            return False
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                return False
            self._synced_at_epoch = float(payload.get("synced_at_epoch") or 0.0)
            providers_map = payload.get("providers") or {}
            for provider in ("AWS", "GCP", "Azure", "DigitalOcean"):
                raw_list = providers_map.get(provider) or []
                parsed: List[CloudCIDREntry] = []
                for item in raw_list:
                    if isinstance(item, dict) and item.get("cidr"):
                        parsed.append(
                            CloudCIDREntry(
                                provider=provider,
                                cidr=str(item["cidr"]),
                                region=str(item.get("region") or "global"),
                                service=str(item.get("service") or "cloud"),
                                ip_version=int(item.get("ip_version") or 4),
                            )
                        )
                self._entries_by_provider[provider] = parsed
            self._rebuild_index()
            return True
        except Exception:
            return False

    def save_cache(self) -> None:
        """Persiste atómicamente el inventario CIDR en caché local."""
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "synced_at_utc": datetime.now(timezone.utc).isoformat(),
            "synced_at_epoch": self._synced_at_epoch,
            "providers": {
                provider: [e.to_dict() for e in entries]
                for provider, entries in self._entries_by_provider.items()
            },
        }
        tmp_path = self.cache_path.with_suffix(self.cache_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp_path, self.cache_path)

    def sync_ranges(
        self,
        transport: Optional[httpx.BaseTransport] = None,
        timeout: float = SYNC_TIMEOUT_SEC,
    ) -> Dict[str, Any]:
        """Sincroniza rangos CIDR vía HTTP GET estricto con fallback seguro ante errores parciales."""
        # Cargar caché previa primero para preservar fallback por proveedor en caso de fallo parcial
        if self._index.total_prefixes == 0:
            self.load_cache()

        client_kwargs: Dict[str, Any] = {
            "timeout": min(float(timeout), SYNC_TIMEOUT_SEC),
            "follow_redirects": True,
            "headers": {"User-Agent": USER_AGENT},
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        provider_status: Dict[str, str] = {}
        any_updated = False

        with httpx.Client(**client_kwargs) as client:
            sources: List[Tuple[str, str, str]] = [
                ("AWS", self.aws_url, "aws_json"),
                ("GCP", self.gcp_url, "gcp_json"),
                ("Azure", self.azure_url, "azure_json"),
                ("DigitalOcean", self.digitalocean_url, "do_csv"),
            ]
            for provider, url, kind in sources:
                if not url:
                    provider_status[provider] = "SKIPPED_NO_URL"
                    continue
                try:
                    resp = client.get(url)
                    if resp.status_code != 200:
                        provider_status[provider] = f"FALLBACK_HTTP_{resp.status_code}"
                        continue

                    if kind == "aws_json":
                        parsed = parse_aws_ip_ranges(resp.json())
                    elif kind == "gcp_json":
                        parsed = parse_gcp_ip_ranges(resp.json())
                    elif kind == "azure_json":
                        parsed = parse_azure_service_tags(resp.json())
                    else:
                        parsed = parse_digitalocean_csv(resp.text)

                    if parsed:
                        self._entries_by_provider[provider] = parsed
                        provider_status[provider] = f"UPDATED ({len(parsed)})"
                        any_updated = True
                    else:
                        provider_status[provider] = "FALLBACK_EMPTY_PARSE"
                except Exception:
                    # Fallback seguro: conservar entradas previas de caché para este proveedor
                    provider_status[provider] = "FALLBACK_CACHE"

        self._rebuild_index()
        if any_updated:
            self._synced_at_epoch = time.time()
            try:
                self.save_cache()
            except Exception:
                pass

        return {
            "synced_at_epoch": self._synced_at_epoch,
            "total_prefixes": self._index.total_prefixes,
            "providers": provider_status,
            "any_updated": any_updated,
        }

    def classify_ip(self, ip_str: str) -> Optional[Dict[str, Any]]:
        """Clasifica una IP en memoria (sin realizar descargas de red implícitas)."""
        if self._index.total_prefixes == 0 and self.cache_path.is_file():
            self.load_cache()
        return self._index.classify_ip(ip_str)


_DEFAULT_MANAGER: Optional[CloudIPRangeManager] = None


def get_cloud_ip_range_manager() -> CloudIPRangeManager:
    """Retorna la instancia compartida del gestor de rangos CIDR (carga caché sin red)."""
    global _DEFAULT_MANAGER
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = CloudIPRangeManager()
        _DEFAULT_MANAGER.load_cache()
    return _DEFAULT_MANAGER
