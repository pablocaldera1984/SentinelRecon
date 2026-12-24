# modules/threat_intel_feeds.py
"""Sincronización determinista de feeds gratuitos de inteligencia de amenazas (CISA KEV + FIRST EPSS v5).

Invariantes obligatorios:
- 100% Determinista (Cero IA; solo Python stdlib zlib/csv/json + httpx GET).
- Sin API Keys: CISA KEV JSON oficial y FIRST EPSS v5 (epss_scores-current.csv.gz en streaming).
- Caché local persistente diaria (TTL 24h) con fallback seguro si falla la descarga.
- Cero descargas implícitas en lookup (apto para pytest 100% offline con snapshots en memoria).
"""
import csv
import gzip
import io
import json
import os
import tempfile
import time
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

import httpx

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_CSV_GZ_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

DEFAULT_CACHE_TTL_SECONDS = 86400  # 24 horas
DEFAULT_THREAT_INTEL_CACHE_PATH = os.getenv(
    "THREAT_INTEL_CACHE_PATH",
    os.path.join(tempfile.gettempdir(), "sentinelrecon_threat_intel_cache.json"),
)
SYNC_TIMEOUT_SEC = 8.0
USER_AGENT = "SentinelRecon-ThreatIntelSync/2.10"


def normalize_cve_id(raw_cve: Any) -> str:
    return str(raw_cve or "").strip().upper()


# =====================================================================
# 1. Parsers Puros (CISA KEV JSON y FIRST EPSS v5 CSV.GZ en Streaming)
# =====================================================================

def parse_cisa_kev_json(payload: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Parsea el catálogo oficial CISA KEV JSON e indexa en O(1) por cveID."""
    if not isinstance(payload, dict):
        return {}

    catalog: Dict[str, Dict[str, Any]] = {}
    for entry in payload.get("vulnerabilities") or []:
        if not isinstance(entry, dict):
            continue
        cve_id = normalize_cve_id(entry.get("cveID"))
        if not cve_id or not cve_id.startswith("CVE-"):
            continue
        catalog[cve_id] = {
            "cve_id": cve_id,
            "vendor_project": str(entry.get("vendorProject") or "").strip()[:80],
            "product": str(entry.get("product") or "").strip()[:80],
            "vulnerability_name": str(entry.get("vulnerabilityName") or "").strip()[:160],
            "date_added": str(entry.get("dateAdded") or "").strip()[:32],
            "due_date": str(entry.get("dueDate") or "").strip()[:32],
            "known_ransomware_campaign_use": str(entry.get("knownRansomwareCampaignUse") or "Unknown").strip()[:32],
        }
    return catalog


def parse_epss_csv_stream(byte_chunks: Iterable[bytes]) -> Dict[str, Tuple[float, float]]:
    """Descomprime y parsea en streaming un feed FIRST EPSS v5 (.csv.gz) usando zlib + csv stdlib."""
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    remainder = ""
    scores: Dict[str, Tuple[float, float]] = {}

    def _consume_line(line: str) -> None:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            return
        row = next(csv.reader([stripped]), None)
        if not row or len(row) < 3:
            return
        cve_id = normalize_cve_id(row[0])
        if not cve_id or cve_id == "CVE" or not cve_id.startswith("CVE-"):
            return
        try:
            epss_score = float(row[1])
            percentile = float(row[2])
        except ValueError:
            return
        scores[cve_id] = (epss_score, percentile)

    for chunk in byte_chunks:
        if not chunk:
            continue
        text_piece = decompressor.decompress(chunk).decode("utf-8", errors="replace")
        combined = remainder + text_piece
        lines = combined.splitlines()
        if combined.endswith(("\n", "\r")):
            remainder = ""
        elif lines:
            remainder = lines.pop()
        for ln in lines:
            _consume_line(ln)

    tail = decompressor.flush().decode("utf-8", errors="replace")
    final_blob = remainder + tail
    if final_blob:
        for ln in final_blob.splitlines():
            _consume_line(ln)

    return scores


def parse_epss_csv_gz(raw_gz_bytes: bytes) -> Dict[str, Tuple[float, float]]:
    """Parsea un snapshot FIRST EPSS v5 comprimido en gzip."""
    if not raw_gz_bytes:
        return {}
    return parse_epss_csv_stream([raw_gz_bytes])


def build_epss_csv_gz_bytes(rows: List[Tuple[str, float, float]], model_version: str = "v2025.03.14") -> bytes:
    """Utilidad determinista para construir snapshots EPSS .csv.gz válidos (ej. tests offline)."""
    buf = io.StringIO()
    buf.write(f"#model_version:{model_version},score_date:2026-12-23T00:00:00+0000\n")
    buf.write("cve,epss,percentile\n")
    for cve, epss, perc in rows:
        buf.write(f"{normalize_cve_id(cve)},{epss},{perc}\n")
    return gzip.compress(buf.getvalue().encode("utf-8"))


# =====================================================================
# 2. Índice en Memoria O(1) (ThreatIntelIndex)
# =====================================================================

class ThreatIntelIndex:
    """Índice determinista en memoria O(1) para CISA KEV y FIRST EPSS v5."""

    def __init__(
        self,
        kev_catalog: Optional[Dict[str, Dict[str, Any]]] = None,
        epss_scores: Optional[Dict[str, Tuple[float, float]]] = None,
    ) -> None:
        self._kev: Dict[str, Dict[str, Any]] = {
            normalize_cve_id(k): dict(v)
            for k, v in (kev_catalog or {}).items()
            if normalize_cve_id(k)
        }
        self._epss: Dict[str, Tuple[float, float]] = {
            normalize_cve_id(k): (float(v[0]), float(v[1]))
            for k, v in (epss_scores or {}).items()
            if normalize_cve_id(k) and isinstance(v, (list, tuple)) and len(v) >= 2
        }

    @property
    def kev_count(self) -> int:
        return len(self._kev)

    @property
    def epss_count(self) -> int:
        return len(self._epss)

    def is_in_kev(self, cve_id: str) -> bool:
        return normalize_cve_id(cve_id) in self._kev

    def get_kev_entry(self, cve_id: str) -> Optional[Dict[str, Any]]:
        entry = self._kev.get(normalize_cve_id(cve_id))
        return dict(entry) if entry is not None else None

    def get_epss(self, cve_id: str) -> Optional[Tuple[float, float]]:
        return self._epss.get(normalize_cve_id(cve_id))

    def to_cache_dict(self) -> Dict[str, Any]:
        return {
            "kev": self._kev,
            "epss": {k: [v[0], v[1]] for k, v in self._epss.items()},
        }

    @classmethod
    def from_snapshots(
        cls,
        kev_json: Optional[Dict[str, Any]] = None,
        epss_csv_gz: Optional[bytes] = None,
        epss_scores: Optional[Dict[str, Tuple[float, float]]] = None,
    ) -> "ThreatIntelIndex":
        kev_map = parse_cisa_kev_json(kev_json) if kev_json else {}
        epss_map = parse_epss_csv_gz(epss_csv_gz) if epss_csv_gz else {}
        if epss_scores:
            for k, v in epss_scores.items():
                epss_map[normalize_cve_id(k)] = (float(v[0]), float(v[1]))
        return cls(kev_catalog=kev_map, epss_scores=epss_map)


# =====================================================================
# 3. Gestor de Sincronización Diaria con Caché Persistente y Fallback Seguro
# =====================================================================

class ThreatIntelFeedManager:
    """Sincroniza CISA KEV y FIRST EPSS v5 vía HTTP GET con caché local y fallback sin error."""

    def __init__(
        self,
        cache_path: Optional[Union[str, Path]] = None,
        ttl_seconds: int = DEFAULT_CACHE_TTL_SECONDS,
        kev_url: str = CISA_KEV_URL,
        epss_url: str = FIRST_EPSS_CSV_GZ_URL,
    ) -> None:
        self.cache_path = Path(cache_path or DEFAULT_THREAT_INTEL_CACHE_PATH)
        self.ttl_seconds = max(60, int(ttl_seconds))
        self.kev_url = kev_url
        self.epss_url = epss_url

        self._kev_catalog: Dict[str, Dict[str, Any]] = {}
        self._epss_scores: Dict[str, Tuple[float, float]] = {}
        self._synced_at_epoch: float = 0.0
        self._index: ThreatIntelIndex = ThreatIntelIndex()

    @property
    def index(self) -> ThreatIntelIndex:
        return self._index

    @property
    def is_stale(self) -> bool:
        if self._synced_at_epoch <= 0:
            return True
        return (time.time() - self._synced_at_epoch) >= self.ttl_seconds

    def _rebuild_index(self) -> None:
        self._index = ThreatIntelIndex(
            kev_catalog=self._kev_catalog,
            epss_scores=self._epss_scores,
        )

    def load_cache(self) -> bool:
        if not self.cache_path.is_file():
            return False
        try:
            payload = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                return False
            self._synced_at_epoch = float(payload.get("synced_at_epoch") or 0.0)
            raw_kev = payload.get("kev") or {}
            raw_epss = payload.get("epss") or {}
            if isinstance(raw_kev, dict):
                self._kev_catalog = {normalize_cve_id(k): v for k, v in raw_kev.items() if isinstance(v, dict)}
            if isinstance(raw_epss, dict):
                self._epss_scores = {
                    normalize_cve_id(k): (float(v[0]), float(v[1]))
                    for k, v in raw_epss.items()
                    if isinstance(v, (list, tuple)) and len(v) >= 2
                }
            self._rebuild_index()
            return True
        except Exception:
            return False

    def save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "synced_at_utc": datetime.now(timezone.utc).isoformat(),
            "synced_at_epoch": self._synced_at_epoch,
            **self._index.to_cache_dict(),
        }
        tmp_path = self.cache_path.with_suffix(self.cache_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp_path, self.cache_path)

    def sync_feeds(
        self,
        transport: Optional[httpx.BaseTransport] = None,
        timeout: float = SYNC_TIMEOUT_SEC,
    ) -> Dict[str, Any]:
        """Descarga CISA KEV (JSON) y FIRST EPSS v5 (.csv.gz streaming) con fallback a caché previa."""
        if self._index.kev_count == 0 and self._index.epss_count == 0:
            self.load_cache()

        client_kwargs: Dict[str, Any] = {
            "timeout": min(float(timeout), SYNC_TIMEOUT_SEC),
            "follow_redirects": True,
            "headers": {"User-Agent": USER_AGENT},
        }
        if transport is not None:
            client_kwargs["transport"] = transport

        kev_status = "FALLBACK_CACHE"
        epss_status = "FALLBACK_CACHE"
        any_updated = False

        with httpx.Client(**client_kwargs) as client:
            # 1. CISA KEV JSON
            try:
                resp_kev = client.get(self.kev_url)
                if resp_kev.status_code == 200:
                    parsed_kev = parse_cisa_kev_json(resp_kev.json())
                    if parsed_kev:
                        self._kev_catalog = parsed_kev
                        kev_status = f"UPDATED ({len(parsed_kev)})"
                        any_updated = True
                else:
                    kev_status = f"FALLBACK_HTTP_{resp_kev.status_code}"
            except Exception:
                kev_status = "FALLBACK_CACHE"

            # 2. FIRST EPSS v5 (.csv.gz streaming)
            try:
                with client.stream("GET", self.epss_url) as resp_epss:
                    if resp_epss.status_code == 200:
                        parsed_epss = parse_epss_csv_stream(resp_epss.iter_bytes(chunk_size=32768))
                        if parsed_epss:
                            self._epss_scores = parsed_epss
                            epss_status = f"UPDATED ({len(parsed_epss)})"
                            any_updated = True
                    else:
                        epss_status = f"FALLBACK_HTTP_{resp_epss.status_code}"
            except Exception:
                epss_status = "FALLBACK_CACHE"

        self._rebuild_index()
        if any_updated:
            self._synced_at_epoch = time.time()
            try:
                self.save_cache()
            except Exception:
                pass

        return {
            "synced_at_epoch": self._synced_at_epoch,
            "kev_count": self._index.kev_count,
            "epss_count": self._index.epss_count,
            "kev_status": kev_status,
            "epss_status": epss_status,
            "any_updated": any_updated,
        }


_DEFAULT_FEED_MANAGER: Optional[ThreatIntelFeedManager] = None


def get_threat_intel_index() -> ThreatIntelIndex:
    """Retorna el índice KEV/EPSS cargado desde caché local (jamás realiza descargas implícitas)."""
    global _DEFAULT_FEED_MANAGER
    if _DEFAULT_FEED_MANAGER is None:
        _DEFAULT_FEED_MANAGER = ThreatIntelFeedManager()
        _DEFAULT_FEED_MANAGER.load_cache()
    return _DEFAULT_FEED_MANAGER.index
