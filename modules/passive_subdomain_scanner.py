# modules/passive_subdomain_scanner.py
import asyncio
import json
import re
import sys
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import dns.asyncresolver
import httpx

USER_AGENT = "Mozilla/5.0 (compatible; Global365-PassiveRecon/1.0)"
SUBDOMAIN_REGEX_TEMPLATE = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+{escaped_domain}"


def _clean_candidate(raw: str, root_domain: str) -> str:
    """Normaliza un candidato y valida que pertenezca estrictamente al dominio raíz."""
    if not raw:
        return ""
    s = raw.strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if "@" in s or " " in s or "/" in s:
        return ""
    if s == root_domain or s.endswith(f".{root_domain}"):
        if re.fullmatch(r"[a-z0-9.-]+", s) and ".." not in s:
            return s
    return ""


async def _fetch_crtsh(client: httpx.AsyncClient, domain: str) -> Tuple[Set[str], Set[str]]:
    """Consulta Certificate Transparency en crt.sh usando wildcard %.domain (captura multinivel)."""
    found: Set[str] = set()
    wildcards: Set[str] = set()

    for attempt in range(2):
        try:
            resp = await client.get(
                "https://crt.sh/",
                params={"q": f"%.{domain}", "output": "json"},
                timeout=20.0,
            )
            if resp.status_code == 200 and resp.text.strip().startswith("["):
                for entry in resp.json():
                    name_val = entry.get("name_value") or ""
                    for line in name_val.splitlines():
                        raw = line.strip().lower()
                        if raw.startswith("*."):
                            wildcards.add(raw)
                        cleaned = _clean_candidate(raw, domain)
                        if cleaned:
                            found.add(cleaned)
                break
        except Exception:
            if attempt == 0:
                await asyncio.sleep(2.0)
    return found, wildcards


async def _fetch_certspotter(client: httpx.AsyncClient, domain: str) -> Tuple[Set[str], Set[str]]:
    """Consulta CertSpotter CT API (muy efectivo para certificados recientes Let's Encrypt)."""
    found: Set[str] = set()
    wildcards: Set[str] = set()
    try:
        resp = await client.get(
            "https://api.certspotter.com/v1/issuances",
            params={
                "domain": domain,
                "include_subdomains": "true",
                "expand": "dns_names",
            },
            timeout=12.0,
        )
        if resp.status_code == 200 and isinstance(resp.json(), list):
            for item in resp.json():
                for raw in item.get("dns_names") or []:
                    raw_l = str(raw).strip().lower()
                    if raw_l.startswith("*."):
                        wildcards.add(raw_l)
                    cleaned = _clean_candidate(raw_l, domain)
                    if cleaned:
                        found.add(cleaned)
    except Exception:
        pass
    return found, wildcards


async def _fetch_hackertarget(client: httpx.AsyncClient, domain: str) -> Set[str]:
    found: Set[str] = set()
    try:
        resp = await client.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=10.0,
        )
        if resp.status_code == 200 and "error" not in resp.text.lower() and "api count" not in resp.text.lower():
            for line in resp.text.splitlines():
                host = line.split(",")[0].strip().lower()
                cleaned = _clean_candidate(host, domain)
                if cleaned:
                    found.add(cleaned)
    except Exception:
        pass
    return found


async def _fetch_otx(client: httpx.AsyncClient, domain: str) -> Set[str]:
    """AlienVault OTX Passive DNS."""
    found: Set[str] = set()
    try:
        resp = await client.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=12.0,
        )
        if resp.status_code == 200:
            for rec in resp.json().get("passive_dns") or []:
                cleaned = _clean_candidate(rec.get("hostname", ""), domain)
                if cleaned:
                    found.add(cleaned)
    except Exception:
        pass
    return found


async def _fetch_urlscan(client: httpx.AsyncClient, domain: str) -> Set[str]:
    """URLScan.io histórico de dominios escaneados públicamente."""
    found: Set[str] = set()
    try:
        resp = await client.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 200},
            timeout=12.0,
        )
        if resp.status_code == 200:
            for item in resp.json().get("results") or []:
                page_dom = (item.get("page") or {}).get("domain", "")
                task_dom = (item.get("task") or {}).get("domain", "")
                for cand in (page_dom, task_dom):
                    cleaned = _clean_candidate(cand, domain)
                    if cleaned:
                        found.add(cleaned)
    except Exception:
        pass
    return found


async def _fetch_wayback(client: httpx.AsyncClient, domain: str) -> Set[str]:
    """Wayback Machine CDX API."""
    found: Set[str] = set()
    try:
        resp = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "limit": 500,
            },
            timeout=15.0,
        )
        if resp.status_code == 200:
            rows = resp.json()
            for row in rows[1:]:
                if not row:
                    continue
                parsed = urlparse(row[0] if "://" in row[0] else f"http://{row[0]}")
                cleaned = _clean_candidate(parsed.hostname or "", domain)
                if cleaned:
                    found.add(cleaned)
    except Exception:
        pass
    return found


async def _fetch_rapiddns(client: httpx.AsyncClient, domain: str) -> Set[str]:
    """RapidDNS Passive DNS HTML scraping."""
    found: Set[str] = set()
    pattern = re.compile(
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+" + re.escape(domain),
        re.IGNORECASE,
    )
    try:
        resp = await client.get(
            f"https://rapiddns.io/subdomain/{domain}?full=1",
            timeout=12.0,
        )
        if resp.status_code == 200:
            for match in pattern.findall(resp.text):
                cleaned = _clean_candidate(match, domain)
                if cleaned:
                    found.add(cleaned)
    except Exception:
        pass
    return found


async def _fetch_anubis(client: httpx.AsyncClient, domain: str) -> Set[str]:
    """AnubisDB Passive Subdomain API."""
    found: Set[str] = set()
    try:
        resp = await client.get(
            f"https://jldc.me/anubis/subdomains/{domain}",
            timeout=10.0,
        )
        if resp.status_code == 200 and isinstance(resp.json(), list):
            for raw in resp.json():
                cleaned = _clean_candidate(str(raw), domain)
                if cleaned:
                    found.add(cleaned)
    except Exception:
        pass
    return found


async def _detect_wildcard_dns(zone: str, resolver: dns.asyncresolver.Resolver) -> List[str]:
    """Detecta si una zona (ej. domain o dev.domain) tiene DNS wildcard activo."""
    random_label = f"g365-wc-{uuid.uuid4().hex[:10]}.{zone}"
    try:
        ans = await resolver.resolve(random_label, "A")
        return sorted([r.to_text().strip() for r in ans])
    except Exception:
        return []


async def _resolve_dns_passive(
    subdomain: str,
    resolver: dns.asyncresolver.Resolver,
    sem: asyncio.Semaphore,
) -> Dict[str, Any]:
    """Consulta únicamente registros A y CNAME en resolvers públicos (cero tráfico HTTP al objetivo)."""
    async with sem:
        ips: List[str] = []
        cname: Optional[str] = None

        try:
            ans_cname = await resolver.resolve(subdomain, "CNAME")
            for r in ans_cname:
                cname = str(r.target).rstrip(".").lower()
                break
        except Exception:
            pass

        try:
            ans_a = await resolver.resolve(subdomain, "A")
            ips = sorted([r.to_text().strip() for r in ans_a])
        except Exception:
            pass

        return {
            "subdomain": subdomain,
            "dns_active": bool(ips or cname),
            "ips": ips,
            "cname": cname,
        }


async def run_deep_passive_enumeration(domain: str) -> Dict[str, Any]:
    """
    Orquesta recolección 100% pasiva multi-fuente sin tocar los servidores web del cliente.
    """
    clean_domain = domain.strip().lower().rstrip(".")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/html, */*"}

    async with httpx.AsyncClient(headers=headers, follow_redirects=True) as client:
        (
            (crt_subs, crt_wc),
            (cs_subs, cs_wc),
            ht_subs,
            otx_subs,
            us_subs,
            wb_subs,
            rd_subs,
            an_subs,
        ) = await asyncio.gather(
            _fetch_crtsh(client, clean_domain),
            _fetch_certspotter(client, clean_domain),
            _fetch_hackertarget(client, clean_domain),
            _fetch_otx(client, clean_domain),
            _fetch_urlscan(client, clean_domain),
            _fetch_wayback(client, clean_domain),
            _fetch_rapiddns(client, clean_domain),
            _fetch_anubis(client, clean_domain),
        )

    sources_map: Dict[str, Set[str]] = {
        "crt.sh": crt_subs,
        "certspotter": cs_subs,
        "hackertarget": ht_subs,
        "alienvault_otx": otx_subs,
        "urlscan": us_subs,
        "wayback": wb_subs,
        "rapiddns": rd_subs,
        "anubis": an_subs,
    }

    subdomain_sources: Dict[str, List[str]] = defaultdict(list)
    for src_name, items in sources_map.items():
        for sub in items:
            subdomain_sources[sub].append(src_name)

    all_subdomains = sorted(subdomain_sources.keys())
    wildcard_certs = sorted(crt_wc | cs_wc)

    # Resolución DNS pública (1.1.1.1 / 8.8.8.8) para distinguir activos vs históricos
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 2.5
    resolver.lifetime = 3.0

    # Verificar si existe wildcard DNS en raíz y en dev.<domain>
    root_wc_ips, dev_wc_ips = await asyncio.gather(
        _detect_wildcard_dns(clean_domain, resolver),
        _detect_wildcard_dns(f"dev.{clean_domain}", resolver),
    )

    sem = asyncio.Semaphore(25)
    dns_results = await asyncio.gather(
        *[_resolve_dns_passive(sub, resolver, sem) for sub in all_subdomains]
    )

    active_records = []
    historical_records = []

    for rec in dns_results:
        sub = rec["subdomain"]
        rec["sources"] = sorted(subdomain_sources[sub])
        rec["is_dev_branch"] = sub.endswith(f".dev.{clean_domain}") or sub == f"dev.{clean_domain}"
        if rec["dns_active"]:
            active_records.append(rec)
        else:
            historical_records.append(rec)

    dev_active = [r for r in active_records if r["is_dev_branch"]]
    dev_historical = [r for r in historical_records if r["is_dev_branch"]]

    return {
        "mode": "STRICT_PASSIVE_ONLY",
        "domain": clean_domain,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_counts": {k: len(v) for k, v in sources_map.items()},
        "wildcard_certificates_seen": wildcard_certs,
        "wildcard_dns_detected": {
            clean_domain: root_wc_ips,
            f"dev.{clean_domain}": dev_wc_ips,
        },
        "totals": {
            "total_unique_discovered": len(all_subdomains),
            "dns_active_now": len(active_records),
            "historical_inactive_dns": len(historical_records),
            "dev_branch_active": len(dev_active),
            "dev_branch_historical": len(dev_historical),
        },
        "dev_branch_active": dev_active,
        "other_active": [r for r in active_records if not r["is_dev_branch"]],
        "dev_branch_historical": dev_historical,
        "other_historical": [r for r in historical_records if not r["is_dev_branch"]],
    }


def _save_reports(data: Dict[str, Any]) -> Tuple[str, str]:
    slug = data["domain"].replace(".", "_")
    json_path = f"passive_inventory_{slug}.json"
    txt_path = f"passive_inventory_{slug}.txt"

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    lines = [
        f"INVENTARIO PASIVO DE SUBDOMINIOS — {data['domain']}",
        f"Fecha UTC: {data['timestamp_utc']} | Modo: 100% Pasivo (cero tráfico HTTP al servidor)",
        "=" * 72,
        f"Total descubiertos: {data['totals']['total_unique_discovered']} "
        f"(Activos en DNS hoy: {data['totals']['dns_active_now']} | "
        f"Históricos sin DNS: {data['totals']['historical_inactive_dns']})",
        f"Rama *.dev.{data['domain']}: {data['totals']['dev_branch_active']} activos / "
        f"{data['totals']['dev_branch_historical']} históricos",
        f"Fuentes: {data['source_counts']}",
        f"Certificados Wildcard observados: {data['wildcard_certificates_seen']}",
        f"Wildcard DNS detectado: {data['wildcard_dns_detected']}",
        "",
        f"--- 1. ACTIVOS EN DNS HOY: RAMA *.dev.{data['domain']} ({len(data['dev_branch_active'])}) ---",
    ]
    for r in data["dev_branch_active"]:
        target = ", ".join(r["ips"]) if r["ips"] else f"CNAME -> {r['cname']}"
        lines.append(f"  [ACTIVO] {r['subdomain']}  ({target})  [fuentes: {', '.join(r['sources'])}]")

    lines.append("")
    lines.append(f"--- 2. OTROS SUBDOMINIOS ACTIVOS EN DNS HOY ({len(data['other_active'])}) ---")
    for r in data["other_active"]:
        target = ", ".join(r["ips"]) if r["ips"] else f"CNAME -> {r['cname']}"
        lines.append(f"  [ACTIVO] {r['subdomain']}  ({target})  [fuentes: {', '.join(r['sources'])}]")

    lines.append("")
    lines.append(f"--- 3. HISTÓRICOS EN CT/OSINT (SIN RESOLUCIÓN DNS ACTUAL) ({data['totals']['historical_inactive_dns']}) ---")
    for r in data["dev_branch_historical"] + data["other_historical"]:
        tag = "DEV-HIST" if r["is_dev_branch"] else "HIST"
        lines.append(f"  [{tag}] {r['subdomain']}  [fuentes: {', '.join(r['sources'])}]")

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return txt_path, json_path


if __name__ == "__main__":
    target = sys.argv[1].strip() if len(sys.argv) > 1 else "advantedigital.com"
    print(f"[*] Ejecutando enumeración 100% pasiva sobre: {target} ...")
    result = asyncio.run(run_deep_passive_enumeration(target))
    txt_file, json_file = _save_reports(result)

    print(f"[+] Listo. Total descubiertos: {result['totals']['total_unique_discovered']}")
    print(f"    - Activos hoy (*.dev.{target}): {result['totals']['dev_branch_active']}")
    print(f"    - Otros activos hoy: {len(result['other_active'])}")
    print(f"    - Históricos sin DNS: {result['totals']['historical_inactive_dns']}")
    print(f"    - Wildcard DNS detectado: {result['wildcard_dns_detected']}")
    print(f"[+] Archivos guardados: {txt_file} y {json_file}")