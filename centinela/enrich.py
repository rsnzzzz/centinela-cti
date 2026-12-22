"""Enriquecimiento de IOCs con fuentes OSINT.

Sin clave: Shodan InternetDB (IPs) y RDAP (antigüedad de dominios).
Con clave gratuita: VirusTotal, AbuseIPDB y AlienVault OTX.

Las claves se leen de variables de entorno (VT_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY)
o se pasan explícitamente. Nunca se guardan en el repositorio.
"""

from __future__ import annotations

import base64
import ipaddress
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone

import requests

from .phishing import SUSPICIOUS_TLDS, base_domain, lookalike_brand

TIMEOUT = 12
UA = {"User-Agent": "Centinela-CTI/1.0 (+https://github.com/rsnzzzz/centinela-cti)"}


@dataclass
class SourceResult:
    source: str
    ok: bool
    summary: str = ""
    malicious: bool = False
    suspicious: bool = False
    data: dict = field(default_factory=dict)
    error: str = ""


@dataclass
class Enrichment:
    value: str
    kind: str
    results: list[SourceResult] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if any(r.malicious for r in self.results):
            return "Malicioso"
        if any(r.suspicious for r in self.results):
            return "Sospechoso"
        if any(r.ok for r in self.results if r.source != "Contexto local"):
            return "Sin detecciones"
        return "Sin datos"


def _load_dotenv(path: str = ".env") -> None:
    """Carga un .env sencillo (CLAVE=valor) sin dependencias externas. No sobrescribe variables existentes."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip("'\""))


def get_keys(**overrides: str) -> dict[str, str]:
    _load_dotenv()
    keys = {
        "virustotal": os.getenv("VT_API_KEY", ""),
        "abuseipdb": os.getenv("ABUSEIPDB_API_KEY", ""),
        "otx": os.getenv("OTX_API_KEY", ""),
    }
    keys.update({k: v for k, v in overrides.items() if v})
    return keys


def _get(url: str, headers: dict | None = None, params: dict | None = None) -> dict:
    r = requests.get(url, headers={**UA, **(headers or {})}, params=params, timeout=TIMEOUT)
    if r.status_code == 404:
        return {"_not_found": True}
    r.raise_for_status()
    return r.json()


# ---------------------------------------------------------------------------
# Contexto local (sin red)
# ---------------------------------------------------------------------------


def local_context(value: str, kind: str) -> SourceResult:
    notes, suspicious = [], False
    if kind in {"ipv4", "ipv6"}:
        ip = ipaddress.ip_address(value)
        if ip.is_private:
            notes.append("IP privada (red interna)")
        elif ip.is_reserved or ip.is_loopback or ip.is_multicast:
            notes.append("IP reservada")
        else:
            notes.append("IP pública")
    elif kind in {"domain", "url"}:
        host = value if kind == "domain" else (requests.utils.urlparse(value).hostname or "")
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            notes.append(f"TLD .{tld} con alto abuso")
            suspicious = True
        brand = lookalike_brand(host)
        if brand:
            notes.append(f"Imita la marca «{brand}»")
            suspicious = True
        if "xn--" in host:
            notes.append("Dominio punycode (posible homógrafo)")
            suspicious = True
        notes.append(f"Dominio base: {base_domain(host)}")
    return SourceResult("Contexto local", True, "; ".join(notes), suspicious=suspicious)


# ---------------------------------------------------------------------------
# Fuentes sin clave
# ---------------------------------------------------------------------------


def shodan_internetdb(ip: str) -> SourceResult:
    try:
        d = _get(f"https://internetdb.shodan.io/{ip}")
    except requests.RequestException as exc:
        return SourceResult("Shodan InternetDB", False, error=str(exc))
    if d.get("_not_found") or d.get("detail"):
        return SourceResult("Shodan InternetDB", True, "Sin datos de puertos expuestos", data=d)
    ports, vulns, tags = d.get("ports", []), d.get("vulns", []), d.get("tags", [])
    summary = f"Puertos: {', '.join(map(str, ports)) or 'ninguno'}"
    if vulns:
        summary += f" · {len(vulns)} CVE(s) asociados"
    if tags:
        summary += f" · Etiquetas: {', '.join(tags)}"
    return SourceResult(
        "Shodan InternetDB",
        True,
        summary,
        malicious="malware" in tags or "c2" in tags,
        suspicious=bool(vulns) or any(t in tags for t in ("compromised", "tor", "proxy", "scanner")),
        data=d,
    )


def rdap_domain(domain: str) -> SourceResult:
    try:
        d = _get(f"https://rdap.org/domain/{base_domain(domain)}")
    except requests.RequestException as exc:
        return SourceResult("RDAP (registro)", False, error=str(exc))
    if d.get("_not_found"):
        return SourceResult("RDAP (registro)", True, "Dominio no registrado o sin RDAP", suspicious=True)
    created = None
    for ev in d.get("events", []):
        if ev.get("eventAction") == "registration":
            created = ev.get("eventDate")
    registrar = ""
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            vcard = ent.get("vcardArray", [None, []])[1]
            for item in vcard:
                if item[0] == "fn":
                    registrar = item[3]
    age_days = None
    if created:
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        age_days = (datetime.now(timezone.utc) - dt).days
    summary = f"Creado: {created[:10] if created else 'n/d'}"
    if age_days is not None:
        summary += f" (hace {age_days} días)"
    if registrar:
        summary += f" · Registrador: {registrar}"
    return SourceResult(
        "RDAP (registro)",
        True,
        summary,
        suspicious=age_days is not None and age_days < 30,
        data={"created": created, "age_days": age_days, "registrar": registrar},
    )


# ---------------------------------------------------------------------------
# Fuentes con clave
# ---------------------------------------------------------------------------


def virustotal(value: str, kind: str, key: str) -> SourceResult:
    if not key:
        return SourceResult("VirusTotal", False, error="Falta la clave VT_API_KEY")
    if kind in {"ipv4", "ipv6"}:
        path = f"ip_addresses/{value}"
    elif kind == "domain":
        path = f"domains/{value}"
    elif kind in {"md5", "sha1", "sha256"}:
        path = f"files/{value}"
    elif kind == "url":
        path = "urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")
    else:
        return SourceResult("VirusTotal", False, error="Tipo no soportado")
    try:
        d = _get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key})
    except requests.RequestException as exc:
        return SourceResult("VirusTotal", False, error=str(exc))
    if d.get("_not_found"):
        return SourceResult("VirusTotal", True, "No está en la base de VirusTotal")
    attrs = d.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    total = sum(stats.values()) or 1
    extra = []
    if attrs.get("as_owner"):
        extra.append(attrs["as_owner"])
    if attrs.get("country"):
        extra.append(attrs["country"])
    if attrs.get("popular_threat_classification", {}).get("suggested_threat_label"):
        extra.append(attrs["popular_threat_classification"]["suggested_threat_label"])
    summary = f"{mal}/{total} motores lo marcan como malicioso" + (f" · {' · '.join(extra)}" if extra else "")
    return SourceResult("VirusTotal", True, summary, malicious=mal >= 3, suspicious=mal > 0 or sus > 0, data=stats)


def abuseipdb(ip: str, key: str) -> SourceResult:
    if not key:
        return SourceResult("AbuseIPDB", False, error="Falta la clave ABUSEIPDB_API_KEY")
    try:
        d = _get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
        ).get("data", {})
    except requests.RequestException as exc:
        return SourceResult("AbuseIPDB", False, error=str(exc))
    score = d.get("abuseConfidenceScore", 0)
    summary = (
        f"Confianza de abuso {score}% · {d.get('totalReports', 0)} reportes · {d.get('countryCode') or '??'} · {d.get('isp') or 'ISP n/d'}"
    )
    return SourceResult("AbuseIPDB", True, summary, malicious=score >= 50, suspicious=score >= 15, data=d)


def otx(value: str, kind: str, key: str) -> SourceResult:
    if not key:
        return SourceResult("AlienVault OTX", False, error="Falta la clave OTX_API_KEY")
    section = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "md5": "file", "sha1": "file", "sha256": "file", "url": "url"}.get(kind)
    if not section:
        return SourceResult("AlienVault OTX", False, error="Tipo no soportado")
    try:
        d = _get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general", headers={"X-OTX-API-KEY": key})
    except requests.RequestException as exc:
        return SourceResult("AlienVault OTX", False, error=str(exc))
    pulses = d.get("pulse_info", {}).get("pulses", [])
    names = [p.get("name", "") for p in pulses[:3]]
    summary = f"Aparece en {len(pulses)} pulso(s)" + (f": {'; '.join(names)}" if names else "")
    return SourceResult(
        "AlienVault OTX", True, summary, malicious=len(pulses) >= 3, suspicious=len(pulses) >= 1, data={"pulses": len(pulses)}
    )


# ---------------------------------------------------------------------------
# Orquestador
# ---------------------------------------------------------------------------


def enrich(value: str, kind: str, keys: dict[str, str] | None = None, *, online: bool = True) -> Enrichment:
    keys = keys or get_keys()
    result = Enrichment(value, kind, [local_context(value, kind)])
    if not online:
        return result
    is_ip = kind in {"ipv4", "ipv6"}
    if is_ip:
        try:
            if ipaddress.ip_address(value).is_private:
                return result
        except ValueError:
            pass
        result.results.append(shodan_internetdb(value))
    if kind == "domain":
        result.results.append(rdap_domain(value))
    if keys.get("virustotal") and kind in {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}:
        result.results.append(virustotal(value, kind, keys["virustotal"]))
    if keys.get("abuseipdb") and is_ip:
        result.results.append(abuseipdb(value, keys["abuseipdb"]))
    if keys.get("otx") and kind in {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}:
        result.results.append(otx(value, kind, keys["otx"]))
    return result
