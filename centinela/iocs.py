"""Extracción, normalización y clasificación de indicadores de compromiso (IOCs)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Refang / defang
# ---------------------------------------------------------------------------

_REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)\b", re.I), r"http\1"),
    (re.compile(r"\bh\[tt\]p(s?)\b", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}"), "."),
    (re.compile(r"\[\s*dot\s*\]|\(\s*dot\s*\)|\{\s*dot\s*\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*@\s*\]|\(\s*@\s*\)|\[\s*at\s*\]|\(\s*at\s*\)", re.I), "@"),
    (re.compile(r"\[://\]"), "://"),
]


def refang(text: str) -> str:
    """Convierte indicadores desactivados (hxxp, [.], [@]...) a su forma original."""
    for pattern, repl in _REFANG_RULES:
        text = pattern.sub(repl, text)
    return text


def defang(value: str, kind: str | None = None) -> str:
    """Desactiva un indicador para poder compartirlo sin riesgo de clic."""
    if kind in {"md5", "sha1", "sha256", "sha512", "cve", "attack", "btc", "file"}:
        return value
    out = re.sub(r"^http", "hxxp", value, flags=re.I)
    out = re.sub(r"^ftp", "fxp", out, flags=re.I)
    out = out.replace("@", "[@]")
    if kind == "url":
        parsed = urlparse(value)
        host = parsed.hostname or ""
        if host:
            out = out.replace(host, host.replace(".", "[.]"), 1)
        return out
    if kind == "ipv6":
        return out.replace(":", "[:]", 1)
    return out.replace(".", "[.]")


# ---------------------------------------------------------------------------
# Datos de apoyo
# ---------------------------------------------------------------------------

# TLDs aceptados para reducir falsos positivos (p. ej. "informe.pdf").
TLDS = set(
    """
    com net org info biz io co us uk de fr es it nl ru cn jp br mx ar cl pe ve ec uy py bo
    ca au in kr tw hk sg my id ph vn th tr ir pl cz sk hu ro bg gr pt ch at be se no dk fi
    ie is ua by kz za ng ke eg ma tn dz sa ae qa il pk bd lk np nz su xyz top site online
    club shop store app dev cloud tech live me tv cc ws pro mobi name ly to gg so cf ga gq
    ml tk pw icu buzz link click work onion gov edu mil int ai sh la am fm ms vc nu ws
    lat red blog news email website space fun host press digital agency global world today
    """.split()
)

FILE_EXTENSIONS = (
    "exe dll scr bat cmd ps1 psm1 vbs vbe js jse hta lnk msi jar wsf iso img vhd "
    "docm xlsm pptm doc xls ppt rtf one zip rar 7z gz tar cab apk elf so sh py"
).split()

# Dominios y redes muy comunes que suelen ser ruido en los reportes.
BENIGN_DOMAINS = {
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "google.com",
    "gstatic.com",
    "googleapis.com",
    "apple.com",
    "github.com",
    "githubusercontent.com",
    "mitre.org",
    "attack.mitre.org",
    "w3.org",
    "schemas.microsoft.com",
    "office.com",
    "live.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "facebook.com",
    "youtube.com",
    "amazon.com",
    "cloudflare.com",
    "virustotal.com",
    "abuseipdb.com",
    "example.com",
    "example.org",
    "openxmlformats.org",
    "purl.org",
    "adobe.com",
    "schemas.xmlsoap.org",
    "xmlsoap.org",
    "office365.com",
    "outlook.com",
    "bing.com",
}

# ---------------------------------------------------------------------------
# Expresiones regulares
# ---------------------------------------------------------------------------

_RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}|\\^`]+", re.I)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_RE_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
_RE_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_RE_DOMAIN = re.compile(r"(?<![\w@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))(?![\w@(-])")
_RE_MD5 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_RE_SHA1 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_RE_SHA256 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_RE_SHA512 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{128}(?![0-9a-fA-F])")
_RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_RE_ATTACK = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
_RE_BTC_BECH32 = re.compile(r"\bbc1[ac-hj-np-z02-9]{25,59}\b")
_RE_BTC_LEGACY = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_RE_FILE = re.compile(r"(?<![\w/\\.-])[\w-][\w.-]{0,80}?\.(?:%s)\b" % "|".join(FILE_EXTENSIONS), re.I)

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _valid_base58check(addr: str) -> bool:
    num = 0
    for ch in addr:
        if ch not in _B58:
            return False
        num = num * 58 + _B58.index(ch)
    raw = num.to_bytes(25, "big") if num.bit_length() <= 200 else b""
    if len(raw) != 25:
        return False
    checksum = hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4]
    return checksum == raw[-4:]


# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------

KIND_LABELS = {
    "ipv4": "IPv4",
    "ipv6": "IPv6",
    "domain": "Dominio",
    "url": "URL",
    "email": "Correo",
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
    "cve": "CVE",
    "attack": "MITRE ATT&CK",
    "btc": "Bitcoin",
    "file": "Archivo",
}


@dataclass
class IOC:
    kind: str
    value: str
    count: int = 1
    tags: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def defanged(self) -> str:
        return defang(self.value, self.kind)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["defanged"] = self.defanged
        data["label"] = self.label
        return data


def _ip_tags(value: str) -> list[str]:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return []
    tags = []
    if ip.is_private:
        tags.append("privada")
    if ip.is_loopback:
        tags.append("loopback")
    if ip.is_reserved or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        tags.append("reservada")
    return tags


def _is_benign(domain: str) -> bool:
    domain = domain.lower()
    return any(domain == d or domain.endswith("." + d) for d in BENIGN_DOMAINS)


def extract(
    text: str,
    *,
    do_refang: bool = True,
    include_private: bool = False,
    include_benign: bool = True,
) -> list[IOC]:
    """Extrae IOCs de un texto libre.

    Devuelve una lista ordenada por tipo y valor, sin duplicados, con el número de
    apariciones y etiquetas útiles para el analista (privada, conocido, etc.).
    """
    if do_refang:
        text = refang(text)

    found: dict[tuple[str, str], IOC] = {}

    def add(kind: str, value: str, tags: list[str] | None = None) -> None:
        key = (kind, value.lower() if kind not in {"btc"} else value)
        if key in found:
            found[key].count += 1
            return
        found[key] = IOC(kind=kind, value=value, tags=list(tags or []))

    # URLs primero: su host también se registra como dominio o IP.
    url_spans = []
    for m in _RE_URL.finditer(text):
        url = m.group(0).rstrip(".,;:!?)]}'\"")
        url_spans.append((m.start(), m.start() + len(url)))
        host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url, flags=re.I).split("/")[0].split(":")[0].split("@")[-1]
        if not include_benign and _is_benign(host.lower()):
            continue
        add("url", url, ["conocido"] if _is_benign(host.lower()) else [])

    for m in _RE_EMAIL.finditer(text):
        add("email", m.group(0))

    for m in _RE_IPV4.finditer(text):
        tags = _ip_tags(m.group(0))
        if tags and not include_private:
            continue
        add("ipv4", m.group(0), tags)

    for m in _RE_IPV6.finditer(text):
        cand = m.group(0)
        if cand.count(":") < 2 or not re.search(r"[a-fA-F]|::", cand):
            continue  # evita horas como 12:30:45
        try:
            ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        tags = _ip_tags(cand)
        if tags and not include_private:
            continue
        add("ipv6", cand, tags)

    for m in _RE_DOMAIN.finditer(text):
        domain, tld = m.group(1).rstrip("."), m.group(2).lower()
        if tld not in TLDS:
            continue
        if re.fullmatch(r"[\d.]+", domain):
            continue
        benign = _is_benign(domain)
        if benign and not include_benign:
            continue
        add("domain", domain.lower(), ["conocido"] if benign else [])

    for regex, kind in ((_RE_SHA512, "sha512"), (_RE_SHA256, "sha256"), (_RE_SHA1, "sha1"), (_RE_MD5, "md5")):
        for m in regex.finditer(text):
            add(kind, m.group(0).lower())

    for m in _RE_CVE.finditer(text):
        add("cve", m.group(0).upper())

    for m in _RE_ATTACK.finditer(text):
        add("attack", m.group(0))

    for m in _RE_BTC_BECH32.finditer(text):
        add("btc", m.group(0))
    for m in _RE_BTC_LEGACY.finditer(text):
        if _valid_base58check(m.group(0)):
            add("btc", m.group(0))

    for m in _RE_FILE.finditer(text):
        name = m.group(0).strip()
        if any(s <= m.start() < e for s, e in url_spans):
            continue
        add("file", name)

    order = list(KIND_LABELS)
    return sorted(found.values(), key=lambda i: (order.index(i.kind), i.value.lower()))


def summarize(iocs: list[IOC]) -> dict[str, int]:
    """Cuenta los IOCs por tipo (etiqueta legible)."""
    counts: dict[str, int] = {}
    for ioc in iocs:
        counts[ioc.label] = counts.get(ioc.label, 0) + 1
    return counts
