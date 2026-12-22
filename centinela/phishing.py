"""Triaje de correos sospechosos (.eml): autenticación, suplantación, enlaces y adjuntos."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from urllib.parse import urlparse

from . import iocs as ioc_mod
from .case import Finding

# ---------------------------------------------------------------------------
# Datos de referencia
# ---------------------------------------------------------------------------

BRANDS: dict[str, list[str]] = {
    "bancolombia": ["bancolombia.com", "bancolombia.com.co", "grupobancolombia.com"],
    "davivienda": ["davivienda.com"],
    "bbva": ["bbva.com", "bbva.com.co", "bbva.es"],
    "nequi": ["nequi.com.co"],
    "daviplata": ["daviplata.com"],
    "dian": ["dian.gov.co"],
    "bancodebogota": ["bancodebogota.com", "bancodebogota.com.co"],
    "falabella": ["falabella.com", "bancofalabella.com.co"],
    "mercadolibre": ["mercadolibre.com", "mercadolibre.com.co", "mercadopago.com"],
    "servientrega": ["servientrega.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"],
    "office365": ["microsoft.com", "office.com", "microsoftonline.com"],
    "outlook": ["outlook.com", "microsoft.com", "live.com"],
    "google": ["google.com", "gmail.com", "googlemail.com"],
    "gmail": ["gmail.com", "google.com"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "amazon": ["amazon.com", "amazon.es", "amazon.com.mx"],
    "netflix": ["netflix.com"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
    "whatsapp": ["whatsapp.com"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com", "facebookmail.com"],
    "linkedin": ["linkedin.com"],
}

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "s.id",
    "t.ly",
    "acortar.link",
}

SUSPICIOUS_TLDS = {"xyz", "top", "icu", "buzz", "click", "link", "work", "rest", "zip", "mov", "cf", "ga", "gq", "ml", "tk", "pw", "su"}

DANGEROUS_EXT = {
    "exe",
    "scr",
    "pif",
    "com",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "hta",
    "lnk",
    "msi",
    "jar",
    "iso",
    "img",
    "vhd",
    "one",
    "chm",
    "reg",
}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam", "xls", "doc"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace"}

URGENCY_TERMS = [
    "urgente",
    "inmediatamente",
    "suspendida",
    "suspendido",
    "bloqueada",
    "bloqueado",
    "verifique su cuenta",
    "verifica tu cuenta",
    "actualice sus datos",
    "actualiza tus datos",
    "confirme su identidad",
    "confirma tu identidad",
    "contraseña",
    "clave",
    "24 horas",
    "48 horas",
    "último aviso",
    "ultimo aviso",
    "embargo",
    "multa",
    "factura pendiente",
    "pago pendiente",
    "premio",
    "ganador",
    "reembolso",
    "devolución de impuestos",
    "urgent",
    "immediately",
    "suspended",
    "verify your account",
    "password",
    "final notice",
    "unusual activity",
    "actividad inusual",
    "inicio de sesión inusual",
]

_SECOND_LEVEL = {"com", "gov", "org", "edu", "net", "co", "ac", "mil", "nom"}


def base_domain(host: str) -> str:
    """Dominio registrable aproximado (soporta com.co, gov.co, co.uk...)."""
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in _SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]


def _normalize(label: str) -> str:
    out = label.lower()
    for a, b in _HOMOGLYPHS:
        out = out.replace(a, b)
    return out


def lookalike_brand(domain: str) -> str | None:
    """Devuelve la marca suplantada si el dominio imita a una marca conocida."""
    domain = domain.lower()
    try:
        if "xn--" in domain:
            domain = domain.encode("ascii").decode("idna")
    except UnicodeError:
        pass
    base = base_domain(domain)
    for official in BRANDS.values():
        if base in official:
            return None
    label = base.split(".")[0]
    compact = label.replace("-", "")
    for brand in BRANDS:
        if len(brand) < 4:
            if brand == compact:
                return brand
            continue
        if brand in compact:
            return brand
        dist = _levenshtein(_normalize(compact), brand)
        if 0 < dist <= (1 if len(brand) <= 6 else 2):
            return brand
        if _normalize(compact) == brand:
            return brand
    return None


def is_official(domain: str, brand: str) -> bool:
    return base_domain(domain) in BRANDS.get(brand, [])


# ---------------------------------------------------------------------------
# Parser HTML de enlaces
# ---------------------------------------------------------------------------


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.forms = 0
        self.scripts = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self._href = attrs["href"]
            self._text = []
        elif tag == "form":
            self.forms += 1
        elif tag == "script":
            self.scripts += 1

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


# ---------------------------------------------------------------------------
# Modelo del informe
# ---------------------------------------------------------------------------


@dataclass
class Check:
    name: str
    points: int
    detail: str
    techniques: list[str] = field(default_factory=list)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    flags: list[str] = field(default_factory=list)


@dataclass
class Link:
    href: str
    text: str
    domain: str
    flags: list[str] = field(default_factory=list)


@dataclass
class PhishingReport:
    subject: str
    sender: str
    sender_name: str
    sender_domain: str
    reply_to: str
    return_path: str
    date: str
    auth: dict[str, str]
    received_hops: list[str]
    links: list[Link]
    attachments: list[Attachment]
    checks: list[Check]
    iocs: list[ioc_mod.IOC]
    body_preview: str

    @property
    def score(self) -> int:
        return min(100, sum(c.points for c in self.checks))

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 70:
            return "CRÍTICO"
        if s >= 45:
            return "ALTO"
        if s >= 20:
            return "MEDIO"
        return "BAJO"

    @property
    def techniques(self) -> list[str]:
        out: list[str] = []
        for c in self.checks:
            for t in c.techniques:
                if t not in out:
                    out.append(t)
        return out

    def actions(self) -> list[str]:
        if self.verdict in {"CRÍTICO", "ALTO"}:
            return [
                "Bloquear el remitente y los dominios maliciosos en la pasarela de correo.",
                "Buscar el mismo correo en otros buzones (mismo asunto, remitente o hash de adjunto) y retirarlo.",
                "Bloquear las URLs e IPs en el proxy/firewall y añadirlas a la lista de IOCs.",
                "Si alguien hizo clic o abrió el adjunto: aislar el equipo, restablecer credenciales y revisar sesiones activas.",
                "Notificar al usuario que lo reportó y reforzar la concienciación sobre phishing.",
            ]
        if self.verdict == "MEDIO":
            return [
                "Revisar manualmente enlaces y adjuntos en un entorno aislado (sandbox).",
                "Verificar con el remitente por un canal alternativo antes de actuar.",
                "Vigilar si llegan correos similares a otros usuarios.",
            ]
        return ["Sin indicios fuertes de phishing. Cerrar como falso positivo si el contexto lo confirma."]

    def to_dict(self) -> dict:
        return {
            "asunto": self.subject,
            "remitente": self.sender,
            "nombre_visible": self.sender_name,
            "responder_a": self.reply_to,
            "return_path": self.return_path,
            "fecha": self.date,
            "puntuacion": self.score,
            "veredicto": self.verdict,
            "autenticacion": self.auth,
            "senales": [asdict(c) for c in self.checks],
            "enlaces": [asdict(l) for l in self.links],
            "adjuntos": [asdict(a) for a in self.attachments],
            "iocs": [i.to_dict() for i in self.iocs],
            "tecnicas": self.techniques,
            "acciones": self.actions(),
        }

    def to_findings(self) -> list[Finding]:
        severity = {"CRÍTICO": "Crítica", "ALTO": "Alta", "MEDIO": "Media", "BAJO": "Baja"}[self.verdict]
        main = Finding(
            title=f"Correo sospechoso: {self.subject[:80] or '(sin asunto)'}",
            severity=severity,
            description=(
                f"Remitente {self.sender} · Puntuación {self.score}/100 · Veredicto {self.verdict}. "
                + " ".join(c.detail for c in self.checks[:4])
            ),
            source="Analizador de phishing",
            techniques=self.techniques,
            evidence=[c.detail for c in self.checks],
        )
        return [main]


# ---------------------------------------------------------------------------
# Análisis
# ---------------------------------------------------------------------------


def _parse_auth(msg: EmailMessage) -> dict[str, str]:
    raw = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    raw += " " + " ".join(str(v) for v in (msg.get_all("Received-SPF") or []))
    out = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*(\w+)", raw, re.I)
        if m:
            out[mech] = m.group(1).lower()
        elif mech == "spf":
            m = re.search(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", raw.strip(), re.I)
            out[mech] = m.group(1).lower() if m else "none"
        else:
            out[mech] = "none"
    return out


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(">") if "@" in address else ""


def _ext_chain(filename: str) -> list[str]:
    return [p.lower() for p in filename.split(".")[1:]]


def analyze(raw: bytes) -> PhishingReport:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    sender_domain = _domain_of(from_addr)
    reply_to = ", ".join(a for _, a in getaddresses([str(msg.get("Reply-To", ""))]) if a)
    return_path = parseaddr(str(msg.get("Return-Path", "")))[1]
    subject = str(msg.get("Subject", ""))
    auth = _parse_auth(msg)
    received = [" ".join(str(r).split()) for r in (msg.get_all("Received") or [])]

    texts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        ctype = part.get_content_type()
        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            att = Attachment(
                filename=filename or "(sin nombre)",
                content_type=ctype,
                size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            )
            exts = _ext_chain(att.filename)
            if len(exts) >= 2 and exts[-1] in DANGEROUS_EXT:
                att.flags.append("doble extensión")
            if exts and exts[-1] in DANGEROUS_EXT:
                att.flags.append("tipo ejecutable/peligroso")
            if exts and exts[-1] in MACRO_EXT:
                att.flags.append("Office con macros")
            if exts and exts[-1] in ARCHIVE_EXT:
                att.flags.append("archivo comprimido")
            if exts and exts[-1] in {"html", "htm", "svg"}:
                att.flags.append("HTML adjunto (posible smuggling)")
            if payload[:2] == b"MZ" and (not exts or exts[-1] not in {"exe", "dll", "scr"}):
                att.flags.append("ejecutable disfrazado")
            attachments.append(att)
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("latin-1", "replace")
        if ctype == "text/html":
            html_parts.append(content)
        elif ctype.startswith("text/"):
            texts.append(content)

    parser = _LinkParser()
    for h in html_parts:
        parser.feed(h)
    plain_from_html = re.sub(r"<[^>]+>", " ", " ".join(html_parts))
    full_text = "\n".join(texts) + "\n" + plain_from_html

    links: list[Link] = []
    seen = set()
    for href, text in parser.links:
        if href in seen or not href.lower().startswith(("http", "ftp")):
            continue
        seen.add(href)
        links.append(Link(href=href, text=text, domain=(urlparse(href).hostname or "").lower()))
    for m in re.finditer(r"\bhttps?://[^\s\"'<>]+", "\n".join(texts)):
        href = m.group(0).rstrip(".,;)")
        if href not in seen:
            seen.add(href)
            links.append(Link(href=href, text="", domain=(urlparse(href).hostname or "").lower()))

    checks: list[Check] = []

    # 1) Autenticación
    if auth["spf"] in {"fail", "softfail"}:
        checks.append(Check("SPF", 15, f"SPF = {auth['spf']}: el servidor emisor no está autorizado por el dominio del remitente."))
    elif auth["spf"] in {"none", "neutral"}:
        checks.append(Check("SPF", 5, f"SPF = {auth['spf']}: no se pudo validar el origen."))
    if auth["dkim"] in {"fail", "none"}:
        checks.append(Check("DKIM", 10 if auth["dkim"] == "fail" else 4, f"DKIM = {auth['dkim']}: el mensaje no tiene una firma válida."))
    if auth["dmarc"] in {"fail"}:
        checks.append(Check("DMARC", 15, "DMARC = fail: el dominio del remitente rechaza este correo."))

    # 2) Reply-To / Return-Path
    reply_domains = {_domain_of(a) for a in reply_to.split(",") if a.strip()}
    if reply_domains and sender_domain and any(base_domain(d) != base_domain(sender_domain) for d in reply_domains):
        checks.append(
            Check("Reply-To", 15, f"Reply-To ({reply_to}) apunta a un dominio distinto del remitente ({sender_domain}).", ["T1566"])
        )
    rp_domain = _domain_of(return_path)
    if rp_domain and sender_domain and base_domain(rp_domain) != base_domain(sender_domain):
        checks.append(Check("Return-Path", 5, f"Return-Path ({return_path}) no coincide con el remitente."))

    # 3) Suplantación de marca
    sender_brand = lookalike_brand(sender_domain) if sender_domain else None
    if sender_brand:
        checks.append(
            Check(
                "Dominio look-alike",
                25,
                f"El dominio del remitente «{sender_domain}» imita a la marca «{sender_brand}».",
                ["T1583.001", "T1656", "T1566"],
            )
        )
    lowered_name = (from_name or "").lower().replace(" ", "")
    for brand in BRANDS:
        if brand in lowered_name and sender_domain and not is_official(sender_domain, brand):
            checks.append(
                Check(
                    "Nombre visible",
                    15,
                    f"El nombre visible «{from_name}» usa la marca «{brand}» pero el correo viene de «{sender_domain}».",
                    ["T1656"],
                )
            )
            break

    # 4) Enlaces
    link_points = 0
    for link in links:
        host = link.domain
        try:
            ipaddress.ip_address(host)
            link.flags.append("URL con IP")
        except ValueError:
            pass
        if base_domain(host) in SHORTENERS or host in SHORTENERS:
            link.flags.append("acortador")
        if "xn--" in host:
            link.flags.append("punycode")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            link.flags.append("TLD sospechoso")
        brand = lookalike_brand(host) if host else None
        if brand:
            link.flags.append(f"imita «{brand}»")
        shown = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", link.text or "", re.I)
        if shown and host and base_domain(shown.group(1)) != base_domain(host):
            link.flags.append(f"el texto muestra «{shown.group(1)}»")
        if link.href.lower().startswith("http://"):
            link.flags.append("sin HTTPS")
        if link.flags:
            link_points += 8 + 4 * (len(link.flags) - 1)
    if link_points:
        flagged = [l for l in links if l.flags]
        checks.append(
            Check(
                "Enlaces",
                min(35, link_points),
                f"{len(flagged)} enlace(s) sospechoso(s): "
                + "; ".join(f"{l.domain or l.href} ({', '.join(l.flags)})" for l in flagged[:3]),
                ["T1566.002", "T1204.001"],
            )
        )

    # 5) Adjuntos
    for att in attachments:
        if not att.flags:
            continue
        pts = 0
        techniques = ["T1566.001"]
        if "doble extensión" in att.flags:
            pts += 20
            techniques.append("T1036.007")
        if "tipo ejecutable/peligroso" in att.flags or "ejecutable disfrazado" in att.flags:
            pts += 20
            techniques.append("T1204.002")
        if "Office con macros" in att.flags:
            pts += 15
            techniques.append("T1204.002")
        if "HTML adjunto (posible smuggling)" in att.flags:
            pts += 15
            techniques.append("T1027")
        if "archivo comprimido" in att.flags:
            pts += 5
        checks.append(Check("Adjunto", pts, f"Adjunto «{att.filename}»: {', '.join(att.flags)}.", techniques))

    # 6) Lenguaje de urgencia
    lower_text = (subject + "\n" + full_text).lower()
    hits = sorted({t for t in URGENCY_TERMS if t in lower_text})
    if hits:
        checks.append(Check("Urgencia", min(15, 5 * len(hits)), "Lenguaje de presión o credenciales: " + ", ".join(hits[:6]) + "."))

    if parser.forms:
        checks.append(Check("Formulario", 10, "El HTML contiene un formulario: puede pedir datos dentro del correo."))

    # IOCs del correo (sin dominios oficiales de marca como ruido)
    ioc_text = "\n".join(
        [str(msg.get("From", "")), reply_to, return_path, "\n".join(received), full_text, "\n".join(l.href for l in links)]
        + [a.sha256 + " " + a.filename for a in attachments]
    )
    found = ioc_mod.extract(ioc_text, include_private=False)

    return PhishingReport(
        subject=subject,
        sender=from_addr,
        sender_name=from_name,
        sender_domain=sender_domain,
        reply_to=reply_to,
        return_path=return_path,
        date=str(msg.get("Date", "")),
        auth=auth,
        received_hops=received,
        links=links,
        attachments=attachments,
        checks=checks,
        iocs=found,
        body_preview=" ".join(full_text.split())[:600],
    )
