"""Análisis de logs: SSH (auth.log), servidores web (formato combinado) y eventos de Windows (CSV).

Cada detección devuelve un hallazgo con severidad, evidencia y técnicas MITRE ATT&CK.
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import unquote_plus

from . import decoder
from .case import Finding

# ---------------------------------------------------------------------------
# Modelo
# ---------------------------------------------------------------------------


@dataclass
class Event:
    timestamp: datetime | None
    source_ip: str
    user: str
    action: str  # p. ej. "fail", "success", "request", "4625"
    detail: str
    raw: str


@dataclass
class LogReport:
    log_type: str
    events: list[Event]
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, object] = field(default_factory=dict)

    @property
    def techniques(self) -> list[str]:
        out: list[str] = []
        for f in self.findings:
            for t in f.techniques:
                if t not in out:
                    out.append(t)
        return out


# ---------------------------------------------------------------------------
# Detección del tipo de log
# ---------------------------------------------------------------------------

_RE_SSH = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T[\d:.+-]+)\s+\S+\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_RE_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
_RE_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)")
_RE_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[\d.a-fA-F:]+)")

_RE_WEB = re.compile(
    r'^(?P<ip>[\d.a-fA-F:]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]+))?" (?P<status>\d{3}) (?P<size>\d+|-)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def detect_type(text: str) -> str:
    lines = [l for l in text.splitlines() if l.strip()][:50]
    if not lines:
        return "desconocido"
    if sum(1 for l in lines if _RE_SSH.match(l)) >= max(1, len(lines) // 3):
        return "ssh"
    if sum(1 for l in lines if _RE_WEB.match(l)) >= max(1, len(lines) // 3):
        return "web"
    header = lines[0].lower()
    if ("event" in header and "id" in header) or "eventid" in header.replace(" ", ""):
        return "windows"
    return "desconocido"


def _parse_syslog_ts(ts: str, year: int) -> datetime | None:
    for fmt in ("%Y %b %d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            if fmt.startswith("%Y %b"):
                return datetime.strptime(f"{year} {' '.join(ts.split())}", fmt)
            return datetime.strptime(ts[:19], fmt)
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


def analyze_ssh(text: str, *, threshold: int = 5, spray_users: int = 4, year: int | None = None) -> LogReport:
    year = year or datetime.now().year
    events: list[Event] = []
    for line in text.splitlines():
        m = _RE_SSH.match(line.strip())
        if not m:
            continue
        ts = _parse_syslog_ts(m.group("ts"), year)
        msg = m.group("msg")
        if fm := _RE_SSH_FAIL.search(msg):
            events.append(Event(ts, fm.group("ip"), fm.group("user"), "fail", msg, line))
        elif om := _RE_SSH_OK.search(msg):
            events.append(Event(ts, om.group("ip"), om.group("user"), "success", msg, line))
        elif im := _RE_SSH_INVALID.search(msg):
            events.append(Event(ts, im.group("ip"), im.group("user") or "(vacío)", "invalid", msg, line))

    report = LogReport("SSH (auth.log)", events)
    fails = [e for e in events if e.action == "fail"]
    oks = [e for e in events if e.action == "success"]
    fails_by_ip = Counter(e.source_ip for e in fails)
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    for e in fails + [x for x in events if x.action == "invalid"]:
        users_by_ip[e.source_ip].add(e.user)

    for ip, n in fails_by_ip.most_common():
        if n < threshold:
            continue
        users = users_by_ip[ip]
        if len(users) >= spray_users:
            report.findings.append(
                Finding(
                    title=f"Password spraying por SSH desde {ip}",
                    severity="Alta",
                    description=f"{n} intentos fallidos contra {len(users)} usuarios distintos desde la misma IP.",
                    source="Analizador de logs",
                    techniques=["T1110.003", "T1021.004"],
                    evidence=[f"Usuarios probados: {', '.join(sorted(users)[:10])}"],
                )
            )
        else:
            report.findings.append(
                Finding(
                    title=f"Fuerza bruta por SSH desde {ip}",
                    severity="Media",
                    description=f"{n} intentos fallidos de contraseña contra: {', '.join(sorted(users))}.",
                    source="Analizador de logs",
                    techniques=["T1110.001", "T1021.004"],
                    evidence=[e.raw for e in fails if e.source_ip == ip][:3],
                )
            )

    for ok in oks:
        prior = [f for f in fails if f.source_ip == ok.source_ip and (not f.timestamp or not ok.timestamp or f.timestamp <= ok.timestamp)]
        if len(prior) >= threshold:
            report.findings.append(
                Finding(
                    title=f"Acceso exitoso tras fuerza bruta: {ok.user} desde {ok.source_ip}",
                    severity="Crítica",
                    description=(
                        f"La IP {ok.source_ip} falló {len(prior)} veces y luego inició sesión como «{ok.user}». "
                        "Posible cuenta comprometida: revisar la sesión, cambiar la contraseña y aislar el equipo."
                    ),
                    source="Analizador de logs",
                    techniques=["T1110", "T1078", "T1021.004"],
                    evidence=[ok.raw],
                )
            )
        elif ok.user == "root":
            report.findings.append(
                Finding(
                    title=f"Inicio de sesión directo como root desde {ok.source_ip}",
                    severity="Media",
                    description="El acceso remoto directo como root es una mala práctica y dificulta la trazabilidad.",
                    source="Analizador de logs",
                    techniques=["T1078"],
                    evidence=[ok.raw],
                )
            )

    report.stats = {
        "Eventos": len(events),
        "Fallos": len(fails),
        "Accesos exitosos": len(oks),
        "IPs atacantes": len(fails_by_ip),
        "Top IPs": fails_by_ip.most_common(10),
        "Top usuarios": Counter(e.user for e in fails).most_common(10),
    }
    return report


# ---------------------------------------------------------------------------
# Web (Apache / Nginx formato combinado)
# ---------------------------------------------------------------------------

WEB_RULES: list[tuple[str, re.Pattern, str, list[str]]] = [
    (
        "Inyección SQL",
        re.compile(
            r"(union(\s|\+|/\*\*/)+select|'\s*or\s*'?1'?\s*=\s*'?1|\bor\s+1=1\b|sleep\(\d+\)|benchmark\(|information_schema|xp_cmdshell|' ?--)",
            re.I,
        ),
        "Alta",
        ["T1190"],
    ),
    ("Cross-Site Scripting (XSS)", re.compile(r"(<script|%3cscript|javascript:|onerror\s*=|onload\s*=|alert\()", re.I), "Media", ["T1190"]),
    (
        "Path traversal / LFI",
        re.compile(r"(\.\./|\.\.%2f|%2e%2e/|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://filter)", re.I),
        "Alta",
        ["T1190", "T1083"],
    ),
    (
        "Inyección de comandos",
        re.compile(r"(;|\||%7c|`|\$\()\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b", re.I),
        "Alta",
        ["T1190", "T1059.004"],
    ),
    (
        "Posible web shell",
        re.compile(r"(/(shell|cmd|c99|r57|wso|b374k)\.(php|aspx?|jsp)|[?&](cmd|exec|command)=)", re.I),
        "Crítica",
        ["T1505.003"],
    ),
    ("Log4Shell / JNDI", re.compile(r"\$\{jndi:", re.I), "Crítica", ["T1190"]),
    (
        "Acceso a archivos sensibles",
        re.compile(r"/(\.env|\.git/|wp-config\.php|config\.php\.bak|\.htpasswd|id_rsa|backup\.(zip|sql|tar))", re.I),
        "Media",
        ["T1083"],
    ),
]

SCANNER_UA = re.compile(
    r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wfuzz|ffuf|wpscan|nuclei|acunetix|nessus|openvas|hydra|curl/|python-requests|go-http-client)",
    re.I,
)


def analyze_web(text: str, *, scan_404: int = 20) -> LogReport:
    events: list[Event] = []
    rule_hits: dict[str, list[Event]] = defaultdict(list)
    scanners: dict[str, set[str]] = defaultdict(set)
    not_found: Counter = Counter()
    statuses: Counter = Counter()
    for line in text.splitlines():
        m = _RE_WEB.match(line.strip())
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            ts = None
        path = m.group("path")
        decoded = unquote_plus(path)
        status = m.group("status")
        ua = m.group("ua") or ""
        ev = Event(ts, m.group("ip"), m.group("user"), status, f"{m.group('method')} {path}", line)
        events.append(ev)
        statuses[status[0] + "xx"] += 1
        if status == "404":
            not_found[ev.source_ip] += 1
        for name, regex, _sev, _tech in WEB_RULES:
            if regex.search(decoded) or regex.search(path) or (name.startswith("Log4Shell") and regex.search(line)):
                rule_hits[name].append(ev)
        if sm := SCANNER_UA.search(ua):
            scanners[ev.source_ip].add(sm.group(1).rstrip("/"))

    report = LogReport("Web (Apache/Nginx)", events)
    for name, _regex, sev, tech in WEB_RULES:
        hits = rule_hits.get(name)
        if not hits:
            continue
        ips = Counter(e.source_ip for e in hits)
        success = [e for e in hits if e.action.startswith("2")]
        severity = sev
        if success and sev in {"Media", "Alta"}:
            severity = "Alta" if sev == "Media" else "Crítica"
        report.findings.append(
            Finding(
                title=f"{name}: {len(hits)} petición(es) desde {len(ips)} IP(s)",
                severity=severity,
                description=(
                    f"IPs principales: {', '.join(ip for ip, _ in ips.most_common(5))}. "
                    + (
                        f"{len(success)} respondieron con código 2xx: revisar si el ataque tuvo éxito."
                        if success
                        else "Ninguna respondió con éxito (2xx)."
                    )
                ),
                source="Analizador de logs",
                techniques=tech,
                evidence=[e.detail for e in hits[:5]],
            )
        )
    for ip, tools in scanners.items():
        report.findings.append(
            Finding(
                title=f"Escáner automatizado desde {ip}",
                severity="Media",
                description=f"User-Agent de herramientas de escaneo: {', '.join(sorted(tools))}.",
                source="Analizador de logs",
                techniques=["T1595.002"],
                evidence=[e.raw for e in events if e.source_ip == ip][:3],
            )
        )
    for ip, n in not_found.items():
        if n >= scan_404:
            report.findings.append(
                Finding(
                    title=f"Enumeración de rutas desde {ip} ({n} respuestas 404)",
                    severity="Baja",
                    description="Muchas rutas inexistentes en poco tiempo: típico de fuerza bruta de directorios.",
                    source="Analizador de logs",
                    techniques=["T1595.003"],
                )
            )
    report.stats = {
        "Peticiones": len(events),
        "IPs únicas": len({e.source_ip for e in events}),
        "Códigos": dict(statuses),
        "Top IPs": Counter(e.source_ip for e in events).most_common(10),
    }
    return report


# ---------------------------------------------------------------------------
# Windows (CSV exportado del Visor de eventos o de PowerShell)
# ---------------------------------------------------------------------------

WIN_EVENTS = {
    "4624": "Inicio de sesión correcto",
    "4625": "Inicio de sesión fallido",
    "4672": "Privilegios especiales asignados",
    "4688": "Proceso creado",
    "4698": "Tarea programada creada",
    "4720": "Cuenta de usuario creada",
    "4732": "Usuario añadido a grupo local",
    "1102": "Registro de auditoría borrado",
    "7045": "Servicio instalado",
}

_SUSPICIOUS_CMD = re.compile(
    r"(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|downloadstring|invoke-expression|\biex\b|frombase64string|"
    r"mimikatz|sekurlsa|vssadmin(\.exe)?\s+delete\s+shadows|wbadmin(\.exe)?\s+delete|bcdedit.*recoveryenabled\s+no|"
    r"set-mppreference\s+-disable|certutil.*-urlcache|bitsadmin.*/transfer|rundll32.*,|regsvr32.*/i:http)",
    re.I,
)


def _col(row: dict, *names: str) -> str:
    lower = {k.lower().replace(" ", ""): v for k, v in row.items() if k}
    for n in names:
        if n in lower and lower[n]:
            return str(lower[n])
    return ""


def analyze_windows(text: str, *, threshold: int = 5) -> LogReport:
    reader = csv.DictReader(io.StringIO(text))
    events: list[Event] = []
    for row in reader:
        eid = _col(row, "eventid", "id", "eventcode")
        msg = _col(row, "message", "mensaje", "description", "details")
        ts_raw = _col(row, "timecreated", "date", "datetime", "fecha", "timestamp")
        ts = None
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p"):
            try:
                ts = datetime.strptime(ts_raw.strip()[:19] if "%p" not in fmt else ts_raw.strip(), fmt)
                break
            except ValueError:
                continue
        user = _col(row, "targetusername", "user", "username", "account")
        if not user:
            um = re.search(r"(?:Account Name|Nombre de cuenta):\s*(\S+)", msg)
            user = um.group(1) if um else ""
        ip = _col(row, "ipaddress", "sourceip", "source_ip", "ip")
        if not ip:
            im = re.search(r"(?:Source Network Address|Dirección de red de origen):\s*([\d.a-fA-F:]+)", msg)
            ip = im.group(1) if im else ""
        cmd = _col(row, "commandline", "processcommandline", "command", "linea_comandos")
        proc = _col(row, "newprocessname", "processname", "image", "proceso")
        detail = cmd or msg or proc
        events.append(Event(ts, ip, user, eid, detail, ",".join(v or "" for v in row.values())))

    report = LogReport("Windows (eventos de seguridad)", events)
    fails = [e for e in events if e.action == "4625"]
    by_ip = Counter(e.source_ip or "(desconocida)" for e in fails)
    for ip, n in by_ip.items():
        if n >= threshold:
            users = {e.user for e in fails if (e.source_ip or "(desconocida)") == ip}
            spray = len(users) >= 4
            report.findings.append(
                Finding(
                    title=("Password spraying" if spray else "Fuerza bruta") + f" en Windows desde {ip}",
                    severity="Alta" if spray else "Media",
                    description=f"{n} eventos 4625 contra {len(users)} cuenta(s): {', '.join(sorted(users)[:8])}.",
                    source="Analizador de logs",
                    techniques=["T1110.003" if spray else "T1110.001"],
                )
            )
            if any(e.action == "4624" and e.source_ip == ip for e in events):
                report.findings.append(
                    Finding(
                        title=f"Inicio de sesión correcto desde {ip} tras fallos repetidos",
                        severity="Crítica",
                        description="Hubo un 4624 desde la misma IP que generó los fallos: posible cuenta comprometida.",
                        source="Analizador de logs",
                        techniques=["T1078", "T1110"],
                    )
                )
    single_rules = {
        "1102": ("Se borró el registro de auditoría de seguridad", "Alta", ["T1070.001"]),
        "4720": ("Se creó una cuenta de usuario local", "Media", ["T1136.001"]),
        "4698": ("Se creó una tarea programada", "Media", ["T1053.005"]),
        "7045": ("Se instaló un servicio nuevo", "Media", ["T1543.003"]),
    }
    for eid, (title, sev, tech) in single_rules.items():
        hits = [e for e in events if e.action == eid]
        if hits:
            report.findings.append(
                Finding(
                    title=f"{title} ({len(hits)})",
                    severity=sev,
                    description=f"Evento {eid}. Usuarios: {', '.join(sorted({h.user for h in hits if h.user})) or 'n/d'}.",
                    source="Analizador de logs",
                    techniques=tech,
                    evidence=[h.detail[:200] for h in hits[:3]],
                )
            )
    for e in events:
        if e.action == "4688" and (m := _SUSPICIOUS_CMD.search(e.detail)):
            low = m.group(0).lower()
            tech = ["T1059.001"] if "powershell" in e.detail.lower() or "pwsh" in e.detail.lower() else []
            if "enc" in low or "frombase64" in low:
                tech.append("T1027")
            if "vssadmin" in low or "wbadmin" in low or "bcdedit" in low:
                tech = ["T1490"]
            if "mimikatz" in low or "sekurlsa" in low:
                tech = ["T1003"]
            if "set-mppreference" in low:
                tech = ["T1562.001"]
            if "certutil" in low or "bitsadmin" in low or "downloadstring" in low:
                tech.append("T1105")
            tech = tech or ["T1059.003"]
            decoded = ""
            if "enc" in low:
                try:
                    decoded = decoder.powershell_decode(e.detail.encode()).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001 - la decodificación es un extra
                    decoded = ""
            report.findings.append(
                Finding(
                    title=f"Línea de comandos sospechosa: {m.group(0)[:40]}",
                    severity="Crítica" if tech == ["T1490"] or "T1003" in tech else "Alta",
                    description=f"Proceso creado por {e.user or 'n/d'}: {e.detail[:300]}"
                    + (f" — Comando decodificado: {decoded[:300]}" if decoded else ""),
                    source="Analizador de logs",
                    techniques=tech,
                    evidence=[e.detail[:400]],
                )
            )
    report.stats = {
        "Eventos": len(events),
        "Por ID": dict(Counter(e.action for e in events).most_common()),
        "Fallos de inicio": len(fails),
    }
    return report


def analyze(text: str, log_type: str | None = None, **options) -> LogReport:
    """Analiza un log. `options` admite threshold, spray_users (SSH/Windows) y scan_404 (web)."""
    kind = log_type if log_type and log_type != "auto" else detect_type(text)
    if kind == "ssh":
        return analyze_ssh(text, **{k: v for k, v in options.items() if k in {"threshold", "spray_users", "year"}})
    if kind == "web":
        return analyze_web(text, **{k: v for k, v in options.items() if k == "scan_404"})
    if kind == "windows":
        return analyze_windows(text, **{k: v for k, v in options.items() if k == "threshold"})
    raise ValueError("No se reconoce el formato del log. Formatos soportados: auth.log (SSH), Apache/Nginx y CSV de eventos de Windows.")
