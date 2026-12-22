"""Análisis estático básico de archivos: hashes, tipo real, entropía, cadenas, PE, macros y YARA."""

from __future__ import annotations

import hashlib
import io
import math
import re
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import iocs as ioc_mod
from .case import Finding

MAGIC = [
    (b"MZ", "Ejecutable de Windows (PE)", {"exe", "dll", "scr", "sys", "com", "cpl", "ocx"}),
    (b"\x7fELF", "Ejecutable de Linux (ELF)", {"elf", "so", "bin", ""}),
    (b"%PDF", "Documento PDF", {"pdf"}),
    (b"PK\x03\x04", "Archivo ZIP / Office OOXML", {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk", "odt"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Documento OLE (Office 97-2003 / MSI)", {"doc", "xls", "ppt", "msi", "msg"}),
    (b"Rar!\x1a\x07", "Archivo RAR", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "Archivo 7-Zip", {"7z"}),
    (b"\x1f\x8b", "Archivo GZIP", {"gz", "tgz"}),
    (b"\x89PNG\r\n\x1a\n", "Imagen PNG", {"png"}),
    (b"\xff\xd8\xff", "Imagen JPEG", {"jpg", "jpeg"}),
    (b"GIF8", "Imagen GIF", {"gif"}),
    (b"{\\rtf", "Documento RTF", {"rtf", "doc"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "Acceso directo de Windows (LNK)", {"lnk"}),
    (b"CD001", "Imagen de disco ISO", {"iso"}),
]

SUSPICIOUS_IMPORTS = {
    "VirtualAlloc": "reserva memoria ejecutable",
    "VirtualAllocEx": "reserva memoria en otro proceso",
    "WriteProcessMemory": "escribe en otro proceso",
    "CreateRemoteThread": "inyección de hilos remotos",
    "NtUnmapViewOfSection": "process hollowing",
    "SetWindowsHookExA": "posible keylogger",
    "SetWindowsHookExW": "posible keylogger",
    "GetAsyncKeyState": "posible keylogger",
    "URLDownloadToFileA": "descarga archivos",
    "URLDownloadToFileW": "descarga archivos",
    "InternetOpenUrlA": "conexión HTTP",
    "InternetOpenUrlW": "conexión HTTP",
    "WinExec": "ejecuta comandos",
    "ShellExecuteA": "ejecuta comandos",
    "ShellExecuteW": "ejecuta comandos",
    "IsDebuggerPresent": "antidepuración",
    "CryptEncrypt": "cifrado (posible ransomware)",
    "RegSetValueExA": "modifica el registro",
    "RegSetValueExW": "modifica el registro",
    "AdjustTokenPrivileges": "eleva privilegios",
}

SCRIPT_PATTERNS = [
    (re.compile(rb"powershell(\.exe)?\s.*-e(nc|ncodedcommand)?\s", re.I), "PowerShell codificado", ["T1059.001", "T1027"]),
    (re.compile(rb"(downloadstring|downloadfile|invoke-webrequest|iwr\s|wget\s|curl\s)", re.I), "Descarga remota", ["T1105"]),
    (re.compile(rb"(frombase64string|atob\(|base64\s+-d)", re.I), "Decodificación Base64", ["T1140"]),
    (re.compile(rb"(wscript\.shell|shell\.application|createobject\()", re.I), "Objetos de ejecución (VBS/JS)", ["T1059"]),
    (re.compile(rb"(vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit)", re.I), "Borrado de copias de seguridad", ["T1490"]),
    (
        re.compile(rb"(your files (have been|are) encrypted|tus archivos (han sido|fueron) cifrados|bitcoin|\.onion)", re.I),
        "Nota de rescate",
        ["T1486"],
    ),
    (re.compile(rb"(schtasks\s+/create|currentversion\\\\run)", re.I), "Persistencia", ["T1053.005", "T1547.001"]),
]


@dataclass
class FileReport:
    name: str
    size: int
    md5: str
    sha1: str
    sha256: str
    entropy: float
    detected_type: str
    extension: str
    flags: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    iocs: list[ioc_mod.IOC] = field(default_factory=list)
    pe: dict = field(default_factory=dict)
    office: dict = field(default_factory=dict)
    yara_matches: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        total = 3 * len(self.yara_matches)
        if self.flags and self.detected_type.startswith(("Ejecutable", "Script", "Acceso directo")):
            total += 2
        for f in self.flags:
            low = f.lower()
            total += 3 if any(k in low for k in _SEVERE_FLAGS) else 1
        return total

    @property
    def risk(self) -> str:
        score = self.score
        if score >= 8:
            return "Crítica"
        if score >= 5:
            return "Alta"
        if score >= 2:
            return "Media"
        if score >= 1:
            return "Baja"
        return "Informativa"

    def to_findings(self) -> list[Finding]:
        if not self.flags and not self.yara_matches:
            return []
        return [
            Finding(
                title=f"Archivo sospechoso: {self.name}",
                severity=self.risk,
                description=f"{self.detected_type} · SHA-256 {self.sha256} · entropía {self.entropy:.2f}",
                source="Análisis de archivos",
                techniques=self.techniques,
                evidence=self.flags + [f"YARA: {m}" for m in self.yara_matches],
            )
        ]


_SEVERE_FLAGS = (
    "macro",
    "template injection",
    "doble extensión",
    "ejecutable",
    "borrado de copias",
    "desactiva",
    "inyección",
    "mimikatz",
    "credencial",
    "ransom",
    "no coincide",
)


def _email_text(data: bytes) -> str:
    """Texto decodificado (cabeceras y cuerpos) de un .eml, para no partir IOCs en quoted-printable."""
    import email
    from email import policy

    msg = email.message_from_bytes(data, policy=policy.default)
    chunks = [f"{k}: {v}" for k, v in msg.items()]
    for part in msg.walk():
        if part.get_content_maintype() == "text":
            try:
                chunks.append(part.get_content())
            except (LookupError, UnicodeDecodeError):
                chunks.append(part.get_payload(decode=True).decode("latin-1", "replace"))
    return "\n".join(chunks)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def extract_strings(data: bytes, min_len: int = 5, limit: int = 3000) -> list[str]:
    ascii_re = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    out = [m.group(0).decode("ascii") for m in ascii_re.finditer(data)]
    out += [m.group(0).decode("utf-16le") for m in utf16_re.finditer(data)]
    seen, result = set(), []
    for s in out:
        if s not in seen:
            seen.add(s)
            result.append(s)
        if len(result) >= limit:
            break
    return result


def detect_type(data: bytes) -> tuple[str, set[str]]:
    for magic, label, exts in MAGIC:
        if data.startswith(magic) or (magic == b"CD001" and data[0x8001:0x8006] == magic):
            return label, exts
    sample = data[:4096]
    try:
        text_sample = sample.decode("utf-8")
    except UnicodeDecodeError:
        text_sample = sample[:-4].decode("utf-8", "replace") if len(sample) == 4096 else ""
    printable = sum(1 for c in text_sample if c.isprintable() or c in "\r\n\t")
    if text_sample and printable / len(text_sample) > 0.97:
        low = sample.lower()
        head = low[:600]
        if (
            any(h in head for h in (b"received:", b"return-path:", b"mime-version:", b"message-id:"))
            and b"from:" in head
            or head.startswith(b"from:")
        ):
            return "Correo electrónico (EML)", {"eml", "txt", "msg", ""}
        if b"<html" in low or b"<!doctype html" in low:
            return "Documento HTML", {"html", "htm", "hta", "svg", "xhtml"}
        if b"function" in low and (b"var " in low or b"let " in low):
            return "Script (JavaScript)", {"js"}
        if b"powershell" in low or b"$env:" in low or b"invoke-" in low:
            return "Script (PowerShell)", {"ps1"}
        if b"createobject" in low or b"wscript" in low:
            return "Script (VBScript)", {"vbs"}
        if low.startswith(b"#!"):
            return "Script (shell)", {"sh", "py", ""}
        return "Texto", {"txt", "log", "csv", "json", "xml", "md", "ini", "cfg", "eml", "yml", "yaml", ""}
    return "Binario desconocido", set()


def _analyze_pe(data: bytes) -> tuple[dict, list[str], list[str]]:
    try:
        import pefile  # type: ignore
    except ImportError:
        return {"nota": "Instala 'pefile' para ver el detalle del ejecutable."}, [], []
    flags, techniques = [], []
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:  # pefile lanza PEFormatError y otras
        return {"error": str(exc)}, ["PE malformado"], []
    ts = pe.FILE_HEADER.TimeDateStamp
    info = {
        "Arquitectura": "64 bits" if pe.FILE_HEADER.Machine == 0x8664 else "32 bits",
        "Compilado": datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "n/d",
        "Es DLL": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "Secciones": [],
        "Imports sospechosos": [],
    }
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("latin-1")
        ent = sec.get_entropy()
        info["Secciones"].append({"nombre": name, "tamaño": sec.SizeOfRawData, "entropía": round(ent, 2)})
        if ent > 7.2:
            flags.append(f"Sección {name} con entropía alta ({ent:.2f}): posible empaquetado")
            techniques.append("T1027")
        if name.lower() in {"upx0", "upx1", ".aspack", ".themida", ".vmp0"}:
            flags.append(f"Empaquetador conocido ({name})")
            techniques.append("T1027")
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in entry.imports:
            fname = imp.name.decode("latin-1") if imp.name else ""
            if fname in SUSPICIOUS_IMPORTS:
                info["Imports sospechosos"].append(f"{fname} ({SUSPICIOUS_IMPORTS[fname]})")
    if any(
        x.startswith(("WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "NtUnmapViewOfSection"))
        for x in info["Imports sospechosos"]
    ):
        flags.append("Imports típicos de inyección de procesos")
        techniques.append("T1055")
    if any(x.startswith("URLDownloadToFile") for x in info["Imports sospechosos"]):
        flags.append("Descarga archivos de internet")
        techniques.append("T1105")
    if ts and datetime.fromtimestamp(ts, timezone.utc) > datetime.now(timezone.utc):
        flags.append("Fecha de compilación en el futuro (timestamp falsificado)")
    return info, flags, techniques


def _analyze_ooxml(data: bytes) -> tuple[dict, list[str], list[str]]:
    info: dict = {}
    flags, techniques = [], []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            info["Archivos internos"] = len(names)
            macros = [n for n in names if n.lower().endswith("vbaproject.bin")]
            if macros:
                info["Macros VBA"] = macros
                flags.append("Contiene macros VBA")
                techniques.append("T1204.002")
            rels = [n for n in names if n.endswith(".rels")]
            for rel in rels:
                content = zf.read(rel)
                if b'TargetMode="External"' in content and (b"oleObject" in content or b"attachedTemplate" in content):
                    flags.append("Plantilla u objeto remoto (template injection)")
                    techniques.append("T1105")
                    break
            exes = [n for n in names if n.lower().endswith((".exe", ".dll", ".scr", ".js", ".vbs", ".ps1", ".bat", ".lnk", ".hta"))]
            if exes:
                info["Ejecutables dentro"] = exes[:10]
                flags.append("El comprimido contiene ejecutables o scripts")
                techniques.append("T1204.002")
    except zipfile.BadZipFile:
        info["error"] = "ZIP dañado o cifrado"
    return info, flags, techniques


def run_yara(data: bytes, rules_text: str) -> list[str]:
    """Ejecuta reglas YARA si 'yara-python' está instalado."""
    if not rules_text.strip():
        return []
    try:
        import yara  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Instala 'yara-python' para usar reglas YARA.") from exc
    rules = yara.compile(source=rules_text)
    return [m.rule for m in rules.match(data=data)]


def analyze(data: bytes, name: str = "archivo", yara_rules: str = "") -> FileReport:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    detected, expected_exts = detect_type(data)
    report = FileReport(
        name=name,
        size=len(data),
        md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        entropy=entropy(data),
        detected_type=detected,
        extension=ext,
    )
    techniques: list[str] = []

    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-1] in {"exe", "scr", "js", "vbs", "bat", "cmd", "hta", "lnk", "ps1"}:
        report.flags.append(f"Doble extensión ({'.'.join(parts[-2:])})")
        techniques.append("T1036.007")
    if expected_exts and ext and ext not in expected_exts and not detected.startswith(("Texto", "Correo")):
        report.flags.append(f"La extensión .{ext} no coincide con el contenido real ({detected})")
        techniques.append("T1036")
    if report.entropy > 7.5 and detected not in {
        "Archivo ZIP / Office OOXML",
        "Archivo RAR",
        "Archivo 7-Zip",
        "Archivo GZIP",
        "Imagen PNG",
        "Imagen JPEG",
    }:
        report.flags.append(f"Entropía muy alta ({report.entropy:.2f}): contenido cifrado o empaquetado")
        techniques.append("T1027")

    if detected.startswith("Ejecutable de Windows"):
        report.pe, f, t = _analyze_pe(data)
        report.flags += f
        techniques += t
    elif detected.startswith("Archivo ZIP"):
        report.office, f, t = _analyze_ooxml(data)
        report.flags += f
        techniques += t
    elif detected.startswith("Documento OLE") and b"VBA" in data and b"Attribut" in data:
        report.flags.append("Documento Office antiguo con macros")
        techniques.append("T1204.002")

    for regex, label, tech in SCRIPT_PATTERNS:
        if regex.search(data[:5_000_000]):
            report.flags.append(label)
            techniques += tech

    report.strings = extract_strings(data)
    ioc_text = "\n".join(report.strings)
    if detected.startswith("Correo"):
        ioc_text = _email_text(data)
    report.iocs = ioc_mod.extract(ioc_text, include_benign=False)
    if yara_rules:
        report.yara_matches = run_yara(data, yara_rules)
    report.techniques = list(dict.fromkeys(techniques))
    return report
