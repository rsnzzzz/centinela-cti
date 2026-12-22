"""Interfaz de línea de comandos: `centinela <comando> <archivo>`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, decoder, enrich, export, files, iocs, logs, phishing, report
from .case import Case

SEV_ICON = {"Crítica": "🟥", "Alta": "🟧", "Media": "🟨", "Baja": "🟦", "Informativa": "⬜"}


def _read(path: str) -> bytes:
    return sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()


def _print_findings(findings) -> None:
    for f in sorted(findings, key=lambda x: -x.severity_rank):
        tech = f"  [{', '.join(f.techniques)}]" if f.techniques else ""
        print(f"{SEV_ICON.get(f.severity, '•')} {f.severity:<11} {f.title}{tech}")


def cmd_iocs(a) -> int:
    found = iocs.extract(_read(a.file).decode("utf-8", "replace"), include_private=a.private)
    if a.format == "table":
        for i in found:
            print(f"{i.label:<22} {i.defanged if a.defang else i.value}")
        print(f"\n{len(found)} indicador(es)")
    elif a.format == "csv":
        print(export.to_csv(found))
    elif a.format == "stix":
        print(export.to_stix(found))
    else:
        print(export.to_json(found))
    return 0


def cmd_phishing(a) -> int:
    r = phishing.analyze(_read(a.file))
    if a.json:
        print(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
        return 0
    print(f"Asunto:    {r.subject}\nRemitente: {r.sender}\nPuntaje:   {r.score}/100 → {r.verdict}\n")
    for c in r.checks:
        print(f"  +{c.points:>2}  {c.name}: {c.detail}")
    print("\nAcciones recomendadas:")
    for x in r.actions():
        print(f"  - {x}")
    return 0 if r.score < 45 else 2


def cmd_logs(a) -> int:
    rep = logs.analyze(_read(a.file).decode("utf-8", "replace"), None if a.type == "auto" else a.type)
    print(f"Tipo: {rep.log_type} · {len(rep.events)} eventos\n")
    _print_findings(rep.findings)
    return 2 if any(f.severity in {"Alta", "Crítica"} for f in rep.findings) else 0


def cmd_file(a) -> int:
    rules = Path(a.yara).read_text() if a.yara else ""
    r = files.analyze(_read(a.file), Path(a.file).name, rules)
    print(f"{r.name} · {r.size} bytes · {r.detected_type}")
    print(f"MD5     {r.md5}\nSHA-1   {r.sha1}\nSHA-256 {r.sha256}\nEntropía {r.entropy:.2f} · Riesgo: {r.risk}\n")
    for flag in r.flags:
        print(f"  ⚠ {flag}")
    if r.iocs:
        print("\nIOCs embebidos:")
        for i in r.iocs[:30]:
            print(f"  {i.label:<20} {i.defanged}")
    return 2 if r.risk in {"Alta", "Crítica"} else 0


def cmd_decode(a) -> int:
    data = _read(a.file).decode("utf-8", "replace") if a.file else a.text
    for op, out in decoder.magic(data):
        print(f"── {op}\n{out}\n")
    return 0


def cmd_enrich(a) -> int:
    keys = enrich.get_keys()
    for i in iocs.extract(" ".join(a.values)):
        e = enrich.enrich(i.value, i.kind, keys, online=not a.offline)
        print(f"\n{i.value} ({i.label}) → {e.verdict}")
        for r in e.results:
            print(f"  {r.source:<18} {r.summary if r.ok else 'error: ' + r.error}")
    return 0


def cmd_triage(a) -> int:
    """Analiza varios archivos y genera un informe del caso."""
    case = Case(title=a.title, analyst=a.analyst)
    for path in a.files:
        data = Path(path).read_bytes()
        name = Path(path).name
        if name.lower().endswith(".eml"):
            r = phishing.analyze(data)
            case.add_iocs(r.iocs)
            for f in r.to_findings():
                case.add_finding(f)
            continue
        text = data.decode("utf-8", "replace")
        kind = logs.detect_type(text)
        if kind != "desconocido":
            rep = logs.analyze(text, kind)
            for f in rep.findings:
                case.add_finding(f)
            case.add_iocs(iocs.extract(text))
        else:
            fr = files.analyze(data, name)
            for f in fr.to_findings():
                case.add_finding(f)
            case.add_iocs(fr.iocs)
            if fr.detected_type == "Texto":
                case.add_iocs(iocs.extract(text))
    out = Path(a.output)
    out.write_text(report.to_html(case) if out.suffix == ".html" else report.to_markdown(case), encoding="utf-8")
    print(f"Informe guardado en {out} · {len(case.findings)} hallazgos · {len(case.iocs)} IOCs · severidad {case.max_severity}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="centinela", description="Suite de herramientas CTI/SOC")
    p.add_argument("--version", action="version", version=f"centinela {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("iocs", help="Extraer IOCs de un texto")
    s.add_argument("file", help="archivo o - para stdin")
    s.add_argument("-f", "--format", choices=["table", "json", "csv", "stix"], default="table")
    s.add_argument("--defang", action="store_true", help="mostrar desactivados")
    s.add_argument("--private", action="store_true", help="incluir IPs privadas")
    s.set_defaults(func=cmd_iocs)

    s = sub.add_parser("phishing", help="Analizar un correo .eml")
    s.add_argument("file")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=cmd_phishing)

    s = sub.add_parser("logs", help="Detectar ataques en logs")
    s.add_argument("file")
    s.add_argument("-t", "--type", choices=["auto", "ssh", "web", "windows"], default="auto")
    s.set_defaults(func=cmd_logs)

    s = sub.add_parser("file", help="Análisis estático de un archivo")
    s.add_argument("file")
    s.add_argument("--yara", help="archivo de reglas YARA")
    s.set_defaults(func=cmd_file)

    s = sub.add_parser("decode", help="Decodificar texto ofuscado automáticamente")
    s.add_argument("text", nargs="?", default="")
    s.add_argument("-i", "--file")
    s.set_defaults(func=cmd_decode)

    s = sub.add_parser("enrich", help="Reputación de IPs, dominios, URLs o hashes")
    s.add_argument("values", nargs="+")
    s.add_argument("--offline", action="store_true")
    s.set_defaults(func=cmd_enrich)

    s = sub.add_parser("triage", help="Analizar varios archivos y generar informe")
    s.add_argument("files", nargs="+")
    s.add_argument("-o", "--output", default="informe.html")
    s.add_argument("--title", default="Triage de incidente")
    s.add_argument("--analyst", default="")
    s.set_defaults(func=cmd_triage)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
