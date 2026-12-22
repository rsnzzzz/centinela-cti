"""Generación del informe del caso en Markdown y HTML (listo para imprimir a PDF)."""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timezone

from . import attack
from .case import SEVERITIES, Case

TLP_COLORS = {
    "TLP:CLEAR": ("#ffffff", "#000000"),
    "TLP:GREEN": ("#33ff00", "#000000"),
    "TLP:AMBER": ("#ffc000", "#000000"),
    "TLP:AMBER+STRICT": ("#ffc000", "#000000"),
    "TLP:RED": ("#ff2b2b", "#000000"),
}
SEV_COLORS = {"Crítica": "#b62324", "Alta": "#c4581f", "Media": "#d29922", "Baja": "#539bf5", "Informativa": "#768390"}


def _bluf(case: Case) -> str:
    if case.summary.strip():
        return case.summary.strip()
    if case.is_empty():
        return "El caso aún no tiene hallazgos."
    counts = defaultdict(int)
    for f in case.findings:
        counts[f.severity] += 1
    sev_txt = ", ".join(f"{counts[s]} {s.lower()}" for s in reversed(SEVERITIES) if counts[s])
    tactics = sorted({attack.TACTIC_LABELS.get(t, t) for tid in case.techniques for t in attack.tactics(tid)})
    parts = [f"Se registraron {len(case.findings)} hallazgo(s) ({sev_txt or 'sin severidad'}) y {len(case.iocs)} indicador(es)."]
    if tactics:
        parts.append("La actividad observada abarca las tácticas: " + ", ".join(tactics) + ".")
    parts.append(f"Severidad máxima del caso: {case.max_severity}.")
    return " ".join(parts)


def _recommendations(case: Case) -> list[str]:
    techs = set(case.techniques)
    recs = []
    if techs & {"T1110", "T1110.001", "T1110.003"}:
        recs.append("Bloquear las IPs de origen de la fuerza bruta, activar MFA y limitar intentos de inicio de sesión.")
    if "T1078" in techs:
        recs.append("Restablecer las credenciales afectadas, cerrar sesiones activas y revisar la actividad posterior al acceso.")
    if techs & {"T1566", "T1566.001", "T1566.002"}:
        recs.append("Retirar el correo de todos los buzones, bloquear remitente/dominios y avisar a los usuarios.")
    if techs & {"T1190", "T1505.003"}:
        recs.append("Revisar el servidor web en busca de archivos nuevos (web shells), parchear la aplicación y aplicar reglas WAF.")
    if techs & {"T1486", "T1490"}:
        recs.append("Aislar los equipos afectados, preservar evidencias y activar el plan de respuesta a ransomware.")
    if techs & {"T1059.001", "T1027", "T1105"}:
        recs.append("Restringir PowerShell (Constrained Language Mode, logging 4104) y bloquear descargas desde dominios no confiables.")
    if case.iocs:
        recs.append("Cargar los IOCs del caso en el SIEM/EDR y en la plataforma de inteligencia (MISP/OpenCTI) para detección continua.")
    return recs or ["Sin acciones adicionales recomendadas."]


def to_markdown(case: Case) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        f"# {case.title}",
        "",
        f"**{case.tlp}** · Analista: {case.analyst or 'n/d'} · Generado: {now}",
        "",
        "## Resumen (BLUF)",
        "",
        _bluf(case),
        "",
        "## Hallazgos",
        "",
    ]
    if not case.findings:
        lines.append("_Sin hallazgos registrados._")
    for f in sorted(case.findings, key=lambda x: -x.severity_rank):
        lines += [f"### [{f.severity}] {f.title}", "", f.description, ""]
        if f.techniques:
            lines.append("ATT&CK: " + ", ".join(f"[{t}]({attack.url(t)}) {attack.name(t)}" for t in f.techniques))
            lines.append("")
        if f.evidence:
            lines.append("Evidencia:")
            lines += [f"- `{e[:300]}`" for e in f.evidence[:5]]
            lines.append("")
        lines.append(f"_Fuente: {f.source}_")
        lines.append("")
    lines += ["## MITRE ATT&CK", "", "| Técnica | Nombre | Tácticas | Origen |", "|---|---|---|---|"]
    for tid, origin in sorted(case.techniques.items()):
        d = attack.describe(tid)
        lines.append(f"| [{tid}]({d['url']}) | {d['name']} | {', '.join(d['tactics'])} | {origin} |")
    lines += ["", "## Indicadores de compromiso (desactivados)", "", "| Tipo | Indicador | Etiquetas |", "|---|---|---|"]
    for i in case.iocs:
        lines.append(f"| {i.label} | `{i.defanged}` | {', '.join(i.tags)} |")
    lines += ["", "## Recomendaciones", ""] + [f"1. {r}" for r in _recommendations(case)]
    if case.notes:
        lines += ["", "## Notas del analista", ""] + [f"- {n}" for n in case.notes]
    lines += ["", "---", f"Informe generado con Centinela CTI · {case.tlp}"]
    return "\n".join(lines)


def to_html(case: Case) -> str:
    e = html.escape
    bg, fg = TLP_COLORS.get(case.tlp, ("#ffc000", "#000"))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = defaultdict(int)
    for f in case.findings:
        counts[f.severity] += 1

    findings_html = ""
    for f in sorted(case.findings, key=lambda x: -x.severity_rank):
        techs = "".join(f'<a class="tech" href="{attack.url(t)}">{e(t)} · {e(attack.name(t))}</a>' for t in f.techniques)
        evid = "".join(f"<li><code>{e(x[:300])}</code></li>" for x in f.evidence[:5])
        findings_html += f"""
        <div class="finding" style="border-left-color:{SEV_COLORS.get(f.severity, "#768390")}">
          <div class="ftitle"><span class="sev" style="background:{SEV_COLORS.get(f.severity, "#768390")}">{e(f.severity)}</span> {e(f.title)}</div>
          <p>{e(f.description)}</p>
          {f'<div class="techs">{techs}</div>' if techs else ""}
          {f'<ul class="evid">{evid}</ul>' if evid else ""}
          <div class="src">Fuente: {e(f.source)}</div>
        </div>"""

    by_tactic: dict[str, list[str]] = defaultdict(list)
    for tid in case.techniques:
        for t in attack.tactics(tid) or ["sin-tactica"]:
            by_tactic[t].append(tid)
    tactic_order = list(attack.TACTIC_LABELS) + ["sin-tactica"]
    matrix = "".join(
        f'<div class="tactic"><h4>{e(attack.TACTIC_LABELS.get(t, "Otras"))}</h4>'
        + "".join(
            f'<div class="cell" title="{e(attack.name(x))}">{e(x)}<br><small>{e(attack.name(x))}</small></div>'
            for x in sorted(by_tactic[t])
        )
        + "</div>"
        for t in tactic_order
        if t in by_tactic
    )
    ioc_rows = "".join(
        f"<tr><td>{e(i.label)}</td><td><code>{e(i.defanged)}</code></td><td>{i.count}</td><td>{e(', '.join(i.tags))}</td></tr>"
        for i in case.iocs
    )
    recs = "".join(f"<li>{e(r)}</li>" for r in _recommendations(case))
    notes = "".join(f"<li>{e(n)}</li>" for n in case.notes)
    stats = "".join(
        f'<div class="stat"><b style="color:{SEV_COLORS[s]}">{counts[s]}</b><span>{s}</span></div>' for s in reversed(SEVERITIES)
    )
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<title>{e(case.title)} · Centinela CTI</title>
<style>
 body{{font-family:Segoe UI,Roboto,Arial,sans-serif;max-width:960px;margin:24px auto;padding:0 20px;color:#1f2328;line-height:1.5}}
 header{{border-bottom:3px solid #1f2328;padding-bottom:12px;margin-bottom:20px}}
 h1{{margin:0 0 6px}} h2{{border-bottom:1px solid #d0d7de;padding-bottom:4px;margin-top:32px}}
 .tlp{{display:inline-block;background:#000;color:{bg};padding:2px 10px;border-radius:4px;font-weight:700;letter-spacing:.5px}}
 .meta{{color:#57606a;font-size:14px}}
 .bluf{{background:#f6f8fa;border:1px solid #d0d7de;border-radius:8px;padding:14px 16px}}
 .stats{{display:flex;gap:10px;margin:14px 0}} .stat{{flex:1;border:1px solid #d0d7de;border-radius:8px;padding:8px;text-align:center}}
 .stat b{{display:block;font-size:24px}} .stat span{{font-size:12px;color:#57606a}}
 .finding{{border:1px solid #d0d7de;border-left:6px solid;border-radius:6px;padding:10px 14px;margin:12px 0;break-inside:avoid}}
 .ftitle{{font-weight:600}} .sev{{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;margin-right:6px}}
 .techs{{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0}} .tech{{font-size:12px;background:#ddf4ff;color:#0969da;border-radius:12px;padding:2px 10px;text-decoration:none}}
 .evid code,td code{{font-size:12px;word-break:break-all}} .src{{font-size:12px;color:#57606a}}
 .matrix{{display:flex;gap:8px;overflow-x:auto;padding-bottom:6px}} .tactic{{min-width:130px}} .tactic h4{{font-size:12px;background:#1f2328;color:#fff;margin:0 0 6px;padding:4px 6px;border-radius:4px}}
 .cell{{font-size:12px;background:#ffebe9;border:1px solid #e5534b;border-radius:4px;padding:4px 6px;margin-bottom:6px}}
 table{{border-collapse:collapse;width:100%;font-size:14px}} th,td{{border:1px solid #d0d7de;padding:6px 8px;text-align:left}} th{{background:#f6f8fa}}
 footer{{margin-top:40px;font-size:12px;color:#57606a;border-top:1px solid #d0d7de;padding-top:8px}}
 @media print{{a{{color:inherit;text-decoration:none}} .finding,.cell{{break-inside:avoid}}}}
</style></head><body>
<header>
  <span class="tlp">{e(case.tlp)}</span>
  <h1>{e(case.title)}</h1>
  <div class="meta">Analista: {e(case.analyst or "n/d")} · Creado: {e(case.created[:19].replace("T", " "))} · Generado: {now}</div>
</header>
<h2>Resumen (BLUF)</h2>
<div class="bluf">{e(_bluf(case))}</div>
<div class="stats">{stats}</div>
<h2>Hallazgos</h2>
{findings_html or "<p><em>Sin hallazgos registrados.</em></p>"}
<h2>MITRE ATT&amp;CK</h2>
<div class="matrix">{matrix or "<em>Sin técnicas asociadas.</em>"}</div>
<h2>Indicadores de compromiso</h2>
<p class="meta">Los indicadores están desactivados (hxxp, [.]) para evitar clics accidentales.</p>
<table><tr><th>Tipo</th><th>Indicador</th><th>Veces</th><th>Etiquetas</th></tr>{ioc_rows or "<tr><td colspan=4><em>Sin IOCs</em></td></tr>"}</table>
<h2>Recomendaciones</h2><ol>{recs}</ol>
{f"<h2>Notas del analista</h2><ul>{notes}</ul>" if notes else ""}
<footer>Informe generado con Centinela CTI · {e(case.tlp)} · Respete las restricciones de difusión del protocolo TLP.</footer>
</body></html>"""
