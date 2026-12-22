"""Componentes compartidos de la interfaz Streamlit."""

from __future__ import annotations

import re
from pathlib import Path

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from centinela import attack, enrich
from centinela import iocs as ioc_mod
from centinela.case import Case, Finding
from centinela.iocs import IOC

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"

# Paleta validada para fondo oscuro (#111317). Los colores de severidad son de estado:
# siempre van acompañados de su etiqueta, nunca solos.
SEV = {
    "Crítica": {"color": "#dc3c3d", "badge": "red", "icon": ":material/error:"},
    "Alta": {"color": "#f18a59", "badge": "orange", "icon": ":material/warning:"},
    "Media": {"color": "#fbb315", "badge": "yellow", "icon": ":material/report:"},
    "Baja": {"color": "#338ced", "badge": "blue", "icon": ":material/info:"},
    "Informativa": {"color": "#9c9c9c", "badge": "gray", "icon": ":material/radio_button_unchecked:"},
}
SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05"]
INK, INK_2, GRID, AXIS = "#efefef", "#9c9c9c", "#303030", "#474747"


_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>$#|~])")
_NET_KINDS = {"url", "domain", "email", "ipv4", "ipv6"}


def safe_md(text: str) -> str:
    """Texto seguro para Markdown: desactiva IOCs de red (sin enlaces clicables) y escapa símbolos."""
    found = [i for i in ioc_mod.extract(text, include_private=True, do_refang=False) if i.kind in _NET_KINDS]
    marks: dict[str, str] = {}
    for n, i in enumerate(sorted(found, key=lambda x: -len(x.value))):
        token = f"\x00{n}\x00"
        if i.value in text:
            text = text.replace(i.value, token)
            marks[token] = i.defanged
    text = _MD_SPECIAL.sub(r"\\\1", text)
    for token, value in marks.items():
        text = text.replace(token, _MD_SPECIAL.sub(r"\\\1", value))
    return text


def get_case() -> Case:
    if "case" not in st.session_state:
        st.session_state.case = Case(title="Investigación sin título")
    return st.session_state.case


def api_keys() -> dict[str, str]:
    """Claves de la barra lateral; si están vacías, se usan las variables de entorno o el archivo .env."""
    return enrich.get_keys(
        virustotal=st.session_state.get("key_vt", ""),
        abuseipdb=st.session_state.get("key_abuse", ""),
        otx=st.session_state.get("key_otx", ""),
    )


def sample_bytes(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def sample_text(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def page_header(title: str, subtitle: str, icon: str = "") -> None:
    st.title(f"{icon} {title}".strip())
    st.caption(subtitle)


def sev_badge(severity: str) -> str:
    s = SEV.get(severity, SEV["Informativa"])
    return f":{s['badge']}-badge[{s['icon']} {severity}]"


def technique_links(ids: list[str]) -> str:
    return " ".join(f'[`{t}`]({attack.url(t)} "{attack.name(t)}")' for t in ids)


def render_findings(findings: list[Finding], *, key: str, deletable: bool = False) -> None:
    if not findings:
        st.success("Sin hallazgos: no se detectó actividad sospechosa con las reglas actuales.", icon=":material/check_circle:")
        return
    for i, f in enumerate(sorted(findings, key=lambda x: -x.severity_rank)):
        with st.container(border=True):
            cols = st.columns([0.82, 0.18]) if deletable else [st.container()]
            with cols[0]:
                st.markdown(f"{sev_badge(f.severity)} **{safe_md(f.title)}**")
                st.markdown(safe_md(f.description))
                if f.techniques:
                    st.markdown("ATT&CK: " + technique_links(f.techniques))
                if f.evidence:
                    with st.expander(f"Evidencia ({len(f.evidence)})"):
                        st.code("\n".join(e[:500] for e in f.evidence[:20]), language=None, wrap_lines=True)
                st.caption(f"Fuente: {f.source}")
            if deletable:
                with cols[1]:
                    if st.button("Quitar", key=f"{key}-del-{i}", icon=":material/delete:", width="stretch"):
                        get_case().findings.remove(f)
                        st.rerun()


def iocs_dataframe(iocs: list[IOC], defanged: bool = True) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Tipo": i.label,
                "Indicador": i.defanged if defanged else i.value,
                "Veces": i.count,
                "Etiquetas": ", ".join(i.tags),
            }
            for i in iocs
        ],
        columns=["Tipo", "Indicador", "Veces", "Etiquetas"],
    )


def show_iocs(iocs: list[IOC], *, key: str, height: int | None = None) -> None:
    if not iocs:
        st.info("No se encontraron indicadores.", icon=":material/search_off:")
        return
    defang = st.toggle("Mostrar desactivados (hxxp, [.])", value=True, key=f"{key}-defang")
    df = iocs_dataframe(iocs, defang)
    kinds = sorted(df["Tipo"].unique())
    chosen = st.pills("Filtrar por tipo", kinds, selection_mode="multi", key=f"{key}-pills")
    if chosen:
        df = df[df["Tipo"].isin(chosen)]
    st.dataframe(
        df,
        hide_index=True,
        width="stretch",
        height=min(height or 420, 38 + 35 * max(1, len(df))),
        column_config={"Veces": st.column_config.NumberColumn(width="small")},
    )


def add_to_case(*, findings: list[Finding] | None = None, iocs: list[IOC] | None = None, key: str, label: str = "Agregar al caso") -> None:
    findings, iocs = findings or [], iocs or []
    if not findings and not iocs:
        return
    if st.button(label, key=key, icon=":material/add_task:", type="primary"):
        case = get_case()
        nf = sum(1 for f in findings if case.add_finding(f))
        ni = case.add_iocs(iocs)
        st.toast(f"Caso actualizado: +{nf} hallazgo(s), +{ni} IOC(s) nuevos", icon=":material/folder_special:")


def style_fig(fig: go.Figure, height: int = 320) -> go.Figure:
    fig.update_layout(
        height=height,
        margin=dict(l=8, r=8, t=36, b=8),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="system-ui, -apple-system, Segoe UI, sans-serif", color=INK, size=13),
        title=dict(font=dict(size=14, color=INK), y=0.98, yanchor="top", x=0, xanchor="left"),
        legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0, font=dict(color=INK_2), traceorder="normal"),
        hoverlabel=dict(bgcolor="#1b1e24", bordercolor=AXIS, font=dict(color=INK)),
        bargap=0.25,
    )
    fig.update_xaxes(gridcolor=GRID, linecolor=AXIS, tickfont=dict(color=INK_2), zeroline=False)
    fig.update_yaxes(gridcolor=GRID, linecolor=AXIS, tickfont=dict(color=INK_2), zeroline=False)
    return fig


def hbar(labels: list[str], values: list[int], title: str, colors: list[str] | None = None, height: int | None = None) -> go.Figure:
    fig = go.Figure(
        go.Bar(
            x=values,
            y=labels,
            orientation="h",
            marker=dict(color=colors or SERIES[0], line=dict(color="#111317", width=2), cornerradius=4),
            text=values,
            textposition="outside",
            textfont=dict(color=INK),
            hovertemplate="%{y}: %{x}<extra></extra>",
            cliponaxis=False,
        )
    )
    fig.update_yaxes(autorange="reversed", showgrid=False)
    fig.update_xaxes(showgrid=False, showticklabels=False)
    fig.update_layout(title=title)
    return style_fig(fig, height or max(180, 60 + 34 * len(labels)))


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {s: 0 for s in SEV}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def upload_or_paste(*, key: str, types: list[str], placeholder: str, height: int = 220) -> tuple[str, bytes | None, str]:
    """Devuelve (texto, bytes, nombre) desde un archivo subido o un área de texto."""
    tab_up, tab_paste = st.tabs([":material/upload_file: Subir archivo", ":material/content_paste: Pegar texto"])
    with tab_up:
        up = st.file_uploader("Archivo", type=types, key=f"{key}-up", label_visibility="collapsed")
    with tab_paste:
        pasted = st.text_area("Texto", key=f"{key}-txt", height=height, placeholder=placeholder, label_visibility="collapsed")
    if up is not None:
        data = up.getvalue()
        return data.decode("utf-8", "replace"), data, up.name
    if pasted.strip():
        return pasted, pasted.encode("utf-8"), "texto pegado"
    return "", None, ""
