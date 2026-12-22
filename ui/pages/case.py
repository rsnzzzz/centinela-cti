import json
import re

import streamlit as st
import streamlit.components.v1 as components

from centinela import attack, export, report
from centinela.case import Case
from ui.common import SEV, get_case, hbar, page_header, render_findings, severity_counts, show_iocs

page_header(
    "Caso e informe",
    "Todo lo que agregaste desde las herramientas. Edita los datos, revisa y descarga el informe.",
    ":material/description:",
)

case = get_case()
TLPS = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]

# Los campos editables se enlazan al caso activo; si se abre otro caso, se reinician.
if st.session_state.get("_case_form_id") != id(case):
    st.session_state.update(
        {
            "_case_form_id": id(case),
            "cf_title": case.title,
            "cf_analyst": case.analyst,
            "cf_tlp": case.tlp if case.tlp in TLPS else "TLP:AMBER",
            "cf_summary": case.summary,
        }
    )
with st.container(border=True):
    c1, c2, c3 = st.columns([0.5, 0.3, 0.2])
    case.title = c1.text_input("Título del caso", key="cf_title")
    case.analyst = c2.text_input("Analista", key="cf_analyst")
    case.tlp = c3.selectbox("TLP", TLPS, key="cf_tlp", help="Traffic Light Protocol: define con quién se puede compartir el informe.")
    case.summary = st.text_area(
        "Resumen ejecutivo (BLUF)",
        key="cf_summary",
        height=90,
        placeholder="Si lo dejas vacío, se genera automáticamente con los hallazgos.",
    )

if case.is_empty():
    st.info(
        "El caso está vacío. Analiza evidencias y pulsa «Agregar al caso», o carga el incidente de ejemplo desde Inicio.",
        icon=":material/inbox:",
    )
else:
    counts = severity_counts(case.findings)
    m = st.columns(4)
    m[0].metric("Hallazgos", len(case.findings))
    m[1].metric("IOCs", len(case.iocs))
    m[2].metric("Técnicas ATT&CK", len(case.techniques))
    m[3].metric("Severidad máxima", case.max_severity)

    left, right = st.columns([0.65, 0.35])
    with right:
        present = [(s, n) for s, n in counts.items() if n]
        st.plotly_chart(
            hbar([s for s, _ in present], [n for _, n in present], "Hallazgos por severidad", [SEV[s]["color"] for s, _ in present]),
            width="stretch",
            config={"displayModeBar": False},
        )
        tactics: dict[str, int] = {}
        for tid in case.techniques:
            for t in attack.tactics(tid):
                label = attack.TACTIC_LABELS.get(t, t)
                tactics[label] = tactics.get(label, 0) + 1
        if tactics:
            order = sorted(tactics.items(), key=lambda kv: -kv[1])
            st.plotly_chart(
                hbar([k for k, _ in order], [v for _, v in order], "Técnicas por táctica"),
                width="stretch",
                config={"displayModeBar": False},
            )
    with left:
        tab_f, tab_i, tab_n = st.tabs([f"Hallazgos ({len(case.findings)})", f"IOCs ({len(case.iocs)})", f"Notas ({len(case.notes)})"])
        with tab_f:
            sev_filter = st.pills("Severidad", list(SEV), selection_mode="multi", key="case-sev")
            shown = [f for f in case.findings if not sev_filter or f.severity in sev_filter]
            render_findings(shown, key="case", deletable=True)
        with tab_i:
            show_iocs(case.iocs, key="case-iocs", height=420)
        with tab_n:
            for note in case.notes:
                st.markdown(f"- {note}")
            new = st.text_input("Nueva nota", key="case-note", placeholder="Ej.: El usuario confirmó que no abrió el adjunto.")
            if st.button("Agregar nota", icon=":material/note_add:") and new.strip():
                case.notes.append(new.strip())
                st.rerun()

st.subheader("Informe")
slug = re.sub(r"[^a-z0-9]+", "_", case.title.lower()).strip("_")[:50] or "caso"
html_report = report.to_html(case)
c = st.columns(6)
c[0].download_button(
    "HTML",
    html_report,
    f"informe_{slug}.html",
    "text/html",
    icon=":material/language:",
    width="stretch",
    help="Ábrelo en el navegador y usa Imprimir → Guardar como PDF.",
)
c[1].download_button(
    "Markdown", report.to_markdown(case), f"informe_{slug}.md", "text/markdown", icon=":material/article:", width="stretch"
)
c[2].download_button(
    "STIX 2.1", export.to_stix(case.iocs, name=case.title), f"stix_{slug}.json", "application/json", icon=":material/hub:", width="stretch"
)
c[3].download_button("IOCs CSV", export.to_csv(case.iocs), f"iocs_{slug}.csv", "text/csv", icon=":material/table:", width="stretch")
c[4].download_button(
    "Navigator",
    attack.navigator_json(case.techniques, case.title),
    f"navigator_{slug}.json",
    "application/json",
    icon=":material/grid_view:",
    width="stretch",
)
c[5].download_button(
    "Caso (JSON)",
    case.to_json(),
    f"caso_{slug}.json",
    "application/json",
    icon=":material/save:",
    width="stretch",
    help="Guarda el caso para seguir otro día.",
)

with st.expander(":material/visibility: Vista previa del informe", expanded=not case.is_empty()):
    components.html(html_report, height=720, scrolling=True)

with st.expander(":material/folder_open: Abrir o reiniciar un caso"):
    up = st.file_uploader("Caso guardado (.json)", type=["json"], key="case-open")
    if up is not None and st.button("Abrir caso", icon=":material/upload:"):
        try:
            st.session_state.case = Case.from_dict(json.loads(up.getvalue()))
            st.rerun()
        except (ValueError, KeyError, TypeError) as exc:
            st.error(f"El archivo no es un caso válido: {exc}")
    if st.button("Vaciar caso", icon=":material/delete_sweep:"):
        st.session_state.case = Case(title="Investigación sin título")
        st.rerun()
