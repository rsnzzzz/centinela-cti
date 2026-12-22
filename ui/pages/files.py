import pandas as pd
import streamlit as st

from centinela import files
from ui.common import SEV, add_to_case, page_header, sample_bytes, show_iocs, technique_links

page_header(
    "Análisis estático de archivos",
    "El archivo nunca se ejecuta: se calculan hashes, tipo real, entropía, macros, imports y cadenas. "
    "Analiza muestras sospechosas solo en un equipo de pruebas.",
    ":material/bug_report:",
)

EXAMPLES = {"Documento con macro (.docm)": "Factura_Diciembre.docm", "Script PowerShell (.ps1)": "actualizar.ps1"}
c = st.columns([0.32, 0.32, 0.36])
for col, (label, fname) in zip(c, EXAMPLES.items()):
    if col.button(f"Ejemplo: {label}", icon=":material/science:", width="stretch", key=f"fs-{fname}"):
        st.session_state.file_sample = fname

uploads = st.file_uploader("Archivos (puedes subir varios)", accept_multiple_files=True)
with st.expander(":material/rule: Reglas YARA (opcional)"):
    yara_rules = st.text_area(
        "Reglas",
        height=160,
        placeholder='rule Descarga_PowerShell {\n  strings: $a = "DownloadString" nocase\n  condition: $a\n}',
        label_visibility="collapsed",
    )
    st.caption("Requiere `pip install yara-python`.")

items: list[tuple[str, bytes]] = [(u.name, u.getvalue()) for u in uploads or []]
if not items and st.session_state.get("file_sample"):
    items = [(st.session_state.file_sample, sample_bytes(st.session_state.file_sample))]
if not items:
    st.info("Sube uno o más archivos, o prueba con un ejemplo.", icon=":material/arrow_upward:")
    st.stop()

reports = []
for name, data in items:
    try:
        reports.append(files.analyze(data, name, yara_rules))
    except RuntimeError as exc:
        st.warning(str(exc))
        reports.append(files.analyze(data, name))

st.divider()
if len(reports) > 1:
    st.dataframe(
        pd.DataFrame(
            [
                {"Archivo": r.name, "Tipo real": r.detected_type, "Riesgo": r.risk, "Alertas": len(r.flags), "SHA-256": r.sha256}
                for r in reports
            ]
        ),
        hide_index=True,
        width="stretch",
    )

for r in reports:
    with st.container(border=True):
        st.markdown(f"### {r.name}  :{SEV[r.risk]['badge']}-badge[{SEV[r.risk]['icon']} Riesgo {r.risk}]")
        m = st.columns(4)
        m[0].metric("Tamaño", f"{r.size:,} B".replace(",", "."))
        m[1].metric("Tipo real", r.detected_type.split(" (")[0].split(" /")[0], help=r.detected_type)
        m[2].metric("Entropía", f"{r.entropy:.2f} / 8")
        m[3].metric("Alertas", len(r.flags))
        st.code(f"MD5     {r.md5}\nSHA-1   {r.sha1}\nSHA-256 {r.sha256}", language=None)
        st.markdown(
            f"[Buscar en VirusTotal](https://www.virustotal.com/gui/file/{r.sha256}) · "
            f"[MalwareBazaar](https://bazaar.abuse.ch/browse.php?search=sha256%3A{r.sha256})"
        )
        tabs = st.tabs(["Alertas", "Detalle", f"Cadenas ({len(r.strings)})", f"IOCs ({len(r.iocs)})"])
        with tabs[0]:
            if r.flags or r.yara_matches:
                for flag in r.flags:
                    st.markdown(f"- :material/warning: {flag}")
                for rule in r.yara_matches:
                    st.markdown(f"- :material/rule: Regla YARA: **{rule}**")
                if r.techniques:
                    st.markdown("ATT&CK: " + technique_links(r.techniques))
            else:
                st.success("Sin alertas con las comprobaciones estáticas.", icon=":material/check_circle:")
            if r.entropy > 7.2:
                st.caption("La entropía alta suele indicar cifrado o compresión (empaquetadores, archivos protegidos).")
        with tabs[1]:
            detail = r.pe or r.office
            if detail:
                st.json(detail)
            else:
                st.caption("Sin detalle estructural para este tipo de archivo.")
        with tabs[2]:
            q = st.text_input("Filtrar cadenas", key=f"str-{r.sha256}", placeholder="http, powershell, .exe …")
            strings = [s for s in r.strings if q.lower() in s.lower()] if q else r.strings
            st.code("\n".join(strings[:800]) or "(ninguna)", language=None, height=320)
        with tabs[3]:
            show_iocs(r.iocs, key=f"fiocs-{r.sha256}")
        add_to_case(findings=r.to_findings(), iocs=r.iocs, key=f"fadd-{r.sha256}")
