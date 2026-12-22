"""Centinela CTI · punto de entrada de la interfaz web (Streamlit)."""

import streamlit as st

from centinela import __version__
from ui.common import SEV, get_case

st.set_page_config(
    page_title="Centinela CTI",
    page_icon=":material/shield_person:",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
      [data-testid="stSidebar"] {border-right: 1px solid #262a31;}
      .block-container {padding-top: 2.2rem; max-width: 1280px;}
      [data-testid="stMetricValue"] {font-size: 1.9rem;}
      div[data-testid="stExpander"] details summary p {font-size: .92rem;}
    </style>
    """,
    unsafe_allow_html=True,
)

P = "ui/pages/"
pages = {
    "": [st.Page(P + "home.py", title="Inicio", icon=":material/home:", default=True)],
    "Análisis": [
        st.Page(P + "iocs.py", title="Extractor de IOCs", icon=":material/manage_search:"),
        st.Page(P + "phishing.py", title="Analizador de phishing", icon=":material/phishing:"),
        st.Page(P + "logs.py", title="Detección en logs", icon=":material/receipt_long:"),
        st.Page(P + "files.py", title="Análisis de archivos", icon=":material/bug_report:"),
        st.Page(P + "decoder.py", title="Decodificador", icon=":material/key:"),
    ],
    "Inteligencia": [
        st.Page(P + "enrich.py", title="Reputación OSINT", icon=":material/travel_explore:"),
        st.Page(P + "attack.py", title="MITRE ATT&CK", icon=":material/grid_view:"),
    ],
    "Caso": [st.Page(P + "case.py", title="Caso e informe", icon=":material/description:")],
}
nav = st.navigation(pages)

with st.sidebar:
    st.markdown("### :material/shield_person: Centinela CTI")
    st.caption(f"Suite para analistas CTI / SOC · v{__version__}")
    case = get_case()
    with st.container(border=True):
        st.markdown(f"**Caso activo**  \n{case.title}")
        c1, c2 = st.columns(2)
        c1.metric("Hallazgos", len(case.findings))
        c2.metric("IOCs", len(case.iocs))
        if case.findings:
            sev = case.max_severity
            st.markdown(f"Severidad máxima: :{SEV[sev]['badge']}-badge[{sev}]")
        st.page_link(P + "case.py", label="Abrir informe", icon=":material/arrow_forward:")
    with st.expander(":material/vpn_key: Claves de API (opcional)"):
        st.caption("Solo se guardan en esta sesión del navegador. Nunca se escriben en disco.")
        st.text_input("VirusTotal", type="password", key="key_vt")
        st.text_input("AbuseIPDB", type="password", key="key_abuse")
        st.text_input("AlienVault OTX", type="password", key="key_otx")
    st.caption("[Código en GitHub](https://github.com/rsnzzzz/centinela-cti) · Licencia MIT")

nav.run()
