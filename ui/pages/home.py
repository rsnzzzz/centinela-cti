import streamlit as st

from centinela import files, iocs, logs, phishing
from centinela.case import Case
from ui.common import get_case, sample_bytes, sample_text

P = "ui/pages/"

st.title(":material/shield_person: Centinela CTI")
st.markdown(
    "#### Ocho herramientas de ciberinteligencia y SOC en una sola aplicación.\n"
    "Analiza correos, logs, archivos e indicadores; todo lo que encuentres se suma a un **caso** "
    "que termina en un informe con TLP, mapa MITRE ATT&CK e IOCs listos para el SIEM."
)


def load_demo() -> None:
    case = Case(
        title="Campaña de phishing contra Bancolombia y acceso a servidores",
        analyst="Analista CTI",
        tlp="TLP:AMBER",
    )
    r = phishing.analyze(sample_bytes("phishing_bancolombia.eml"))
    case.add_iocs(r.iocs)
    for f in r.to_findings():
        case.add_finding(f)
    for name in ("auth.log", "access.log", "windows_events.csv"):
        text = sample_text(name)
        for f in logs.analyze(text).findings:
            case.add_finding(f)
        case.add_iocs(iocs.extract(text))
    for name in ("Factura_Diciembre.docm", "actualizar.ps1"):
        fr = files.analyze(sample_bytes(name), name)
        for f in fr.to_findings():
            case.add_finding(f)
        case.add_iocs(fr.iocs)
    case.add_iocs(iocs.extract(sample_text("reporte_amenaza.txt")))
    case.notes.append("Caso de demostración generado con los archivos de ejemplo del repositorio.")
    st.session_state.case = case


with st.container(border=True):
    c1, c2 = st.columns([0.7, 0.3], vertical_alignment="center")
    c1.markdown(
        "**¿Primera vez?** Carga un incidente de ejemplo: un correo de phishing, logs de SSH, Apache y Windows, "
        "un documento con macros y un script de PowerShell. Luego abre el informe."
    )
    if c2.button("Cargar incidente de ejemplo", icon=":material/play_circle:", type="primary", width="stretch"):
        load_demo()
        st.switch_page(P + "case.py")

st.subheader("Herramientas")
TOOLS = [
    (
        "iocs.py",
        ":material/manage_search:",
        "Extractor de IOCs",
        "IPs, dominios, URLs, hashes, CVE, BTC y técnicas ATT&CK desde cualquier texto. Desactiva/reactiva y exporta a STIX 2.1.",
    ),
    (
        "phishing.py",
        ":material/phishing:",
        "Analizador de phishing",
        "Sube un .eml: SPF/DKIM/DMARC, dominios look-alike de bancos colombianos, enlaces engañosos y adjuntos peligrosos.",
    ),
    (
        "logs.py",
        ":material/receipt_long:",
        "Detección en logs",
        "Fuerza bruta y spraying SSH, SQLi/XSS/LFI/web shells en Apache/Nginx y eventos críticos de Windows.",
    ),
    (
        "files.py",
        ":material/bug_report:",
        "Análisis de archivos",
        "Hashes, tipo real, entropía, macros, template injection, imports de PE, cadenas e IOCs. YARA opcional.",
    ),
    (
        "decoder.py",
        ":material/key:",
        "Decodificador",
        "Base64, hex, URL, XOR, gzip y PowerShell -enc en varias capas automáticamente. JWT y marcas de tiempo.",
    ),
    (
        "enrich.py",
        ":material/travel_explore:",
        "Reputación OSINT",
        "Shodan InternetDB y RDAP sin clave; VirusTotal, AbuseIPDB y OTX con tus claves gratuitas.",
    ),
    (
        "attack.py",
        ":material/grid_view:",
        "MITRE ATT&CK",
        "Matriz de las técnicas del caso por táctica y capa exportable para ATT&CK Navigator.",
    ),
    (
        "case.py",
        ":material/description:",
        "Caso e informe",
        "Informe HTML/Markdown con BLUF, hallazgos, IOCs, recomendaciones y TLP. Guarda y reabre casos en JSON.",
    ),
]
for row in range(0, len(TOOLS), 4):
    cols = st.columns(4)
    for col, (page, icon, name, desc) in zip(cols, TOOLS[row : row + 4]):
        with col.container(border=True, height=190):
            st.markdown(f"**{icon} {name}**")
            st.caption(desc)
            st.page_link(P + page, label="Abrir", icon=":material/arrow_forward:")

st.subheader("Flujo de trabajo")
st.markdown(
    "1. **Analiza** la evidencia en la herramienta que corresponda.\n"
    "2. Pulsa **Agregar al caso** para guardar hallazgos e IOCs.\n"
    "3. **Enriquece** los indicadores con fuentes OSINT.\n"
    "4. Revisa el **mapa ATT&CK** y descarga el **informe** para el equipo o el cliente."
)
case = get_case()
if not case.is_empty():
    st.info(f"Tienes un caso en curso con {len(case.findings)} hallazgo(s) y {len(case.iocs)} IOC(s).", icon=":material/folder_open:")
