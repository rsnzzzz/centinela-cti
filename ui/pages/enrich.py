import pandas as pd
import streamlit as st

from centinela import enrich, iocs
from centinela.case import Finding
from ui.common import add_to_case, api_keys, get_case, page_header

page_header(
    "Reputación OSINT",
    "Sin clave: Shodan InternetDB (puertos y CVE de IPs) y RDAP (antigüedad de dominios). "
    "Con tus claves gratuitas (barra lateral): VirusTotal, AbuseIPDB y AlienVault OTX.",
    ":material/travel_explore:",
)

SUPPORTED = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}
VERDICT_BADGE = {"Malicioso": "red", "Sospechoso": "orange", "Sin detecciones": "green", "Sin datos": "gray"}

keys = api_keys()
active = [n for n, k in (("VirusTotal", keys["virustotal"]), ("AbuseIPDB", keys["abuseipdb"]), ("OTX", keys["otx"])) if k]
st.caption("Fuentes con clave activas: " + (", ".join(active) if active else "ninguna (solo fuentes abiertas)"))

case = get_case()
case_iocs = [i for i in case.iocs if i.kind in SUPPORTED]
c1, c2 = st.columns([0.7, 0.3], vertical_alignment="bottom")
if c2.button(f"Usar IOCs del caso ({len(case_iocs)})", disabled=not case_iocs, width="stretch", icon=":material/folder_open:"):
    st.session_state["enr-in"] = "\n".join(i.value for i in case_iocs[:50])
raw = c1.text_area(
    "Indicadores (uno por línea, se aceptan desactivados)",
    key="enr-in",
    height=140,
    placeholder="91.92.248[.]10\nlogin-bancolombia[.]xyz\n44d88612fea8a8f36de82e1278abb02f",
)
online = st.toggle("Consultar fuentes en línea", value=True, help="Desactívalo para ver solo el contexto local.")

targets = [i for i in iocs.extract(raw, include_private=True) if i.kind in SUPPORTED][:50]
if not raw.strip():
    st.info("Escribe indicadores o usa los del caso.", icon=":material/arrow_upward:")
    st.stop()
if not targets:
    st.warning("No se reconocieron IPs, dominios, URLs ni hashes.")
    st.stop()

if st.button(f"Consultar {len(targets)} indicador(es)", type="primary", icon=":material/search:"):
    results = []
    bar = st.progress(0.0, text="Consultando…")
    for n, i in enumerate(targets, 1):
        results.append((i, enrich.enrich(i.value, i.kind, keys, online=online)))
        bar.progress(n / len(targets), text=f"{n}/{len(targets)} · {i.defanged}")
    bar.empty()
    st.session_state.enr_results = results

results = st.session_state.get("enr_results", [])
if not results:
    st.stop()

st.divider()
st.dataframe(
    pd.DataFrame(
        [
            {
                "Indicador": i.defanged,
                "Tipo": i.label,
                "Veredicto": e.verdict,
                "Resumen": " | ".join(f"{r.source}: {r.summary}" for r in e.results if r.ok and r.summary),
            }
            for i, e in results
        ]
    ),
    hide_index=True,
    width="stretch",
)
for i, e in results:
    with st.expander(f"{i.defanged} · {e.verdict}"):
        st.markdown(f":{VERDICT_BADGE[e.verdict]}-badge[{e.verdict}]")
        for r in e.results:
            if r.ok:
                mark = ":red[malicioso]" if r.malicious else (":orange[sospechoso]" if r.suspicious else "")
                st.markdown(f"**{r.source}** {mark}  \n{r.summary}")
            else:
                st.markdown(f"**{r.source}**  \n:gray[No disponible: {r.error}]")

bad = [(i, e) for i, e in results if e.verdict in {"Malicioso", "Sospechoso"}]
if bad:
    findings = [
        Finding(
            title=f"Reputación negativa: {i.defanged}",
            severity="Alta" if e.verdict == "Malicioso" else "Media",
            description=" · ".join(f"{r.source}: {r.summary}" for r in e.results if r.ok and (r.malicious or r.suspicious)),
            source="Reputación OSINT",
        )
        for i, e in bad
    ]
    add_to_case(findings=findings, iocs=[i for i, _ in bad], key="enr-add", label=f"Agregar {len(bad)} resultado(s) negativos al caso")
