import json

import pandas as pd
import streamlit as st

from centinela import phishing
from ui.common import SEV, add_to_case, page_header, safe_md, sample_bytes, show_iocs, technique_links

page_header(
    "Analizador de phishing",
    "Sube el correo original (.eml). En Gmail: ⋮ → Descargar mensaje. En Outlook: Archivo → Guardar como.",
    ":material/phishing:",
)

VERDICT_SEV = {"CRÍTICO": "Crítica", "ALTO": "Alta", "MEDIO": "Media", "BAJO": "Baja"}
AUTH_BADGE = {"pass": "green", "fail": "red", "softfail": "orange", "none": "gray", "neutral": "gray"}

c1, c2, _ = st.columns([0.25, 0.25, 0.5])
if c1.button("Ejemplo: phishing bancario", icon=":material/science:", width="stretch"):
    st.session_state.phish_sample = "phishing_bancolombia.eml"
if c2.button("Ejemplo: correo legítimo", icon=":material/verified:", width="stretch"):
    st.session_state.phish_sample = "correo_legitimo.eml"

tab_up, tab_paste = st.tabs([":material/upload_file: Subir .eml", ":material/content_paste: Pegar código fuente"])
with tab_up:
    up = st.file_uploader("Correo", type=["eml", "txt"], label_visibility="collapsed")
with tab_paste:
    pasted = st.text_area(
        "Código fuente del correo (cabeceras + cuerpo)",
        height=200,
        label_visibility="collapsed",
        placeholder="Received: from …\nFrom: …\nSubject: …",
    )

raw, origin = None, ""
if up is not None:
    raw, origin = up.getvalue(), up.name
    st.session_state.pop("phish_sample", None)
elif pasted.strip():
    raw, origin = pasted.encode("utf-8"), "texto pegado"
    st.session_state.pop("phish_sample", None)
elif st.session_state.get("phish_sample"):
    origin = st.session_state.phish_sample
    raw = sample_bytes(origin)

if raw is None:
    st.info("Sube un correo o prueba con un ejemplo.", icon=":material/arrow_upward:")
    st.stop()

try:
    r = phishing.analyze(raw)
except Exception as exc:  # noqa: BLE001
    st.error(f"No se pudo leer el correo: {exc}")
    st.stop()

st.divider()
sev = VERDICT_SEV[r.verdict]
col_score, col_meta = st.columns([0.3, 0.7])
with col_score.container(border=True):
    st.markdown(f"Veredicto  \n:{SEV[sev]['badge']}-badge[{SEV[sev]['icon']} {r.verdict}]")
    st.metric("Puntuación de riesgo", f"{r.score}/100")
    st.progress(r.score / 100)
    st.caption(f"Origen: {origin}")
with col_meta.container(border=True):
    st.markdown(f"**Asunto:** {safe_md(r.subject) or '(sin asunto)'}")
    st.markdown(f"**De:** {safe_md(r.sender_name)} `<{r.sender}>`" if r.sender_name else f"**De:** `{r.sender}`")
    if r.reply_to:
        st.markdown(f"**Responder a:** `{r.reply_to}`")
    if r.return_path:
        st.markdown(f"**Return-Path:** `{r.return_path}`")
    if r.date:
        st.markdown(f"**Fecha:** {r.date}")
    st.markdown("**Autenticación:** " + " ".join(f":{AUTH_BADGE.get(v, 'gray')}-badge[{k.upper()} {v}]" for k, v in r.auth.items()))

tabs = st.tabs(["Señales", f"Enlaces ({len(r.links)})", f"Adjuntos ({len(r.attachments)})", f"IOCs ({len(r.iocs)})", "Ruta y cuerpo"])
with tabs[0]:
    if not r.checks:
        st.success("No se encontraron señales de phishing.", icon=":material/check_circle:")
    for ch in sorted(r.checks, key=lambda c: -c.points):
        with st.container(border=True):
            st.markdown(f"**+{ch.points} · {ch.name}**")
            st.markdown(safe_md(ch.detail))
            if ch.techniques:
                st.markdown(technique_links(ch.techniques))
    st.markdown("#### Acciones recomendadas")
    for a in r.actions():
        st.markdown(f"- {a}")
with tabs[1]:
    if r.links:
        st.dataframe(
            pd.DataFrame(
                [{"Dominio": l.domain, "Texto visible": l.text, "Destino real": l.href, "Alertas": ", ".join(l.flags)} for l in r.links]
            ),
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("El correo no tiene enlaces.")
with tabs[2]:
    if r.attachments:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "Archivo": a.filename,
                        "Tipo declarado": a.content_type,
                        "Bytes": a.size,
                        "SHA-256": a.sha256,
                        "Alertas": ", ".join(a.flags),
                    }
                    for a in r.attachments
                ]
            ),
            hide_index=True,
            width="stretch",
        )
        st.caption("Busca los hashes en VirusTotal desde la página Reputación OSINT.")
    else:
        st.caption("El correo no trae adjuntos.")
with tabs[3]:
    show_iocs(r.iocs, key="phish-iocs")
with tabs[4]:
    st.markdown("**Saltos `Received` (del más reciente al más antiguo)**")
    st.code("\n\n".join(r.received_hops) or "Sin cabeceras Received", language=None, wrap_lines=True)
    st.markdown("**Vista previa del cuerpo (texto)**")
    st.code(r.body_preview[:3000] or "(vacío)", language=None, wrap_lines=True)

st.divider()
c = st.columns([0.25, 0.25, 0.5])
with c[0]:
    add_to_case(findings=r.to_findings(), iocs=r.iocs, key="phish-add")
c[1].download_button(
    "Descargar análisis (JSON)",
    json.dumps(r.to_dict(), ensure_ascii=False, indent=2),
    "analisis_phishing.json",
    "application/json",
    icon=":material/download:",
)
