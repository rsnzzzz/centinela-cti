from collections import Counter

import streamlit as st

from centinela import attack, export, iocs
from centinela.iocs import KIND_LABELS
from ui.common import add_to_case, hbar, page_header, sample_text, show_iocs, upload_or_paste

page_header(
    "Extractor de IOCs",
    "Pega un boletín, un correo, un log o un informe de amenazas. Reconoce indicadores desactivados como hxxp:// y [.].",
    ":material/manage_search:",
)

KEY = "ioc"
st.button(
    "Probar con un boletín de ejemplo",
    icon=":material/science:",
    on_click=lambda: st.session_state.update({f"{KEY}-txt": sample_text("reporte_amenaza.txt")}),
)
text, _data, _name = upload_or_paste(
    key=KEY,
    types=["txt", "log", "csv", "json", "md", "html", "htm", "xml", "eml"],
    placeholder="Ej.: El C2 91.92.248[.]10 sirve hxxps://cdn-update[.]top/gate.php …",
)

with st.expander(":material/tune: Opciones"):
    c1, c2, c3 = st.columns(3)
    do_refang = c1.toggle("Reactivar indicadores desactivados", value=True)
    include_private = c2.toggle("Incluir IPs privadas", value=False)
    include_benign = c3.toggle("Incluir dominios conocidos (google.com…)", value=False)

if not text.strip():
    st.info("Sube un archivo o pega texto para empezar.", icon=":material/arrow_upward:")
    with st.expander(":material/swap_horiz: Desactivar / reactivar texto"):
        raw = st.text_area("Texto con URLs o IPs", key="fang-in", height=100)
        a, b = st.columns(2)
        if raw:
            a.markdown("**Desactivado (seguro para compartir)**")
            a.code("\n".join(i.defanged for i in iocs.extract(raw)) or raw, language=None)
            b.markdown("**Reactivado**")
            b.code(iocs.refang(raw), language=None)
    st.stop()

found = iocs.extract(text, do_refang=do_refang, include_private=include_private, include_benign=include_benign)
summary = Counter(i.kind for i in found)

st.divider()
if not found:
    st.warning("No se encontraron indicadores en el texto.", icon=":material/search_off:")
    st.stop()

m = st.columns(4)
m[0].metric("Indicadores únicos", len(found))
m[1].metric("Red (IP/dominio/URL)", sum(summary.get(k, 0) for k in ("ipv4", "ipv6", "domain", "url")))
m[2].metric("Hashes", sum(summary.get(k, 0) for k in ("md5", "sha1", "sha256", "sha512")))
m[3].metric("CVE / ATT&CK", summary.get("cve", 0) + summary.get("attack", 0))

left, right = st.columns([0.62, 0.38])
with left:
    show_iocs(found, key="ioc-res")
with right:
    order = sorted(summary.items(), key=lambda kv: -kv[1])
    st.plotly_chart(
        hbar([KIND_LABELS.get(k, k) for k, _ in order], [v for _, v in order], "Indicadores por tipo"),
        width="stretch",
        config={"displayModeBar": False},
    )
    techs = [i.value for i in found if i.kind == "attack"]
    if techs:
        st.markdown("**Técnicas mencionadas**")
        for t in techs:
            st.markdown(f"[`{t}`]({attack.url(t)}) {attack.name(t)}")

st.subheader("Exportar")
c = st.columns(5)
c[0].download_button("JSON", export.to_json(found), "iocs.json", "application/json", icon=":material/data_object:", width="stretch")
c[1].download_button("CSV", export.to_csv(found), "iocs.csv", "text/csv", icon=":material/table:", width="stretch")
c[2].download_button("STIX 2.1", export.to_stix(found), "iocs_stix.json", "application/json", icon=":material/hub:", width="stretch")
c[3].download_button("Markdown", export.to_markdown(found), "iocs.md", "text/markdown", icon=":material/article:", width="stretch")
c[4].download_button(
    "Lista desactivada",
    "\n".join(i.defanged for i in found),
    "iocs_desactivados.txt",
    icon=":material/shield:",
    width="stretch",
)
add_to_case(iocs=found, key="ioc-add")
