import streamlit as st

from centinela import decoder, iocs
from ui.common import add_to_case, page_header, show_iocs

page_header(
    "Decodificador",
    "Quita capas de ofuscación típicas de malware y phishing. Todo se procesa en local.",
    ":material/key:",
)

EXAMPLE = "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AOQAxAC4AOQAyAC4AMgA0ADgALgAxADAALwBhAC4AcABzADEAJwApAA=="


def show_result_iocs(text: str, key: str) -> None:
    found = iocs.extract(text)
    if found:
        st.markdown("**Indicadores en el resultado**")
        show_iocs(found, key=key, height=200)
        add_to_case(iocs=found, key=f"{key}-add")


tab_magic, tab_recipe, tab_xor, tab_jwt, tab_time = st.tabs(
    [
        ":material/auto_fix_high: Automático",
        ":material/list: Receta manual",
        ":material/lock_open: XOR",
        ":material/token: JWT",
        ":material/schedule: Fechas",
    ]
)

with tab_magic:
    st.button(
        "Cargar comando ofuscado de ejemplo", icon=":material/science:", on_click=lambda: st.session_state.update({"dec-magic": EXAMPLE})
    )
    data = st.text_area(
        "Texto ofuscado", key="dec-magic", height=140, placeholder="Base64, hex, %-encoding, PowerShell -enc, gzip en Base64…"
    )
    if data.strip():
        steps = decoder.magic(data)
        if not steps:
            st.info("No se detectó ninguna codificación conocida. Prueba la receta manual.", icon=":material/help:")
        for i, (op, out) in enumerate(steps, 1):
            st.markdown(f"**Capa {i}: {op}**")
            st.code(out[:5000], language=None, wrap_lines=True)
        if steps:
            show_result_iocs(steps[-1][1], "dec-magic-iocs")

with tab_recipe:
    data = st.text_area("Entrada", key="dec-recipe-in", height=120)
    ops = list(decoder.OPERATIONS) + ["XOR con clave"]
    recipe = st.multiselect("Pasos, en orden", ops, placeholder="Elige uno o más pasos")
    key = st.text_input("Clave XOR (texto o hex, p. ej. 0x41)", disabled="XOR con clave" not in recipe)
    if data and recipe:
        try:
            out = decoder.run_recipe(data, recipe, key)
            st.code(out[:8000], language=None, wrap_lines=True)
            show_result_iocs(out, "dec-recipe-iocs")
        except Exception as exc:  # noqa: BLE001
            st.error(f"El paso falló: {exc}")

with tab_xor:
    st.caption("Prueba las 255 claves de un byte y ordena los resultados por legibilidad.")
    data = st.text_area("Datos (texto o hex)", key="dec-xor", height=100)
    if data.strip():
        for k, score, text in decoder.xor_bruteforce(data, top=5):
            st.markdown(f"**Clave 0x{k:02x}** · legibilidad {score:.0%}")
            st.code(text[:600], language=None, wrap_lines=True)

with tab_jwt:
    token = st.text_input("Token JWT", placeholder="eyJhbGciOi…")
    if token.strip():
        try:
            info = decoder.jwt_decode(token)
            for n in info["notas"]:
                st.warning(n, icon=":material/warning:")
            c1, c2 = st.columns(2)
            c1.markdown("**Cabecera**")
            c1.json(info["header"])
            c2.markdown("**Contenido**")
            c2.json(info["payload"])
            st.caption("Firma presente." if info["firma presente"] else "El token no tiene firma.")
        except Exception as exc:  # noqa: BLE001
            st.error(f"No parece un JWT válido: {exc}")

with tab_time:
    ts = st.text_input("Marca de tiempo numérica", placeholder="1700000000 · 1700000000000 · 133475904000000000")
    if ts.strip():
        try:
            conv = decoder.convert_timestamp(ts)
            if conv:
                for k, v in conv.items():
                    st.markdown(f"**{k}:** `{v}`")
            else:
                st.info("El número no encaja en ningún formato conocido.")
        except ValueError:
            st.error("Escribe solo dígitos.")
