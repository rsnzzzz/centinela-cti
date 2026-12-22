import html

import pandas as pd
import streamlit as st

from centinela import attack
from centinela.case import Finding
from ui.common import get_case, page_header

page_header(
    "MITRE ATT&CK",
    "Técnicas observadas en el caso, agrupadas por táctica. Descarga la capa para abrirla en ATT&CK Navigator.",
    ":material/grid_view:",
)

case = get_case()
techs = case.techniques  # id -> origen

if techs:
    by_tactic: dict[str, list[str]] = {}
    for tid in techs:
        for t in attack.tactics(tid) or ["otras"]:
            by_tactic.setdefault(t, []).append(tid)
    cols_html = []
    for tactic in [*attack.TACTIC_LABELS, "otras"]:
        if tactic not in by_tactic:
            continue
        cells = "".join(
            f'<a class="cell" href="{attack.url(t)}" target="_blank" title="{html.escape(techs[t])}">'
            f"<b>{t}</b><span>{html.escape(attack.name(t))}</span></a>"
            for t in sorted(by_tactic[tactic])
        )
        cols_html.append(
            f'<div class="col"><div class="head">{html.escape(attack.TACTIC_LABELS.get(tactic, "Otras"))}'
            f"<small>{len(by_tactic[tactic])}</small></div>{cells}</div>"
        )
    st.markdown(
        """
        <style>
          .mx{display:flex;gap:8px;overflow-x:auto;padding:4px 0 12px}
          .mx .col{min-width:150px;max-width:170px;flex:0 0 auto}
          .mx .head{background:#262a31;color:#efefef;font-size:12px;font-weight:600;padding:6px 8px;border-radius:6px;margin-bottom:6px;display:flex;justify-content:space-between}
          .mx .head small{color:#9c9c9c}
          .mx .cell{display:block;text-decoration:none;background:#2a1d1d;border:1px solid #dc3c3d;border-radius:6px;padding:6px 8px;margin-bottom:6px;color:#efefef!important}
          .mx .cell:hover{background:#3a2323}
          .mx .cell b{display:block;font-size:12px}
          .mx .cell span{font-size:11.5px;color:#c9c9c9;line-height:1.25;display:block}
        </style>
        """
        + f'<div class="mx">{"".join(cols_html)}</div>',
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    c1.metric("Técnicas", len(techs))
    c2.metric("Tácticas", len([t for t in by_tactic if t != "otras"]))
    c3.download_button(
        "Capa para ATT&CK Navigator",
        attack.navigator_json(techs, case.title),
        "attack_navigator_layer.json",
        "application/json",
        icon=":material/download:",
        width="stretch",
    )
    st.caption("Ábrela en https://mitre-attack.github.io/attack-navigator/ → Open Existing Layer → Upload from local.")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "ID": t,
                    "Técnica": attack.name(t),
                    "Tácticas": ", ".join(attack.TACTIC_LABELS.get(x, x) for x in attack.tactics(t)),
                    "Visto en": techs[t],
                    "Enlace": attack.url(t),
                }
                for t in sorted(techs)
            ]
        ),
        hide_index=True,
        width="stretch",
        column_config={"Enlace": st.column_config.LinkColumn(display_text="Abrir")},
    )
else:
    st.info("El caso aún no tiene técnicas. Analiza evidencias y pulsa «Agregar al caso», o añade técnicas abajo.", icon=":material/info:")

st.subheader("Catálogo")
q = st.text_input("Buscar técnica", placeholder="phishing, T1059, credenciales, ransomware…")
rows = [
    {"ID": t, "Técnica": n, "Tácticas": ", ".join(attack.TACTIC_LABELS.get(x, x) for x in tac)} for t, (n, tac) in attack.TECHNIQUES.items()
]
df = pd.DataFrame(rows)
if q:
    df = df[df.apply(lambda r: q.lower() in " ".join(map(str, r.values)).lower(), axis=1)]
st.dataframe(df, hide_index=True, width="stretch", height=300)

with st.form("add-tech", border=True):
    st.markdown("**Agregar una técnica observada manualmente**")
    c1, c2 = st.columns([0.4, 0.6])
    tid = c1.selectbox("Técnica", sorted(attack.TECHNIQUES), format_func=lambda t: f"{t} · {attack.name(t)}")
    note = c2.text_input("Evidencia o comentario", placeholder="Visto en el EDR del equipo PC-CONTA-03")
    if st.form_submit_button("Agregar al caso", icon=":material/add_task:"):
        case.add_finding(
            Finding(
                title=f"Técnica observada: {attack.name(tid)}",
                severity="Media",
                description=note or "Añadida manualmente por el analista.",
                source="Analista",
                techniques=[tid],
            )
        )
        st.toast(f"{tid} agregada al caso", icon=":material/check:")
        st.rerun()
