from collections import Counter

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from centinela import iocs, logs
from ui.common import (
    SERIES,
    SEV,
    add_to_case,
    hbar,
    page_header,
    render_findings,
    sample_text,
    severity_counts,
    style_fig,
    upload_or_paste,
)

page_header(
    "Detección en logs",
    "Formatos: auth.log / secure (SSH), access.log de Apache o Nginx y eventos de Windows exportados a CSV.",
    ":material/receipt_long:",
)

KEY = "logs"
SAMPLES = {"SSH (auth.log)": "auth.log", "Web (access.log)": "access.log", "Windows (CSV)": "windows_events.csv"}
cols = st.columns(len(SAMPLES) + 1)
for col, (label, fname) in zip(cols, SAMPLES.items()):
    col.button(
        f"Ejemplo {label}",
        icon=":material/science:",
        width="stretch",
        key=f"sample-{fname}",
        on_click=lambda f=fname: st.session_state.update({f"{KEY}-txt": sample_text(f)}),
    )

text, _data, name = upload_or_paste(
    key=KEY,
    types=["log", "txt", "csv"],
    placeholder="Dec 20 02:14:01 srv sshd[2101]: Failed password for root from 185.220.101.4 port 40000 ssh2",
)

with st.expander(":material/tune: Tipo y umbrales"):
    c1, c2, c3, c4 = st.columns(4)
    kind_label = c1.selectbox("Tipo de log", ["Detectar automáticamente", "SSH", "Web", "Windows"])
    threshold = c2.slider("Fallos para fuerza bruta", 3, 50, 5)
    spray = c3.slider("Usuarios distintos para spraying", 2, 20, 4)
    scan_404 = c4.slider("Respuestas 404 para enumeración", 5, 200, 20)

if not text.strip():
    st.info("Sube un log o carga un ejemplo.", icon=":material/arrow_upward:")
    st.stop()

kind = {"SSH": "ssh", "Web": "web", "Windows": "windows"}.get(kind_label, "auto")
try:
    rep = logs.analyze(text, kind, threshold=threshold, spray_users=spray, scan_404=scan_404)
except ValueError as exc:
    st.error(str(exc), icon=":material/error:")
    st.stop()

st.divider()
counts = severity_counts(rep.findings)
ips = Counter(e.source_ip for e in rep.events if e.source_ip)
m = st.columns(5)
m[0].metric("Tipo", rep.log_type.split(" (")[0])
m[1].metric("Eventos", len(rep.events))
m[2].metric("IPs de origen", len(ips))
m[3].metric("Críticos / altos", counts["Crítica"] + counts["Alta"])
m[4].metric("Hallazgos", len(rep.findings))

tab_find, tab_charts, tab_events = st.tabs(["Hallazgos", "Gráficos", "Eventos"])
with tab_find:
    render_findings(rep.findings, key="logs-f")
with tab_charts:
    timed = [e for e in rep.events if e.timestamp]
    if timed:
        df = pd.DataFrame({"t": [e.timestamp for e in timed], "ip": [e.source_ip or "(sin IP)" for e in timed]})
        span = (df["t"].max() - df["t"].min()).total_seconds()
        freq = "1min" if span <= 6 * 3600 else ("1h" if span <= 14 * 86400 else "1D")
        top = [ip for ip, _ in Counter(df["ip"]).most_common(3)]
        df["serie"] = df["ip"].where(df["ip"].isin(top), "Otras")
        fig = go.Figure()
        order = top + (["Otras"] if (df["serie"] == "Otras").any() else [])
        palette = dict(zip(top, SERIES)) | {"Otras": "#6b6f76"}
        for serie in order:
            s = df[df["serie"] == serie].set_index("t").resample(freq).size()
            fig.add_bar(
                x=s.index,
                y=s.values,
                name=serie,
                marker=dict(color=palette[serie], cornerradius=4),
                hovertemplate="%{x}<br>" + serie + ": %{y} eventos<extra></extra>",
            )
        fig.update_layout(
            barmode="stack",
            title=f"Eventos en el tiempo (por {freq.replace('1min', 'minuto').replace('1h', 'hora').replace('1D', 'día')}) · 3 IPs más activas",
        )
        fig = style_fig(fig, 360)
        fig.update_layout(margin=dict(t=72))
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
    c1, c2 = st.columns(2)
    with c1:
        if ips:
            top_ips = ips.most_common(10)
            st.plotly_chart(
                hbar([ip for ip, _ in top_ips], [n for _, n in top_ips], "IPs con más eventos"),
                width="stretch",
                config={"displayModeBar": False},
            )
    with c2:
        present = [(s, n) for s, n in counts.items() if n]
        if present:
            st.plotly_chart(
                hbar([s for s, _ in present], [n for _, n in present], "Hallazgos por severidad", [SEV[s]["color"] for s, _ in present]),
                width="stretch",
                config={"displayModeBar": False},
            )
    if rep.stats:
        with st.expander("Estadísticas del analizador"):
            st.json(rep.stats)
with tab_events:
    ev = pd.DataFrame(
        [
            {"Fecha": e.timestamp, "IP origen": e.source_ip, "Usuario": e.user, "Acción": e.action, "Detalle": e.detail[:300]}
            for e in rep.events
        ]
    )
    q = st.text_input("Buscar en los eventos", placeholder="IP, usuario, ruta…", key="logs-q")
    if q:
        ev = ev[ev.astype(str).apply(lambda r: r.str.contains(q, case=False, regex=False)).any(axis=1)]
    st.dataframe(ev, hide_index=True, width="stretch", height=420)
    st.download_button("Descargar eventos (CSV)", ev.to_csv(index=False), "eventos.csv", "text/csv", icon=":material/download:")

st.divider()
found_iocs = iocs.extract(text)
add_to_case(
    findings=rep.findings, iocs=found_iocs, key="logs-add", label=f"Agregar al caso ({len(rep.findings)} hallazgos, {len(found_iocs)} IOCs)"
)
