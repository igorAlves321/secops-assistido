from urllib.error import HTTPError

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from secops_core import charts
from secops_core.alert import SEVERITY_LABELS
from secops_core.api_client import call, error_detail

SEVERITIES = ["high", "medium", "low"]
DETECTORS = ["rules", "iforest", "zscore"]
MAX_TABLE_ROWS = 200


def when(value) -> pd.Series:
    return pd.to_datetime(value, format="ISO8601").dt.strftime("%d/%m/%Y %H:%M")


SET_PAGE_LANGUAGE_TO_PORTUGUESE = (
    "<script>parent.document.documentElement.lang = 'pt-BR';"
    "window.frameElement.style.display = 'none';</script>"
)


def page_setup() -> None:
    st.set_page_config(page_title="SecOps Assistido", layout="wide")
    components.html(SET_PAGE_LANGUAGE_TO_PORTUGUESE, height=0)
    st.html(charts.CSS)
    st.title("SecOps Assistido", anchor=False)


def require_api() -> None:
    try:
        call("/health", timeout=3)
    except OSError:
        st.error("API indisponível")
        st.stop()


def run_detection_sidebar() -> None:
    with st.sidebar:
        st.header("Detecção", anchor=False)
        if not st.button("Rodar detecção", key="run", use_container_width=True):
            return
        try:
            summary = call("/run", "POST", timeout=180)
        except HTTPError as exc:
            st.error(error_detail(exc))
            return
        except OSError:
            st.error("A API não respondeu")
            return
        st.success(f"{summary['alertas']} alertas em {summary['logs']} logs")
        if summary.get("linhas_ignoradas"):
            st.warning(
                f"{summary['linhas_ignoradas']} linhas inválidas foram ignoradas. "
                f"Primeira: {summary['avisos'][0]}"
            )


def kpis(metrics: dict) -> None:
    cols = st.columns(4)
    cols[0].metric("Logs analisados", metrics["logs"])
    cols[1].metric("Alertas", metrics["alerts"])
    cols[2].metric("Alertas altos", metrics["alerts_by_severity"].get("high", 0))
    cols[3].metric("Usuários com alerta", len(metrics["alerts_by_user"]))


def events_per_hour(counts: dict[str, int]) -> pd.Series:
    hourly = pd.Series(counts, dtype=int)
    hourly.index = pd.to_datetime(hourly.index, format="ISO8601")
    return hourly.resample("h").sum().rename("Eventos").rename_axis("Hora")


def overview(metrics: dict) -> None:
    hourly = events_per_hour(metrics["events_by_hour"])
    peak = hourly.idxmax()
    st.header("Eventos por hora", anchor=False)
    st.markdown(
        f"Pico de **{hourly.max()} eventos** em {peak:%d/%m/%Y às %H:%M} (UTC). "
        "A tabela por dia, abaixo, traz os mesmos dados em texto."
    )
    st.html(
        charts.timeseries_html(
            list(hourly.items()),
            f"Linha com o número de eventos em cada hora, de {hourly.index[0]:%d/%m/%Y} a "
            f"{hourly.index[-1]:%d/%m/%Y}. Pico de {hourly.max()} eventos em {peak:%d/%m/%Y %H:%M}. "
            "Os valores por dia estão na tabela abaixo.",
            "Eventos",
        )
    )
    left, middle, right = st.columns(3)
    with left:
        st.header("Alertas por gravidade", anchor=False)
        st.html(
            charts.bars_html(
                "Alertas por gravidade",
                "Gravidade",
                {SEVERITY_LABELS[k]: v for k, v in metrics["alerts_by_severity"].items()},
            )
        )
    with middle:
        st.header("Alertas por detector", anchor=False)
        st.html(charts.bars_html("Alertas por detector", "Detector", metrics["alerts_by_detector"]))
    with right:
        st.header("Alertas por usuário", anchor=False)
        st.html(charts.bars_html("Alertas por usuário", "Usuário", metrics["alerts_by_user"]))
    st.header("Eventos por dia", anchor=False)
    daily = hourly.groupby(hourly.index.date).agg(["sum", "max"])
    st.html(
        charts.table_html(
            "Eventos por dia (horário UTC)",
            ["Dia", "Eventos no dia", "Máximo em uma hora"],
            [[f"{day:%d/%m/%Y}", total, top] for day, (total, top) in daily.iterrows()],
            "dias",
        )
    )


def filtered_alerts(alerts: pd.DataFrame) -> pd.DataFrame:
    left, middle, right = st.columns(3)
    with left:
        severity = [
            s
            for s in SEVERITIES
            if st.checkbox(f"Gravidade {SEVERITY_LABELS[s]}", True, key=f"sev-{s}")
        ]
    with middle:
        detector = [d for d in DETECTORS if st.checkbox(f"Detector {d}", True, key=f"det-{d}")]
    user = right.selectbox("Usuário", ["Todos", *sorted(alerts["user"].unique())])
    shown = alerts[alerts["severity"].isin(severity) & alerts["detector"].isin(detector)]
    if user != "Todos":
        shown = shown[shown["user"] == user]
    return shown.sort_values("timestamp")


def alerts_table(shown: pd.DataFrame) -> None:
    st.caption(f"{len(shown)} alertas, do mais antigo para o mais recente. Horários em UTC.")
    table = [
        [
            row.id,
            when(pd.Series([row.timestamp])).iloc[0],
            SEVERITY_LABELS[row.severity],
            row.user,
            row.detector,
            row.description,
        ]
        for row in shown.head(MAX_TABLE_ROWS).itertuples()
    ]
    st.html(
        charts.table_html(
            "Alertas encontrados",
            ["Nº", "Horário (UTC)", "Gravidade", "Usuário", "Detector", "Descrição"],
            table,
            "alertas",
        )
    )
    if len(shown) > MAX_TABLE_ROWS:
        st.caption(f"Mostrando os {MAX_TABLE_ROWS} primeiros; use os filtros para ver os demais.")


def pick_alert(shown: pd.DataFrame) -> int:
    rows = shown.set_index("id")
    labels = (
        rows["severity"].map(SEVERITY_LABELS)
        + " · "
        + rows["user"]
        + " · "
        + when(rows["timestamp"])
    )
    return st.selectbox(
        "Escolha um alerta para ver a explicação",
        rows.index,
        format_func=lambda i: f"Nº {i} · {labels[i]}",
    )


def ask_ai_summary(alert_id: int, refresh: bool) -> dict | None:
    with st.spinner("O modelo local está lendo os logs em volta do alerta..."):
        try:
            return call(f"/alerts/{alert_id}/explanation", timeout=180, ai=True, refresh=refresh)
        except OSError:
            st.error("A API não respondeu a tempo")
            return None


def explanation(alert_id: int) -> None:
    st.header(f"Explicação do alerta nº {alert_id}", anchor=False)
    result = call(f"/alerts/{alert_id}/explanation")
    has_ai_summary = result["ai"]
    label = "Gerar de novo o resumo da IA" if has_ai_summary else "Pedir resumo da IA"
    if st.button(f"{label} (pode levar até 2 min)", key="ai"):
        ai_result = ask_ai_summary(alert_id, refresh=has_ai_summary)
        if ai_result and not ai_result["ai"]:
            st.warning("O Ollama não respondeu; mostrando só a explicação padrão. Rode `make llm`.")
        result = ai_result or result
    st.markdown(result["explanation"])


def alert_logs(alert_id: int, user: str) -> None:
    with st.expander("Logs do usuário em volta do alerta"):
        context = pd.DataFrame(call(f"/alerts/{alert_id}/logs", limit=MAX_TABLE_ROWS))
        if context.empty:
            st.info("Nenhum log desse usuário no período.")
            return
        times = pd.to_datetime(context["timestamp"], format="ISO8601")
        st.html(
            charts.table_html(
                f"Logs de {user} de 30 min antes do início a 30 min depois do fim do alerta (UTC)",
                ["Horário", "IP de origem", "Ação", "Resultado"],
                [
                    [t, ip, action, "ok" if ok else "falhou"]
                    for t, ip, action, ok in zip(
                        times.dt.strftime("%d/%m/%Y %H:%M:%S"),
                        context["source_ip"],
                        context["action"],
                        context["success"],
                    )
                ],
                "logs-alerta",
            )
        )


def investigation() -> None:
    alerts = pd.DataFrame(call("/alerts", limit=5000))
    st.header("Alertas", anchor=False)
    if alerts.empty:
        st.info("Nenhum alerta detectado nos logs analisados.")
        return
    shown = filtered_alerts(alerts)
    if shown.empty:
        st.info("Nenhum alerta com esses filtros.")
        return
    alerts_table(shown)
    alert_id = pick_alert(shown)
    explanation(alert_id)
    alert_logs(alert_id, shown.set_index("id").loc[alert_id, "user"])


def main() -> None:
    page_setup()
    require_api()
    run_detection_sidebar()
    metrics = call("/metrics")
    if not metrics["logs"]:
        st.info(
            "Ainda não há dados. Gere os logs (`make generate`) e clique em **Rodar detecção**."
        )
        st.stop()
    kpis(metrics)
    overview_tab, investigation_tab = st.tabs(["Visão geral", "Investigação"])
    with overview_tab:
        overview(metrics)
    with investigation_tab:
        investigation()


main()
