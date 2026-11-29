"""Dashboard Streamlit. Cada função desenha uma parte da tela; `main` monta a página."""

from urllib.error import HTTPError

import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

from secops_core import charts
from secops_core.alert import SEVERITY_LABELS
from secops_core.api_client import call, error_detail

SEVERITIES = ["high", "medium", "low"]
DETECTORS = ["rules", "iforest", "zscore"]
MAX_TABLE_ROWS = 200  # a tabela é HTML de verdade (boa para leitor de tela), então fica limitada


def when(value) -> pd.Series:
    """Horário legível em português, em vez do ISO cru."""
    return pd.to_datetime(value, format="ISO8601").dt.strftime("%d/%m/%Y %H:%M")


def page_setup() -> None:
    st.set_page_config(page_title="SecOps Assistido", layout="wide")
    # O Streamlit fixa <html lang="en">, e leitores de tela trocam a pronúncia pelo idioma da
    # página. O conteúdo é em português, então corrigimos o atributo (WCAG 3.1.1). O script roda
    # num iframe; depois de agir, o iframe se esconde para não virar uma parada de Tab nem um
    # "frame" mudo.
    components.html(
        "<script>parent.document.documentElement.lang = 'pt-BR';"
        "window.frameElement.style.display = 'none';</script>",
        height=0,
    )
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


def overview(metrics: dict) -> None:
    logs = pd.DataFrame(call("/logs", limit=5000))
    logs["timestamp"] = pd.to_datetime(logs["timestamp"], format="ISO8601")  # com ou sem µs
    hourly = logs.set_index("timestamp").resample("h").size().rename("Eventos").rename_axis("Hora")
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
    """Desenha os filtros e devolve os alertas que passam, do mais antigo ao mais recente."""
    left, middle, right = st.columns(3)
    # Checkboxes nativos em vez de multiselect: sem chips, e cada rótulo se explica sozinho.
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


def explanation(alert_id: int) -> None:
    st.header(f"Explicação do alerta nº {alert_id}", anchor=False)
    result = call(f"/alerts/{alert_id}/explanation")
    again = result["ai"]  # já há um resumo guardado: o botão pede outro
    label = "Gerar de novo o resumo da IA" if again else "Pedir resumo da IA"
    if st.button(f"{label} (pode levar até 2 min)", key="ai"):
        with st.spinner("O modelo local está lendo os logs em volta do alerta..."):
            try:
                result = call(
                    f"/alerts/{alert_id}/explanation", timeout=180, ai=True, refresh=again
                )
            except OSError:
                st.error("A API não respondeu a tempo")
        if not result["ai"]:
            st.warning("O Ollama não respondeu; mostrando só a explicação padrão. Rode `make llm`.")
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
    if alerts.empty:  # sem alertas o DataFrame nem tem colunas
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
