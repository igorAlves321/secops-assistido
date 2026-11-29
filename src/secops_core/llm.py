import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta
from itertools import groupby

from secops_core import db, ollama
from secops_core.alert import Alert
from secops_core.explain import explain
from secops_core.merge import alert_end
from secops_core.parser import LogEvent

MARKER = "Atividade em volta do alerta (resumo do modelo local, pode conter erros):"
CONTEXT_MARGIN = timedelta(minutes=30)
MAX_CONTEXT_LINES = 25


def _lines(context: list[LogEvent]) -> list[str]:
    lines = []
    for (action, ip, success), group in groupby(
        context, lambda e: (e.action, e.source_ip, e.success)
    ):
        events = list(group)
        result = "ok" if success else "FALHOU"
        when = f"{events[0].timestamp:%H:%M:%S}"
        if len(events) > 1:
            when += f"–{events[-1].timestamp:%H:%M:%S}"
        count = f" ×{len(events)}" if len(events) > 1 else ""
        lines.append(f"{when} {action} de {ip} ({result}){count}")
    return lines


def build_prompt(alert: Alert, context: list[LogEvent]) -> str:
    all_lines = _lines(context)
    lines = "\n".join(all_lines[:MAX_CONTEXT_LINES]) or "(sem logs no período)"
    hidden = len(all_lines) - MAX_CONTEXT_LINES
    more = f"\n... e mais {hidden} trechos" if hidden > 0 else ""
    return (
        "Você é um analista de SecOps. Descreva em português, em no máximo 3 linhas, apenas O QUE "
        "o usuário fez em volta do horário do alerta, usando só os dados abaixo (ações, IPs, "
        "horários, falhas e sucessos). NÃO diga se é ataque ou uso normal, NÃO faça contas e "
        "NÃO invente nada.\n\n"
        f"Alerta ({alert.severity}, detector {alert.detector}): {alert.description}\n"
        f"Usuário: {alert.user}\n\n"
        f"Atividade do usuário em volta do alerta ({len(context)} eventos):\n{lines}{more}"
    )


def context_window(alert: Alert) -> tuple[datetime, datetime]:
    return alert.timestamp - CONTEXT_MARGIN, alert_end(alert) + CONTEXT_MARGIN


def enhance(
    conn: sqlite3.Connection,
    alert_id: int,
    ask: Callable[[str], str | None] | None = None,
    refresh: bool = False,
) -> str | None:
    alert = db.get_alert(conn, alert_id)
    if alert is None:
        return None
    has_saved_summary = alert.explanation and MARKER in alert.explanation
    if has_saved_summary and not refresh:
        return alert.explanation

    context = db.get_logs(conn, alert.user, *context_window(alert), limit=500)
    ask = ask or ollama.ask
    summary = ask(build_prompt(alert, context))
    template_text = (alert.explanation or explain(alert)).split(f"\n\n{MARKER}")[0]
    if summary is None:
        return template_text
    text = f"{template_text}\n\n{MARKER}\n{summary}"
    db.set_explanation(conn, alert_id, text)
    return text
