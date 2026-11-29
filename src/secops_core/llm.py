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
CONTEXT = timedelta(minutes=30)  # logs do usuário antes do início e depois do fim do alerta
MAX_CONTEXT_LINES = 25


def _lines(context: list[LogEvent]) -> list[str]:
    """Uma linha por trecho; eventos seguidos iguais viram uma linha com a contagem."""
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
    """Período dos logs que explicam o alerta: o comportamento todo, com folga dos dois lados."""
    return alert.timestamp - CONTEXT, alert_end(alert) + CONTEXT


def enhance(
    conn: sqlite3.Connection,
    alert_id: int,
    ask: Callable[[str], str | None] | None = None,
    refresh: bool = False,
) -> str | None:
    """Explicação do alerta: template e, se o modelo responder, a análise dele. A versão
    com análise é guardada no banco; se o modelo falhar, devolve só o template e tenta
    de novo no próximo pedido. `refresh` ignora a análise guardada e pergunta de novo (se
    falhar, a antiga continua no banco). None se o alerta não existe."""
    alert = db.get_alert(conn, alert_id)
    if alert is None:
        return None
    if alert.explanation and MARKER in alert.explanation and not refresh:
        return alert.explanation

    context = db.get_logs(conn, alert.user, *context_window(alert), limit=500)
    answer = (ask or ollama.ask)(build_prompt(alert, context))
    base = (alert.explanation or explain(alert)).split(f"\n\n{MARKER}")[0]
    if answer is None:
        return base
    text = f"{base}\n\n{MARKER}\n{answer}"
    db.set_explanation(conn, alert_id, text)
    return text
