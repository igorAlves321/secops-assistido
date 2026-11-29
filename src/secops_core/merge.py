"""Consolidação de alertas: vários detectores apontando o mesmo comportamento viram um alerta."""

from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timedelta

from secops_core.alert import Alert

SEVERITY = {"low": 0, "medium": 1, "high": 2}
TRUST = {"rules": 2, "iforest": 1, "zscore": 0}  # desempate: regra explícita vale mais
WINDOW = timedelta(minutes=5)
SPAN = {"zscore": timedelta(hours=1)}  # o alerta do Z-Score cobre a hora inteira


def alert_end(alert: Alert) -> datetime:
    """Até onde vai o comportamento que o alerta cobre."""
    return alert.timestamp + SPAN.get(alert.detector, WINDOW)


def merge(alerts: list[Alert]) -> list[Alert]:
    """Junta alertas do mesmo usuário cujas janelas se sobrepõem. Fica o mais grave, com a
    lista de quem mais o confirmou na descrição; regras diferentes nunca se apagam."""
    by_user = defaultdict(list)
    for alert in alerts:
        by_user[alert.user].append(alert)

    merged = []
    for group in by_user.values():
        group.sort(key=lambda a: a.timestamp)
        cluster, end = [group[0]], alert_end(group[0])
        for alert in [*group[1:], None]:  # None fecha o último grupo
            if alert and alert.timestamp < end:
                cluster.append(alert)
                end = max(end, alert_end(alert))
                continue
            merged.extend(_pick(cluster))
            cluster, end = ([alert], alert_end(alert)) if alert else ([], None)
    return sorted(merged, key=lambda a: (a.timestamp, a.user))


def _pick(cluster: list[Alert]) -> list[Alert]:
    """O mais grave do grupo e, além dele, o mais grave de cada outra regra violada."""
    best, *rest = sorted(
        cluster, key=lambda a: (SEVERITY[a.severity], TRUST[a.detector]), reverse=True
    )
    kept, dropped = [best], []
    seen = {best.rule} if best.detector == "rules" else set()
    for alert in rest:
        if alert.detector == "rules" and alert.rule not in seen:
            kept.append(alert)
            seen.add(alert.rule)
        else:
            dropped.append(alert)
    others = sorted({a.detector for a in dropped} - {best.detector})
    if others:
        kept[0] = replace(best, description=f"{best.description} (também: {', '.join(others)})")
    return kept
