import os
import sqlite3
from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

from secops_core import db
from secops_core.alert import Alert
from secops_core.detectors import iforest, rules, zscore
from secops_core.explain import explain
from secops_core.parser import LogEvent, load_jsonl

DETECTORS = [rules, zscore, iforest]
SEVERITY = {"low": 0, "medium": 1, "high": 2}
TRUST = {"rules": 2, "iforest": 1, "zscore": 0}  # desempate: regra explícita vale mais
WINDOW = timedelta(minutes=5)
SPAN = {"zscore": timedelta(hours=1)}  # o alerta do Z-Score cobre a hora inteira
MAX_WARNINGS = 5  # linhas inválidas citadas no resumo; o total vai em linhas_ignoradas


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


def run(conn: sqlite3.Connection, events: list[LogEvent]) -> dict[str, int]:
    """Substitui os logs e os alertas do banco pelos desta execução."""
    db.clear_logs(conn)
    db.insert_logs(conn, events)
    raw = [alert for detector in DETECTORS for alert in detector.detect(events)]
    alerts = merge(raw)
    db.clear_alerts(conn)
    db.insert_alerts(conn, alerts)
    for saved in db.get_alerts(conn):
        db.set_explanation(conn, saved.id, explain(saved))
    return {
        "logs": len(events),
        "alertas_brutos": len(raw),
        "alertas": len(alerts),
    }


def skipped_summary(skipped: list[str]) -> dict:
    return {"linhas_ignoradas": len(skipped), "avisos": skipped[:MAX_WARNINGS]}


def main() -> None:
    path = Path(os.environ.get("SECOPS_DATA_DIR", "data")) / "logs_simulados.jsonl"
    conn = db.connect()
    skipped = []
    events = load_jsonl(path, skipped)
    print({**run(conn, events), **skipped_summary(skipped)})


if __name__ == "__main__":
    main()
