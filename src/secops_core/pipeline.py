import sqlite3

from secops_core import config, db
from secops_core.detectors import iforest, rules, zscore
from secops_core.explain import explain
from secops_core.merge import merge
from secops_core.parser import LogEvent, load_jsonl

DETECTORS = [rules, zscore, iforest]
MAX_WARNINGS = 5  # linhas inválidas citadas no resumo; o total vai em linhas_ignoradas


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
    conn = db.connect()
    skipped = []
    events = load_jsonl(config.logs_path(), skipped)
    print({**run(conn, events), **skipped_summary(skipped)})


if __name__ == "__main__":
    main()
