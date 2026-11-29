import sqlite3
from contextlib import closing
from dataclasses import replace

from secops_core import config, db
from secops_core.detectors import iforest, rules, zscore
from secops_core.explain import explain
from secops_core.merge import merge
from secops_core.parser import LogEvent, load_jsonl

DETECTORS = [rules, zscore, iforest]
MAX_LISTED_WARNINGS = 5


def run(conn: sqlite3.Connection, events: list[LogEvent]) -> dict[str, int]:
    raw_alerts = [alert for detector in DETECTORS for alert in detector.detect(events)]
    alerts = [replace(alert, explanation=explain(alert)) for alert in merge(raw_alerts)]
    db.replace_logs_and_alerts(conn, events, alerts)
    return {
        "logs": len(events),
        "alertas_brutos": len(raw_alerts),
        "alertas": len(alerts),
    }


def skipped_summary(skipped: list[str]) -> dict:
    return {"linhas_ignoradas": len(skipped), "avisos": skipped[:MAX_LISTED_WARNINGS]}


def main() -> None:
    skipped = []
    events = load_jsonl(config.logs_path(), skipped)
    with closing(db.connect()) as conn:
        db.create_tables(conn)
        print({**run(conn, events), **skipped_summary(skipped)})


if __name__ == "__main__":
    main()
