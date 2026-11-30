import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from secops_core import config
from secops_core.alert import Alert
from secops_core.parser import LogEvent

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    user TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    action TEXT NOT NULL,
    success INTEGER NOT NULL,
    is_anomaly INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_user ON logs (user);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    detector TEXT NOT NULL,
    severity TEXT NOT NULL,
    user TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    description TEXT NOT NULL,
    rule TEXT,
    score REAL,
    explanation TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
"""
OLD_UNIQUE_KEY_ON_LOGS = "SELECT 1 FROM sqlite_master WHERE name = 'sqlite_autoindex_logs_1'"


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    path = str(path or config.db_path())
    is_new_file = path != ":memory:" and not Path(path).exists()
    if is_new_file:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    if is_new_file:
        create_tables(conn)
    return conn


def create_tables(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    _remove_old_unique_key_from_logs(conn)
    _add_rule_column_to_old_alerts(conn)


def _remove_old_unique_key_from_logs(conn: sqlite3.Connection) -> None:
    if not conn.execute(OLD_UNIQUE_KEY_ON_LOGS).fetchone():
        return
    conn.executescript(
        "BEGIN; ALTER TABLE logs RENAME TO logs_old;"
        " DROP INDEX idx_logs_timestamp; DROP INDEX idx_logs_user;"
        f"{SCHEMA} INSERT INTO logs SELECT * FROM logs_old; DROP TABLE logs_old; COMMIT;"
    )


def _add_rule_column_to_old_alerts(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(alerts)")}
    if "rule" not in columns:
        conn.execute("ALTER TABLE alerts ADD COLUMN rule TEXT")


def _utc(when: datetime | None) -> str | None:
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when.astimezone(UTC).isoformat()


def replace_logs_and_alerts(
    conn: sqlite3.Connection, events: list[LogEvent], alerts: list[Alert]
) -> None:
    with conn:
        conn.execute("DELETE FROM logs")
        conn.execute("DELETE FROM alerts")
        _write_logs(conn, events)
        _write_alerts(conn, alerts)


def insert_logs(conn: sqlite3.Connection, events: list[LogEvent]) -> None:
    with conn:
        _write_logs(conn, events)


def insert_alerts(conn: sqlite3.Connection, alerts: list[Alert]) -> None:
    with conn:
        _write_alerts(conn, alerts)


def _write_logs(conn: sqlite3.Connection, events: list[LogEvent]) -> None:
    conn.executemany(
        "INSERT INTO logs (timestamp, user, source_ip, action, success, is_anomaly)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        [
            (_utc(e.timestamp), e.user, e.source_ip, e.action, e.success, e.is_anomaly)
            for e in events
        ],
    )


def _write_alerts(conn: sqlite3.Connection, alerts: list[Alert]) -> None:
    conn.executemany(
        "INSERT INTO alerts (detector, severity, user, timestamp, description, score,"
        " explanation, rule) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                a.detector,
                a.severity,
                a.user,
                _utc(a.timestamp),
                a.description,
                a.score,
                a.explanation,
                a.rule,
            )
            for a in alerts
        ],
    )


def get_logs(
    conn: sqlite3.Connection,
    user: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    limit: int = 1000,
    action: str | None = None,
    offset: int = 0,
) -> list[LogEvent]:
    filters = {
        "user = ?": user,
        "action = ?": action,
        "timestamp >= ?": _utc(start),
        "timestamp < ?": _utc(end),
    }
    where = [clause for clause, value in filters.items() if value]
    sql = "SELECT * FROM logs" + (f" WHERE {' AND '.join(where)}" if where else "")
    args = [value for value in filters.values() if value]
    rows = conn.execute(sql + " ORDER BY timestamp, id LIMIT ? OFFSET ?", [*args, limit, offset])
    return [
        LogEvent(
            datetime.fromisoformat(r["timestamp"]),
            r["user"],
            r["source_ip"],
            r["action"],
            bool(r["success"]),
            bool(r["is_anomaly"]),
        )
        for r in rows
    ]


def _alert(row: sqlite3.Row) -> Alert:
    return Alert(
        detector=row["detector"],
        severity=row["severity"],
        user=row["user"],
        timestamp=datetime.fromisoformat(row["timestamp"]),
        description=row["description"],
        score=row["score"],
        explanation=row["explanation"],
        rule=row["rule"],
        id=row["id"],
    )


def get_alerts(
    conn: sqlite3.Connection,
    severity: str | None = None,
    detector: str | None = None,
    limit: int = 1000,
    user: str | None = None,
    rule: str | None = None,
    offset: int = 0,
) -> list[Alert]:
    filters = {"severity": severity, "detector": detector, "user": user, "rule": rule}
    where = [f"{col} = ?" for col, value in filters.items() if value]
    sql = "SELECT * FROM alerts" + (f" WHERE {' AND '.join(where)}" if where else "")
    args = [value for value in filters.values() if value]
    rows = conn.execute(sql + " ORDER BY timestamp, id LIMIT ? OFFSET ?", [*args, limit, offset])
    return [_alert(r) for r in rows]


def get_alert(conn: sqlite3.Connection, alert_id: int) -> Alert | None:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", [alert_id]).fetchone()
    return _alert(row) if row else None


def set_explanation(conn: sqlite3.Connection, alert_id: int, explanation: str) -> None:
    with conn:
        conn.execute("UPDATE alerts SET explanation = ? WHERE id = ?", [explanation, alert_id])


def _count_by(conn: sqlite3.Connection, table: str, column: str) -> dict[str, int]:
    rows = conn.execute(
        f"SELECT {column}, COUNT(*) n FROM {table} GROUP BY {column} ORDER BY n DESC"
    )
    return {row[column]: row["n"] for row in rows}


def metrics(conn: sqlite3.Connection) -> dict:
    return {
        "logs": conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0],
        "alerts": conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
        "alerts_by_severity": _count_by(conn, "alerts", "severity"),
        "alerts_by_detector": _count_by(conn, "alerts", "detector"),
        "alerts_by_user": _count_by(conn, "alerts", "user"),
        "events_by_hour": _events_by_hour(conn),
    }


def _events_by_hour(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute(
        "SELECT substr(timestamp, 1, 13) || ':00:00+00:00' AS hour, COUNT(*) AS events"
        " FROM logs GROUP BY hour ORDER BY hour"
    )
    return {row["hour"]: row["events"] for row in rows}
