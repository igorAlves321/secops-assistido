import sqlite3
import time
from datetime import UTC, datetime, timedelta, timezone

import pytest

from secops_core import db
from secops_core.alert import Alert
from secops_core.parser import LogEvent

WHEN = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def event(user="alice", action="GetObject", minute=0, anomaly=False):
    return LogEvent(WHEN.replace(minute=minute), user, "10.0.1.11", action, True, anomaly)


def alert(detector="rules", severity="high", user="alice"):
    return Alert(detector, severity, user, WHEN, "login suspeito", score=0.9)


def test_logs_roundtrip(conn):
    events = [event(minute=1), event(minute=2, anomaly=True)]

    db.insert_logs(conn, events)

    assert db.get_logs(conn) == events


def test_same_event_in_the_same_second_is_kept_twice(conn):
    failed = LogEvent(WHEN, "alice", "10.0.1.11", "ConsoleLogin", False)
    ok = LogEvent(WHEN, "alice", "10.0.1.11", "ConsoleLogin", True)

    db.insert_logs(conn, [failed, ok, ok])

    assert db.get_logs(conn) == [failed, ok, ok]


def test_metrics_count_events_per_utc_hour(conn):
    brt = timezone(timedelta(hours=-3))
    db.insert_logs(
        conn,
        [
            event(minute=5),
            event(minute=59),
            LogEvent(datetime(2026, 1, 5, 7, 30, 0, 123456, brt), "bruno", "10.0.1.12", "x", True),
        ],
    )

    assert db.metrics(conn)["events_by_hour"] == {
        "2026-01-05T09:00:00+00:00": 2,
        "2026-01-05T10:00:00+00:00": 1,
    }


def test_replace_logs_and_alerts_swaps_both_tables(conn):
    db.insert_logs(conn, [event(), event(minute=5)])
    db.insert_alerts(conn, [alert(), alert()])

    db.replace_logs_and_alerts(conn, [event("bruno")], [alert()])

    assert db.get_logs(conn) == [event("bruno")]
    assert len(db.get_alerts(conn)) == 1


def test_replace_logs_and_alerts_keeps_old_data_when_it_fails(conn, monkeypatch):
    db.insert_logs(conn, [event()])
    db.insert_alerts(conn, [alert()])

    def broken_write(conn, alerts):
        raise sqlite3.OperationalError("disco cheio")

    monkeypatch.setattr(db, "_write_alerts", broken_write)
    with pytest.raises(sqlite3.OperationalError):
        db.replace_logs_and_alerts(conn, [event("bruno")], [alert()])

    assert db.get_logs(conn) == [event()]
    assert len(db.get_alerts(conn)) == 1


def test_connect_migrates_old_unique_logs_table(tmp_path):
    path = tmp_path / "antigo.db"
    old = sqlite3.connect(path)
    old.executescript(
        "CREATE TABLE logs (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, user TEXT NOT NULL,"
        " source_ip TEXT NOT NULL, action TEXT NOT NULL, success INTEGER NOT NULL,"
        " is_anomaly INTEGER NOT NULL, UNIQUE (timestamp, user, source_ip, action));"
        "CREATE INDEX idx_logs_user ON logs (user);"
        f"INSERT INTO logs VALUES (1, '{WHEN.isoformat()}', 'alice', '10.0.1.11', 'GetObject', 1, 0);"
    )
    old.close()

    conn = db.connect(path)
    db.create_tables(conn)
    db.insert_logs(conn, [event()])

    assert db.get_logs(conn) == [event(), event()]
    indexes = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"idx_logs_timestamp", "idx_logs_user"} <= indexes


def test_get_logs_filters_by_user_and_limit(conn):
    db.insert_logs(conn, [event("alice", minute=1), event("bruno", minute=2), event("bruno")])

    assert {e.user for e in db.get_logs(conn, user="bruno")} == {"bruno"}
    assert len(db.get_logs(conn, limit=1)) == 1


def test_get_logs_filters_by_time_range(conn):
    db.insert_logs(conn, [event(minute=m) for m in (0, 10, 20, 30)])

    got = db.get_logs(conn, start=WHEN.replace(minute=10), end=WHEN.replace(minute=30))

    assert [e.timestamp.minute for e in got] == [10, 20]


@pytest.fixture
def server_in_brasilia(monkeypatch):
    monkeypatch.setenv("TZ", "BRT3")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_time_filter_without_timezone_is_read_as_utc(conn, server_in_brasilia):
    db.insert_logs(conn, [event(minute=m) for m in (0, 10, 20)])
    naive_start = WHEN.replace(minute=10, tzinfo=None)

    got = db.get_logs(conn, start=naive_start)

    assert [e.timestamp.minute for e in got] == [10, 20]


def test_timestamps_are_stored_in_utc(conn):
    brt = datetime(2026, 1, 5, 6, 0, tzinfo=timezone(timedelta(hours=-3)))
    db.insert_logs(conn, [LogEvent(brt, "alice", "10.0.1.11", "GetObject", True)])

    [got] = db.get_logs(conn, start=WHEN, end=WHEN + timedelta(minutes=1))

    assert got.timestamp == brt


def test_alerts_roundtrip_gets_id(conn):
    db.insert_alerts(conn, [alert()])

    [saved] = db.get_alerts(conn)
    assert saved.id is not None
    assert saved == Alert("rules", "high", "alice", WHEN, "login suspeito", 0.9, id=saved.id)


def test_get_alerts_filters(conn):
    db.insert_alerts(
        conn, [alert("rules", "high"), alert("zscore", "low"), alert("zscore", "high")]
    )

    assert len(db.get_alerts(conn, severity="high")) == 2
    assert len(db.get_alerts(conn, detector="zscore")) == 2
    assert len(db.get_alerts(conn, severity="high", detector="zscore")) == 1


def test_get_alert_and_set_explanation(conn):
    db.insert_alerts(conn, [alert()])
    [saved] = db.get_alerts(conn)

    db.set_explanation(conn, saved.id, "Muitas falhas de login.")

    assert db.get_alert(conn, saved.id).explanation == "Muitas falhas de login."
    assert db.get_alert(conn, 999) is None


def test_connect_creates_file_in_data_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("SECOPS_DATA_DIR", str(tmp_path / "novo"))

    db.connect().close()

    assert (tmp_path / "novo" / "secops.db").exists()
