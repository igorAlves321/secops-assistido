from datetime import UTC, datetime, timedelta

import pytest

from secops_core import db, pipeline
from secops_core.generator import generate, main
from secops_core.parser import load_jsonl, parse_event

T0 = datetime(2026, 1, 5, 10, 0, tzinfo=UTC)


@pytest.fixture
def events():
    return [parse_event(raw) for raw in generate(1000, seed=42)]


def test_run_stores_logs_and_alerts(events):
    conn = db.connect(":memory:")

    summary = pipeline.run(conn, events)

    assert summary["logs"] == len(events)
    assert summary["alertas"] == len(db.get_alerts(conn)) < summary["alertas_brutos"]
    assert len(db.get_logs(conn, limit=10_000)) == summary["logs"]


def test_run_twice_does_not_duplicate(events):
    conn = db.connect(":memory:")
    first = pipeline.run(conn, events)

    second = pipeline.run(conn, events)

    assert second == first
    assert len(db.get_logs(conn, limit=10_000)) == len(events)
    assert len(db.get_alerts(conn)) == first["alertas"]


def test_run_with_a_new_file_replaces_the_old_logs(events):
    conn = db.connect(":memory:")
    pipeline.run(conn, events)
    other = [parse_event(raw) for raw in generate(300, seed=7)]

    pipeline.run(conn, other)

    assert db.get_logs(conn, limit=10_000) == sorted(other, key=lambda e: e.timestamp)


def test_every_generated_anomaly_is_covered(events):
    conn = db.connect(":memory:")
    pipeline.run(conn, events)
    alerts = db.get_alerts(conn)

    for e in (e for e in events if e.is_anomaly):
        assert any(
            a.user == e.user and a.timestamp <= e.timestamp < a.timestamp + timedelta(hours=1)
            for a in alerts
        )


def test_main_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SECOPS_DATA_DIR", str(tmp_path))
    main(["--events", "200"])

    pipeline.main()

    assert "alertas" in capsys.readouterr().out
    assert (tmp_path / "secops.db").exists()
    assert load_jsonl(tmp_path / "logs_simulados.jsonl")
