from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from secops_core import db, generator, pipeline
from secops_core.api import app
from secops_core.parser import parse_event


def covers(alert, event):
    return (
        alert.user == event.user
        and alert.timestamp <= event.timestamp < alert.timestamp + timedelta(hours=1)
    )


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_pipeline_finds_every_planted_anomaly_without_false_high_alerts(conn, seed):
    events = [parse_event(raw) for raw in generator.generate(1000, seed=seed)]

    pipeline.run(conn, events)

    alerts = db.get_alerts(conn)
    anomalies = [e for e in events if e.is_anomaly]
    high = [a for a in alerts if a.severity == "high"]
    assert all(any(covers(a, e) for a in alerts) for e in anomalies)
    assert high and all(any(covers(a, e) for e in anomalies) for a in high)
    assert len(alerts) <= 15


def test_full_flow_through_the_api(tmp_path, monkeypatch):
    monkeypatch.setenv("SECOPS_DATA_DIR", str(tmp_path))
    generator.main(["--events", "500"])
    with TestClient(app) as client:
        summary = client.post("/run").json()
        high = client.get("/alerts", params={"severity": "high"}).json()
        explanation = client.get(f"/alerts/{high[0]['id']}/explanation").json()
        severities = client.get("/metrics").json()["alerts_by_severity"]

    assert summary["logs"] > 500 and summary["alertas"] >= 4
    assert {a["rule"] for a in high} == {
        "adulteracao_log",
        "escalada_privilegio",
        "s3_publico",
        "atividade_root",
        "login_falho",
    }
    assert explanation["ai"] is False and "O que fazer:" in explanation["explanation"]
    assert severities["high"] == len(high)
