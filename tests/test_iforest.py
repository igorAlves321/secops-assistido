from datetime import UTC, datetime, timedelta

from secops_core.detectors.iforest import _usual_ip, detect
from secops_core.generator import SENSITIVE, generate
from secops_core.parser import LogEvent, parse_event

T0 = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


def normal(count=200):
    return [
        LogEvent(T0 + timedelta(minutes=7 * i), "alice", "10.0.1.11", "GetObject", True)
        for i in range(count)
    ]


def test_too_few_events_return_nothing():
    assert detect(normal(10)) == []


def test_is_reproducible():
    events = [parse_event(raw) for raw in generate(300, seed=1)]

    assert detect(events) == detect(events)


def test_odd_event_among_normal_ones_is_flagged():
    odd = LogEvent(T0 + timedelta(hours=3, minutes=1), "alice", "198.51.100.9", "DeleteTrail", True)

    alerts = detect(sorted([*normal(), odd], key=lambda e: e.timestamp))

    assert any(a.timestamp == odd.timestamp and a.detector == "iforest" for a in alerts)


def test_generated_attack_and_sensitive_actions_are_found():
    events = [parse_event(raw) for raw in generate(1000, seed=42)]
    # Root e IP externo são um evento comum cada; quem os pega são as regras, não o modelo.
    anomalies = [e for e in events if e.is_anomaly and e.action in (*SENSITIVE, "ConsoleLogin")]
    anomalies = [e for e in anomalies if e.user != "root"]

    alerts = detect(events)

    def covered(e):
        return any(
            a.user == e.user and a.timestamp <= e.timestamp <= a.timestamp + timedelta(minutes=5)
            for a in alerts
        )

    assert all(covered(e) for e in anomalies)
    assert len(alerts) <= 15  # falsos positivos limitados pela contaminação


def test_flagged_burst_becomes_one_alert():
    events = [parse_event(raw) for raw in generate(1000, seed=42)]

    alerts = detect(events)

    assert sum("20 evento(s)" in a.description for a in alerts) == 1


def test_brute_force_does_not_become_the_victims_usual_ip():
    events = [parse_event(raw) for raw in generate(50, seed=42)]  # caso do relatório de QA

    assert _usual_ip(events, "bruno") == "10.0.1.12"


def test_usual_ip_of_user_with_only_failures_uses_all_events():
    failures = [LogEvent(T0, "eva", "203.0.113.50", "ConsoleLogin", False)] * 3

    assert _usual_ip(failures, "eva") == "203.0.113.50"
