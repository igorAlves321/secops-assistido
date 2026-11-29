from datetime import UTC, datetime, timedelta

import pytest

from secops_core import db, llm
from secops_core.alert import Alert
from secops_core.parser import LogEvent

T0 = datetime(2026, 1, 5, 17, 0, tzinfo=UTC)


@pytest.fixture
def scenario(conn):
    events = [
        LogEvent(T0 + timedelta(seconds=6 * i), "diego", "203.0.113.50", "ConsoleLogin", False)
        for i in range(20)
    ]
    events += [LogEvent(T0 + timedelta(hours=3), "diego", "10.0.1.14", "GetObject", True)]
    events += [LogEvent(T0, "alice", "10.0.1.11", "GetObject", True)]
    db.insert_logs(conn, events)
    alert = Alert("rules", "high", "diego", T0, "20 logins falhos de diego", rule="login_falho")
    db.insert_alerts(conn, [alert])
    return conn, db.get_alerts(conn)[0]


def test_prompt_has_alert_and_only_nearby_logs_of_the_user(scenario):
    conn, alert = scenario
    context = db.get_logs(conn, "diego", T0 - llm.CONTEXT_MARGIN, T0 + llm.CONTEXT_MARGIN)

    prompt = llm.build_prompt(alert, context)

    assert "20 logins falhos de diego" in prompt
    assert "(20 eventos)" in prompt
    assert "17:00:00–17:01:54 ConsoleLogin de 203.0.113.50 (FALHOU) ×20" in prompt
    assert prompt.count("ConsoleLogin") == 1
    assert "... e mais" not in prompt


def test_prompt_truncates_long_context(scenario, monkeypatch):
    _, alert = scenario
    monkeypatch.setattr(llm, "MAX_CONTEXT_LINES", 3)
    alternating = [
        LogEvent(T0 + timedelta(seconds=i), "diego", "10.0.1.14", f"Acao{i}", True)
        for i in range(10)
    ]

    prompt = llm.build_prompt(alert, alternating)

    assert "Acao2" in prompt and "Acao3" not in prompt
    assert "... e mais 7 trechos" in prompt


def test_zscore_context_covers_the_whole_alert_hour(conn):
    peak = [
        LogEvent(T0 + timedelta(minutes=45, seconds=i), "carla", "10.0.1.13", "GetObject", True)
        for i in range(30)
    ]
    db.insert_logs(conn, peak)
    db.insert_alerts(conn, [Alert("zscore", "high", "carla", T0, "30 eventos em 1 hora")])
    prompts = []

    llm.enhance(conn, db.get_alerts(conn)[0].id, ask=lambda p: prompts.append(p))

    assert "(30 eventos)" in prompts[0]


def test_enhance_adds_model_analysis_and_stores_it(scenario):
    conn, alert = scenario
    prompts = []

    def fake(prompt):
        prompts.append(prompt)
        return "Força bruta clássica."

    text = llm.enhance(conn, alert.id, ask=fake)

    assert "Por que importa:" in text
    assert text.endswith(f"{llm.MARKER}\nForça bruta clássica.")
    assert "(20 eventos)" in prompts[0]
    assert db.get_alert(conn, alert.id).explanation == text


def test_enhance_is_cached_after_success(scenario):
    conn, alert = scenario
    llm.enhance(conn, alert.id, ask=lambda p: "primeira")

    def must_not_be_called(prompt):
        raise AssertionError("não devia perguntar de novo")

    assert "primeira" in llm.enhance(conn, alert.id, ask=must_not_be_called)


def test_enhance_falls_back_to_template_and_retries_later(scenario):
    conn, alert = scenario

    text = llm.enhance(conn, alert.id, ask=lambda p: None)

    assert "Por que importa:" in text and llm.MARKER not in text
    assert db.get_alert(conn, alert.id).explanation is None
    assert llm.MARKER in llm.enhance(conn, alert.id, ask=lambda p: "agora foi")


def test_enhance_refresh_asks_again_and_replaces_the_summary(scenario):
    conn, alert = scenario
    llm.enhance(conn, alert.id, ask=lambda p: "primeira")

    text = llm.enhance(conn, alert.id, ask=lambda p: "segunda", refresh=True)

    assert text.endswith(f"{llm.MARKER}\nsegunda") and "primeira" not in text
    assert text.count(llm.MARKER) == 1
    assert db.get_alert(conn, alert.id).explanation == text


def test_enhance_refresh_failure_keeps_the_old_summary(scenario):
    conn, alert = scenario
    old = llm.enhance(conn, alert.id, ask=lambda p: "primeira")

    text = llm.enhance(conn, alert.id, ask=lambda p: None, refresh=True)

    assert llm.MARKER not in text and "Por que importa:" in text
    assert db.get_alert(conn, alert.id).explanation == old


def test_enhance_unknown_alert(conn):
    assert llm.enhance(conn, 999, ask=lambda p: "x") is None


def test_enhance_end_to_end_with_fake_ollama(scenario, fake_ollama):
    conn, alert = scenario

    assert llm.enhance(conn, alert.id).endswith("Parece força bruta.")
    assert "20 logins falhos de diego" in fake_ollama.requests[0]["prompt"]
