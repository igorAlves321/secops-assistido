import io
import json
import re
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest
from streamlit.testing.v1 import AppTest

DASHBOARD = str(Path(__file__).parents[1] / "src/secops_core/dashboard.py")

ALERTS = [
    {
        "id": 1,
        "detector": "rules",
        "severity": "high",
        "user": "diego",
        "rule": "login_falho",
        "timestamp": "2026-01-07T17:00:00+00:00",
        "description": "20 logins falhos de diego",
        "score": 20.0,
        "explanation": None,
    },
    {
        "id": 2,
        "detector": "iforest",
        "severity": "medium",
        "user": "alice",
        "rule": "atipico",
        "timestamp": "2026-01-06T10:00:00+00:00",
        "description": "1 evento atípico de alice",
        "score": 0.6,
        "explanation": None,
    },
]
LOGS = [
    {
        "timestamp": f"2026-01-07T{h:02d}:00:00+00:00",
        "user": "diego",
        "source_ip": "10.0.1.14",
        "action": "GetObject",
        "success": True,
        "is_anomaly": False,
    }
    for h in range(9, 18)
]
METRICS = {
    "logs": 9,
    "alerts": 2,
    "alerts_by_severity": {"high": 1, "medium": 1},
    "alerts_by_detector": {"rules": 1, "iforest": 1},
    "alerts_by_user": {"diego": 1, "alice": 1},
    "events_by_hour": {log["timestamp"]: 1 for log in LOGS},
}


def explanation(at):
    [found] = [
        m.value for m in at.markdown if re.fullmatch(r"Explicação do alerta \d+( \+ IA)?", m.value)
    ]
    return found


class FakeApi:
    def __init__(
        self,
        metrics=METRICS,
        down=False,
        ai=False,
        run_error=None,
        alerts=ALERTS,
        fail=None,
        run_summary=None,
        alert_logs=LOGS,
        cached=False,
    ):
        self.metrics, self.down, self.ai, self.run_error = metrics, down, ai, run_error
        self.alerts, self.alert_logs = alerts, alert_logs
        self.cached = cached
        self.run_summary = run_summary or {"logs": 9, "alertas_brutos": 3, "alertas": 2}
        self.fail = fail or {}
        self.requests = []

    def __call__(self, request, timeout=None):
        if self.down:
            raise URLError("fora do ar")
        path, method = request.full_url.split("8080", 1)[1], request.get_method()
        self.requests.append((method, path))
        for prefix, exc in self.fail.items():
            if path.startswith(prefix):
                raise exc
        route = path.split("?")[0]
        if route == "/health":
            body = {"status": "ok"}
        elif route == "/metrics":
            body = self.metrics
        elif route == "/alerts":
            body = self.alerts
        elif route == "/run" and self.run_error:
            raise HTTPError(
                request.full_url,
                422,
                "x",
                {},
                io.BytesIO(json.dumps({"detail": self.run_error}).encode()),
            )
        elif route.startswith("/alerts/") and route.endswith("/logs"):
            body = self.alert_logs
        elif route == "/run":
            body = self.run_summary
        else:
            alert_id = int(route.split("/")[2])
            text = f"Explicação do alerta {alert_id}"
            cached = self.cached
            body = {"id": alert_id, "explanation": text + (" + IA" if cached else ""), "ai": cached}
            if "ai=True" in path:
                body = {
                    "id": alert_id,
                    "explanation": text + (" + IA" if self.ai else ""),
                    "ai": self.ai,
                }
        return io.BytesIO(json.dumps(body).encode())


@pytest.fixture
def app(monkeypatch):
    def start(**kwargs):
        api = FakeApi(**kwargs)
        monkeypatch.setattr("urllib.request.urlopen", api)
        monkeypatch.setenv("SECOPS_API_URL", "http://api:8080")
        at = AppTest.from_file(DASHBOARD, default_timeout=30).run()
        return at, api

    return start


def test_shows_error_when_api_is_down(app):
    at, _ = app(down=True)

    assert [e.value for e in at.error] == ["API indisponível"]
    assert not at.exception


def test_shows_hint_when_there_is_no_data(app):
    at, _ = app(metrics={**METRICS, "logs": 0})

    assert "make generate" in at.info[0].value
    assert not at.exception


def test_shows_kpis_and_charts(app):
    at, _ = app()

    assert not at.exception
    assert {m.label: m.value for m in at.metric} == {
        "Logs analisados": "9",
        "Alertas": "2",
        "Alertas altos": "1",
        "Usuários com alerta": "2",
    }


def test_overview_uses_hourly_counts_from_the_api(app):
    hourly = {"2026-01-07T09:00:00+00:00": 3, "2026-01-07T12:00:00+00:00": 7}

    at, api = app(metrics={**METRICS, "events_by_hour": hourly})

    assert not at.exception
    assert any("Pico de **7 eventos** em 07/01/2026 às 12:00" in m.value for m in at.markdown)
    assert not any(path.startswith("/logs") for _, path in api.requests)
    [daily] = [h for h in at.get("html") if "Eventos por dia" in h.proto.body]
    assert "<td>10</td><td>7</td>" in daily.proto.body


def test_shows_template_explanation_of_the_first_alert_by_time(app):
    at, api = app()

    assert at.selectbox[1].value == 2
    assert explanation(at) == "Explicação do alerta 2"
    assert ("GET", "/alerts/2/explanation") in api.requests


def test_selecting_another_alert_changes_the_explanation(app):
    at, _ = app()

    at.selectbox[1].select(1).run()

    assert explanation(at) == "Explicação do alerta 1"


def test_filters_narrow_the_alerts(app):
    at, _ = app()

    at.checkbox(key="sev-medium").uncheck().run()

    assert at.selectbox[1].options == ["Nº 1 · alta · diego · 07/01/2026 17:00"]
    at.checkbox(key="sev-high").uncheck().run()
    assert "Nenhum alerta" in at.info[0].value


def test_user_filter_narrows_the_alerts(app):
    at, _ = app()

    at.selectbox[0].select("alice").run()

    assert at.selectbox[1].options == ["Nº 2 · média · alice · 06/01/2026 10:00"]


def test_ai_button_shows_model_summary(app):
    at, api = app(ai=True)

    at.button(key="ai").click().run()

    assert explanation(at).endswith("+ IA")
    assert not at.warning
    assert any("ai=True" in path for _, path in api.requests)


def test_ai_button_warns_when_model_is_off(app):
    at, _ = app(ai=False)

    at.button(key="ai").click().run()

    assert "make llm" in at.warning[0].value
    assert explanation(at) == "Explicação do alerta 2"


def test_run_button_posts_and_reports(app):
    at, api = app()

    at.sidebar.button(key="run").click().run()

    assert ("POST", "/run") in api.requests
    assert at.sidebar.success[0].value == "2 alertas em 9 logs"


def test_run_button_shows_api_error_detail(app):
    at, _ = app(run_error="linha 3: campo ausente")

    at.sidebar.button(key="run").click().run()

    assert at.sidebar.error[0].value == "linha 3: campo ausente"


def test_detector_filter_narrows_the_alerts(app):
    at, _ = app()

    at.checkbox(key="det-iforest").uncheck().run()

    assert at.selectbox[1].options == ["Nº 1 · alta · diego · 07/01/2026 17:00"]


def test_run_button_reports_when_api_does_not_answer(app):
    at, _ = app(fail={"/run": URLError("tempo esgotado")})

    at.sidebar.button(key="run").click().run()

    assert at.sidebar.error[0].value == "A API não respondeu"
    assert not at.exception


def test_run_button_falls_back_to_status_when_error_has_no_detail(app):
    error = HTTPError("http://api:8080/run", 500, "Internal Server Error", {}, io.BytesIO(b"oops"))
    at, _ = app(fail={"/run": error})

    at.sidebar.button(key="run").click().run()

    assert at.sidebar.error[0].value == "HTTP Error 500: Internal Server Error"
    assert not at.exception


def test_ai_button_keeps_template_when_api_times_out(app):
    at, _ = app(fail={"/alerts/2/explanation?ai=True": TimeoutError("timed out")})

    at.button(key="ai").click().run()

    assert at.error[0].value == "A API não respondeu a tempo"
    assert "make llm" in at.warning[0].value
    assert explanation(at) == "Explicação do alerta 2"
    assert not at.exception


def test_long_alert_list_says_only_the_first_rows_are_shown(app):
    many = [
        {**ALERTS[0], "id": i, "timestamp": f"2026-01-07T17:{i // 60:02d}:{i % 60:02d}+00:00"}
        for i in range(1, 202)
    ]
    at, _ = app(alerts=many)

    assert any("Mostrando os 200 primeiros" in c.value for c in at.caption)
    assert not at.exception


def test_short_alert_list_has_no_truncation_notice(app):
    at, _ = app()

    assert not any("Mostrando os" in c.value for c in at.caption)


def test_logs_without_alerts_show_a_message_instead_of_crashing(app):
    at, _ = app(
        alerts=[],
        metrics={
            **METRICS,
            "alerts": 0,
            "alerts_by_severity": {},
            "alerts_by_detector": {},
            "alerts_by_user": {},
        },
    )

    assert not at.exception
    assert any("Nenhum alerta detectado" in i.value for i in at.info)
    assert at.metric[1].value == "0"


def test_alert_timestamps_with_and_without_microseconds(app):
    alerts = [{**ALERTS[0], "timestamp": "2026-01-07T17:00:00.5+00:00"}, ALERTS[1]]

    at, _ = app(alerts=alerts)

    assert not at.exception
    assert "Nº 1 · alta · diego · 07/01/2026 17:00" in at.selectbox[1].options


def test_run_button_warns_about_skipped_lines(app):
    summary = {
        "logs": 9,
        "alertas_brutos": 3,
        "alertas": 2,
        "linhas_ignoradas": 2,
        "avisos": ["linha 4: campo ausente: 'user'"],
    }
    at, _ = app(run_summary=summary)

    at.sidebar.button(key="run").click().run()

    assert at.sidebar.success[0].value == "2 alertas em 9 logs"
    assert "2 linhas inválidas" in at.sidebar.warning[0].value
    assert "linha 4" in at.sidebar.warning[0].value


def test_expander_lists_the_logs_around_the_alert(app):
    at, api = app()

    [table] = at.expander[0].children.values()

    assert ("GET", "/alerts/2/logs?limit=200") in api.requests
    assert "<caption" in table.proto.body and "Logs de alice" in table.proto.body
    assert table.proto.body.count("<tr>") == len(LOGS) + 1
    assert "07/01/2026 09:00:00" in table.proto.body


def test_expander_says_when_there_are_no_logs(app):
    at, _ = app(alert_logs=[])

    assert at.expander[0].info[0].value == "Nenhum log desse usuário no período."


def test_ai_button_asks_for_a_new_summary_when_one_is_saved(app):
    at, api = app(ai=True, cached=True)

    assert explanation(at).endswith("+ IA")
    assert at.button(key="ai").label.startswith("Gerar de novo o resumo da IA")
    at.button(key="ai").click().run()

    assert any("ai=True" in path and "refresh=True" in path for _, path in api.requests)


def test_ai_button_does_not_refresh_without_a_saved_summary(app):
    at, api = app(ai=True)

    assert at.button(key="ai").label.startswith("Pedir resumo da IA")
    at.button(key="ai").click().run()

    assert not any("refresh" in path for _, path in api.requests)
