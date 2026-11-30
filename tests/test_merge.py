from datetime import UTC, datetime, timedelta

from secops_core import pipeline
from secops_core.alert import Alert
from secops_core.detectors import rules
from secops_core.generator import generate
from secops_core.merge import merge
from secops_core.parser import parse_event

T0 = datetime(2026, 1, 5, 10, 0, tzinfo=UTC)


def alert(
    detector, severity="medium", user="alice", minutes=0, description="x", rule=None, score=None
):
    when = T0 + timedelta(minutes=minutes)
    return Alert(detector, severity, user, when, description, score=score, rule=rule)


def test_overlapping_alerts_of_same_user_become_one():
    [result] = merge(
        [
            alert("zscore", minutes=-30),
            alert("rules", "high", minutes=0),
            alert("iforest", minutes=2),
        ]
    )

    assert result.detector == "rules"
    assert result.severity == "high"
    assert "iforest" in result.description and "zscore" in result.description


def test_most_severe_wins_then_most_trusted():
    [result] = merge([alert("iforest", "medium"), alert("rules", "medium")])

    assert result.detector == "rules"


def test_different_users_stay_separate():
    assert len(merge([alert("rules", user="alice"), alert("rules", user="bruno")])) == 2


def test_distant_alerts_stay_separate():
    assert len(merge([alert("rules", minutes=0), alert("rules", minutes=30)])) == 2


def test_zscore_covers_its_whole_hour():
    zs = alert("zscore", minutes=-10)

    assert len(merge([zs, alert("rules", minutes=40)])) == 1
    assert len(merge([zs, alert("rules", minutes=55)])) == 2


def test_merge_of_nothing():
    assert merge([]) == []


def test_different_rules_in_the_same_window_are_all_kept():
    result = merge(
        [
            alert("rules", "high", rule="adulteracao_log"),
            alert("rules", "high", minutes=2, rule="escalada_privilegio"),
            alert("zscore", "high", minutes=-10),
        ]
    )

    assert sorted(a.rule for a in result) == ["adulteracao_log", "escalada_privilegio"]
    assert "zscore" in result[0].description


def test_same_rule_in_the_same_window_becomes_one():
    result = merge(
        [
            alert("rules", "high", rule="adulteracao_log"),
            alert("rules", minutes=1, rule="adulteracao_log"),
        ]
    )

    assert len(result) == 1


def test_different_actions_of_the_same_rule_are_all_kept():
    result = merge(
        [
            alert("rules", "high", description="Ação sensível StopLogging", rule="adulteracao_log"),
            alert(
                "rules",
                "high",
                minutes=2,
                description="Ação sensível DeleteTrail",
                rule="adulteracao_log",
            ),
        ]
    )

    assert [a.description for a in result] == [
        "Ação sensível StopLogging",
        "Ação sensível DeleteTrail",
    ]


def test_higher_score_wins_between_equal_alerts():
    [result] = merge(
        [
            alert("iforest", "high", minutes=0, score=0.4),
            alert("iforest", "high", minutes=2, score=0.9),
        ]
    )

    assert result.score == 0.9


def test_two_failed_login_bursts_under_one_zscore_hour_are_both_kept():
    small = alert("rules", "high", minutes=5, description="5 logins", rule="login_falho", score=5)
    large = alert(
        "rules", "high", minutes=25, description="20 logins", rule="login_falho", score=20
    )

    result = merge([alert("zscore", "high", score=4.0), small, large])

    assert [a.description for a in result] == ["5 logins", "20 logins (também: zscore)"]


def test_root_doing_sensitive_action_keeps_both_rules():
    sensitive = parse_event(
        {
            "timestamp": T0.isoformat(),
            "user": "root",
            "source_ip": "10.0.1.11",
            "action": "StopLogging",
            "success": True,
        }
    )

    result = merge(rules.detect([sensitive]))

    assert sorted(a.rule for a in result) == ["adulteracao_log", "atividade_root"]


def test_no_rule_is_lost_when_zscore_bridges_the_hour():
    events = [parse_event(raw) for raw in generate(1000, seed=35)]
    raw = [a for detector in pipeline.DETECTORS for a in detector.detect(events)]

    merged = merge(raw)

    def violated(alerts):
        return {(a.user, a.rule) for a in alerts if a.detector == "rules"}

    assert violated(merged) == violated(raw)
