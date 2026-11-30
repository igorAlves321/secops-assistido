from collections import defaultdict
from dataclasses import replace
from datetime import datetime, timedelta

from secops_core.alert import Alert

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
DETECTOR_PRIORITY = {"rules": 2, "iforest": 1, "zscore": 0}
DEFAULT_DURATION = timedelta(minutes=5)
DURATION_BY_DETECTOR = {"zscore": timedelta(hours=1)}


def alert_end(alert: Alert) -> datetime:
    return alert.timestamp + DURATION_BY_DETECTOR.get(alert.detector, DEFAULT_DURATION)


def merge(alerts: list[Alert]) -> list[Alert]:
    alerts_by_user = defaultdict(list)
    for alert in alerts:
        alerts_by_user[alert.user].append(alert)

    merged = []
    for user_alerts in alerts_by_user.values():
        for group in _overlapping_groups(user_alerts):
            merged.extend(_most_relevant(group))
    return sorted(merged, key=lambda alert: (alert.timestamp, alert.user))


def _overlapping_groups(alerts: list[Alert]) -> list[list[Alert]]:
    groups = []
    group_end = None
    for alert in sorted(alerts, key=lambda alert: alert.timestamp):
        starts_new_group = group_end is None or alert.timestamp >= group_end
        if starts_new_group:
            groups.append([])
            group_end = alert_end(alert)
        groups[-1].append(alert)
        group_end = max(group_end, alert_end(alert))
    return groups


def _relevance(alert: Alert) -> tuple[int, int, float]:
    return SEVERITY_RANK[alert.severity], DETECTOR_PRIORITY[alert.detector], alert.score or 0


def _finding(alert: Alert) -> tuple[str, str] | None:
    if alert.detector != "rules":
        return None
    return alert.rule, alert.description


def _most_relevant(group: list[Alert]) -> list[Alert]:
    best, *others = sorted(group, key=_relevance, reverse=True)
    kept, dropped = [best], []
    findings_kept = {_finding(best)}
    for alert in others:
        finding = _finding(alert)
        if finding and finding not in findings_kept:
            kept.append(alert)
            findings_kept.add(finding)
        else:
            dropped.append(alert)

    confirming_detectors = sorted({alert.detector for alert in dropped} - {best.detector})
    if confirming_detectors:
        also = ", ".join(confirming_detectors)
        kept[0] = replace(best, description=f"{best.description} (também: {also})")
    return kept
