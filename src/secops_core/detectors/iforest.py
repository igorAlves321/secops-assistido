import math
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from datetime import timedelta

import numpy as np
from sklearn.ensemble import IsolationForest

from secops_core.alert import Alert
from secops_core.grouping import consecutive_groups
from secops_core.parser import LogEvent

ANOMALY_FRACTION = 0.03
MAX_PAUSE_BETWEEN_EVENTS = timedelta(minutes=5)
MIN_EVENTS = 50
OUTLIER = -1


def _usual_ip(events: list[LogEvent], user: str) -> str:
    user_events = [e for e in events if e.user == user]
    successful = [e for e in user_events if e.success] or user_events
    return Counter(e.source_ip for e in successful).most_common(1)[0][0]


def _is_night(hour: int) -> bool:
    return hour < 6 or hour >= 22


def _rarity(action_count: int, total: int) -> float:
    return -math.log(action_count / total)


def _features(events: list[LogEvent]) -> np.ndarray:
    action_count = Counter(e.action for e in events)
    usual_ip = {user: _usual_ip(events, user) for user in {e.user for e in events}}

    history = defaultdict(list)
    for e in sorted(events, key=lambda e: e.timestamp):
        history[e.user].append(e)
    times = {user: [e.timestamp.timestamp() for e in rows] for user, rows in history.items()}
    failures_so_far = {
        user: np.cumsum([not e.success for e in rows]) for user, rows in history.items()
    }

    rows = []
    for e in events:
        now = e.timestamp.timestamp()
        user_times = times[e.user]
        user_failures = failures_so_far[e.user]

        up_to_now = bisect_right(user_times, now)
        one_minute_ago = bisect_left(user_times, now - 60)
        five_minutes_ago = bisect_left(user_times, now - 300)
        failures_before_window = user_failures[five_minutes_ago - 1] if five_minutes_ago else 0

        rows.append(
            [
                e.timestamp.hour,
                _is_night(e.timestamp.hour),
                not e.success,
                e.source_ip != usual_ip[e.user],
                _rarity(action_count[e.action], len(events)),
                up_to_now - one_minute_ago,
                user_failures[up_to_now - 1] - failures_before_window,
            ]
        )
    return np.array(rows, dtype=float)


def detect(events: list[LogEvent]) -> list[Alert]:
    if len(events) < MIN_EVENTS:
        return []
    features = _features(events)
    model = IsolationForest(contamination=ANOMALY_FRACTION, random_state=42).fit(features)
    predictions = model.predict(features)
    anomaly_scores = -model.score_samples(features)

    suspicious_by_user = defaultdict(list)
    for event, prediction, score in zip(events, predictions, anomaly_scores, strict=True):
        if prediction == OUTLIER:
            suspicious_by_user[event.user].append((event, score))

    alerts = []
    for user, suspicious in suspicious_by_user.items():
        groups = consecutive_groups(
            suspicious, MAX_PAUSE_BETWEEN_EVENTS, lambda row: row[0].timestamp
        )
        alerts.extend(_alert(user, group) for group in groups)
    return sorted(alerts, key=lambda alert: (alert.timestamp, alert.user))


def _alert(user: str, group: list[tuple[LogEvent, float]]) -> Alert:
    first_event = group[0][0]
    actions = ", ".join(sorted({event.action for event, _ in group}))
    return Alert(
        "iforest",
        "medium",
        user,
        first_event.timestamp,
        f"{len(group)} evento(s) atípico(s) de {user}: {actions}",
        score=round(max(score for _, score in group), 3),
        rule="atipico",
    )
