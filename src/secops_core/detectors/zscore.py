from collections import Counter, defaultdict
from statistics import mean, pstdev

from secops_core.alert import Alert
from secops_core.parser import LogEvent

MEDIUM_Z = 3.0
HIGH_Z = 5.0
MIN_HOURS_OF_HISTORY = 10


def detect(events: list[LogEvent]) -> list[Alert]:
    events_per_hour = defaultdict(Counter)
    for e in events:
        hour = e.timestamp.replace(minute=0, second=0, microsecond=0)
        events_per_hour[e.user][hour] += 1

    alerts = []
    for user, counts in events_per_hour.items():
        if len(counts) < MIN_HOURS_OF_HISTORY:
            continue
        avg, std = mean(counts.values()), pstdev(counts.values())
        if std == 0:
            continue
        for hour, count in sorted(counts.items()):
            z = (count - avg) / std
            if z >= MEDIUM_Z:
                alerts.append(
                    Alert(
                        "zscore",
                        "high" if z >= HIGH_Z else "medium",
                        user,
                        hour,
                        f"{count} eventos de {user} em uma hora (média {avg:.1f}, z={z:.1f})",
                        score=round(z, 2),
                        rule="volume",
                    )
                )
    return sorted(alerts, key=lambda alert: (alert.timestamp, alert.user))
