from collections.abc import Callable
from datetime import datetime, timedelta


def consecutive_groups[T](
    items: list[T], max_gap: timedelta, timestamp: Callable[[T], datetime]
) -> list[list[T]]:
    groups = []
    for item in sorted(items, key=timestamp):
        continues_last_group = groups and timestamp(item) - timestamp(groups[-1][-1]) <= max_gap
        if continues_last_group:
            groups[-1].append(item)
        else:
            groups.append([item])
    return groups
