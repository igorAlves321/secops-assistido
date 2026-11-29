import argparse
import json
import random
from datetime import UTC, datetime, timedelta

from secops_core import config

USERS = {"alice": "10.0.1.11", "bruno": "10.0.1.12", "carla": "10.0.1.13", "diego": "10.0.1.14"}
ACTIONS = ["ConsoleLogin", "GetObject", "PutObject", "ListBuckets", "DescribeInstances"]
SENSITIVE = ["StopLogging", "DeleteTrail", "AttachUserPolicy", "PutBucketPolicy"]
ATTACKER_IP = "203.0.113.50"
ROOT_IP = "10.0.1.10"
EXTERNAL_IP = "8.8.8.8"
START = datetime(2026, 1, 5, tzinfo=UTC)
DAYS = 7
WORK_HOURS = range(9, 18)
BRUTE_FORCE_ATTEMPTS = 20
SECONDS_BETWEEN_ATTEMPTS = 6


def _event(when: datetime, user: str, ip: str, action: str, success: bool, anomaly: bool) -> dict:
    return {
        "timestamp": when.isoformat(),
        "user": user,
        "source_ip": ip,
        "action": action,
        "success": success,
        "is_anomaly": anomaly,
    }


def _random_moment_at(rng: random.Random, hour: int) -> datetime:
    day = rng.randrange(DAYS)
    second = rng.randrange(3600)
    return START + timedelta(days=day, hours=hour, seconds=second)


def _random_work_moment(rng: random.Random) -> datetime:
    day = rng.randrange(DAYS)
    hour = rng.choice(WORK_HOURS)
    second = rng.randrange(3600)
    return START + timedelta(days=day, hours=hour, seconds=second)


def _random_user(rng: random.Random) -> str:
    return rng.choice(list(USERS))


def _normal_activity(rng: random.Random, count: int) -> list[dict]:
    logs = []
    for _ in range(count):
        user = _random_user(rng)
        when = _random_work_moment(rng)
        logs.append(_event(when, user, USERS[user], rng.choice(ACTIONS), True, False))
    return logs


def _brute_force(rng: random.Random) -> list[dict]:
    day = rng.randrange(DAYS)
    hour = rng.choice(WORK_HOURS)
    start = START + timedelta(days=day, hours=hour)
    victim = _random_user(rng)
    return [
        _event(
            start + timedelta(seconds=SECONDS_BETWEEN_ATTEMPTS * attempt),
            victim,
            ATTACKER_IP,
            "ConsoleLogin",
            False,
            True,
        )
        for attempt in range(BRUTE_FORCE_ATTEMPTS)
    ]


def _sensitive_actions_at_night(rng: random.Random) -> list[dict]:
    logs = []
    for action in SENSITIVE:
        user = _random_user(rng)
        logs.append(_event(_random_moment_at(rng, hour=3), user, USERS[user], action, True, True))
    return logs


def _root_login(rng: random.Random) -> list[dict]:
    return [_event(_random_moment_at(rng, hour=2), "root", ROOT_IP, "ConsoleLogin", True, True)]


def _access_from_external_ip(rng: random.Random) -> list[dict]:
    user = _random_user(rng)
    return [_event(_random_work_moment(rng), user, EXTERNAL_IP, "GetObject", True, True)]


def generate(events: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    logs = [
        *_normal_activity(rng, events),
        *_brute_force(rng),
        *_sensitive_actions_at_night(rng),
        *_root_login(rng),
        *_access_from_external_ip(rng),
    ]
    return sorted(logs, key=lambda log: log["timestamp"])


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Gera logs simulados em JSON Lines.")
    parser.add_argument("--events", type=int, default=1000, help="eventos normais")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    out = config.logs_path()
    out.parent.mkdir(parents=True, exist_ok=True)
    logs = generate(args.events, args.seed)
    out.write_text("".join(json.dumps(log) + "\n" for log in logs), encoding="utf-8")
    print(f"{len(logs)} eventos em {out}")


if __name__ == "__main__":
    main()
