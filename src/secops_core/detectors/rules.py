import ipaddress
from collections import defaultdict
from collections.abc import Callable
from datetime import timedelta

from secops_core.alert import Alert
from secops_core.grouping import consecutive_groups
from secops_core.parser import LogEvent

SENSITIVE_RULES = {
    "adulteracao_log": ("StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"),
    "escalada_privilegio": (
        "AttachUserPolicy",
        "PutUserPolicy",
        "AttachRolePolicy",
        "PutRolePolicy",
        "CreateAccessKey",
        "AddUserToGroup",
        "UpdateAssumeRolePolicy",
    ),
    "s3_publico": (
        "PutBucketAcl",
        "PutBucketPolicy",
        "PutBucketPublicAccessBlock",
        "DeletePublicAccessBlock",
    ),
}
RULE_OF_ACTION = {action: rule for rule, actions in SENSITIVE_RULES.items() for action in actions}
ROOT_USER = "root"
MIN_FAILED_LOGINS_IN_SEQUENCE = 5
MAX_PAUSE_BETWEEN_FAILURES = timedelta(minutes=5)


def _sensitive_actions(events: list[LogEvent]) -> list[Alert]:
    return [
        Alert(
            "rules",
            "high",
            e.user,
            e.timestamp,
            f"Ação sensível {e.action} por {e.user}",
            rule=RULE_OF_ACTION[e.action],
        )
        for e in events
        if e.action in RULE_OF_ACTION
    ]


def _root_activity(events: list[LogEvent]) -> list[Alert]:
    return [
        Alert(
            "rules",
            "high",
            e.user,
            e.timestamp,
            f"Atividade do usuário root: {e.action} de {e.source_ip}",
            rule="atividade_root",
        )
        for e in events
        if e.user == ROOT_USER
    ]


def _failed_logins(events: list[LogEvent]) -> list[Alert]:
    failures_by_user = defaultdict(list)
    for e in events:
        if e.action == "ConsoleLogin" and not e.success:
            failures_by_user[e.user].append(e)

    alerts = []
    for user, failures in failures_by_user.items():
        sequences = consecutive_groups(failures, MAX_PAUSE_BETWEEN_FAILURES, lambda e: e.timestamp)
        for sequence in sequences:
            if len(sequence) >= MIN_FAILED_LOGINS_IN_SEQUENCE:
                alerts.append(_failed_login_alert(user, sequence))
    return alerts


def _failed_login_alert(user: str, sequence: list[LogEvent]) -> Alert:
    ips = ", ".join(sorted({e.source_ip for e in sequence}))
    return Alert(
        "rules",
        "high",
        user,
        sequence[0].timestamp,
        f"{len(sequence)} logins falhos seguidos de {user} (IP {ips})",
        score=float(len(sequence)),
        rule="login_falho",
    )


def _external_ips(events: list[LogEvent]) -> list[Alert]:
    return [
        Alert(
            "rules",
            "medium",
            e.user,
            e.timestamp,
            f"{e.action} com sucesso de IP externo {e.source_ip}",
            rule="ip_externo",
        )
        for e in events
        if e.success and ipaddress.ip_address(e.source_ip).is_global
    ]


RULES: list[Callable[[list[LogEvent]], list[Alert]]] = [
    _sensitive_actions,
    _root_activity,
    _failed_logins,
    _external_ips,
]


def detect(events: list[LogEvent]) -> list[Alert]:
    alerts = [alert for rule in RULES for alert in rule(events)]
    return sorted(alerts, key=lambda alert: (alert.timestamp, alert.user))
