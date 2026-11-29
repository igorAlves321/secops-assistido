import ipaddress
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger(__name__)


class LogParseError(ValueError):
    pass


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    user: str
    source_ip: str
    action: str
    success: bool
    is_anomaly: bool = False


EXPECTED_TYPES = {"timestamp": str, "user": str, "source_ip": str, "action": str, "success": bool}


def parse_event(raw: dict) -> LogEvent:
    try:
        fields = {name: raw[name] for name in EXPECTED_TYPES}
    except (KeyError, TypeError) as exc:
        raise LogParseError(f"campo ausente: {exc!r}") from exc
    fields["is_anomaly"] = raw.get("is_anomaly", False)
    for name, kind in {**EXPECTED_TYPES, "is_anomaly": bool}.items():
        if not isinstance(fields[name], kind):
            raise LogParseError(f"{name} deve ser {kind.__name__}, veio {fields[name]!r}")
    try:
        when = datetime.fromisoformat(fields["timestamp"])
        ip = str(ipaddress.ip_address(fields["source_ip"]))
    except ValueError as exc:
        raise LogParseError(f"campo inválido: {exc}") from exc
    user, action = fields["user"].strip().lower(), fields["action"].strip()
    if not user or not action:
        raise LogParseError("user e action não podem ser vazios")
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return LogEvent(when, user, ip, action, fields["success"], fields["is_anomaly"])


def parse_lines(lines, skipped: list[str] | None = None) -> list[LogEvent]:
    events, invalid_lines = [], []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            events.append(parse_event(json.loads(line)))
        except (json.JSONDecodeError, LogParseError) as exc:
            invalid_lines.append(f"linha {number}: {exc}")
            log.warning("ignorada a %s", invalid_lines[-1])

    if invalid_lines and not events:
        raise LogParseError(f"nenhuma linha válida; {invalid_lines[0]}")
    if skipped is not None:
        skipped.extend(invalid_lines)
    return events


def load_jsonl(path: str | Path, skipped: list[str] | None = None) -> list[LogEvent]:
    with Path(path).open(encoding="utf-8") as file:
        return parse_lines(file, skipped)
