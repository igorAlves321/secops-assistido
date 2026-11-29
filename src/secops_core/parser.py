import ipaddress
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


class LogParseError(ValueError):
    """Linha de log inválida; a mensagem diz qual linha e por quê."""


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime  # sempre com fuso (UTC se a origem vier sem)
    user: str
    source_ip: str
    action: str
    success: bool
    is_anomaly: bool = False  # gabarito do gerador; logs reais não têm


TYPES = {"timestamp": str, "user": str, "source_ip": str, "action": str, "success": bool}


def parse_event(raw: dict) -> LogEvent:
    """Valida o tipo de cada campo: nada de converter null em "none" ou "false" em True."""
    try:
        fields = {name: raw[name] for name in TYPES}
    except (KeyError, TypeError) as exc:
        raise LogParseError(f"campo ausente: {exc!r}") from exc
    fields["is_anomaly"] = raw.get("is_anomaly", False)
    for name, kind in {**TYPES, "is_anomaly": bool}.items():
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


def parse_lines(lines) -> list[LogEvent]:
    events = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            events.append(parse_event(json.loads(line)))
        except (json.JSONDecodeError, LogParseError) as exc:
            raise LogParseError(f"linha {number}: {exc}") from exc
    return events


def load_jsonl(path: str | Path) -> list[LogEvent]:
    with Path(path).open(encoding="utf-8") as file:
        return parse_lines(file)
