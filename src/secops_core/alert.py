from dataclasses import dataclass
from datetime import datetime

SEVERITY_LABELS = {"high": "alta", "medium": "média", "low": "baixa"}


@dataclass(frozen=True)
class Alert:
    detector: str
    severity: str
    user: str
    timestamp: datetime
    description: str
    score: float | None = None
    explanation: str | None = None
    rule: str | None = None
    id: int | None = None
