import os
import sqlite3
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query

from secops_core import db, llm, pipeline
from secops_core.alert import Alert
from secops_core.explain import explain
from secops_core.parser import LogEvent, LogParseError, load_jsonl

app = FastAPI(title="SecOps Assistido")

Limit = Annotated[int, Query(ge=1, le=5000)]
Offset = Annotated[int, Query(ge=0, description="itens a pular, para paginar")]


def get_conn() -> Iterator[sqlite3.Connection]:
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


Conn = Annotated[sqlite3.Connection, Depends(get_conn)]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/logs")
def logs(
    conn: Conn,
    user: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
    action: str | None = None,
    limit: Limit = 1000,
    offset: Offset = 0,
) -> list[LogEvent]:
    return db.get_logs(conn, user.lower() if user else None, start, end, limit, action, offset)


@app.get("/alerts")
def alerts(
    conn: Conn,
    severity: Literal["low", "medium", "high"] | None = None,
    detector: Literal["rules", "zscore", "iforest"] | None = None,
    user: str | None = None,
    rule: str | None = None,
    limit: Limit = 1000,
    offset: Offset = 0,
) -> list[Alert]:
    return db.get_alerts(
        conn, severity, detector, limit, user.lower() if user else None, rule, offset
    )


def _alert_or_404(conn: sqlite3.Connection, alert_id: int) -> Alert:
    alert = db.get_alert(conn, alert_id)
    if alert is None:
        raise HTTPException(404, f"alerta {alert_id} não existe")
    return alert


@app.get("/alerts/{alert_id}")
def alert(alert_id: int, conn: Conn) -> Alert:
    return _alert_or_404(conn, alert_id)


@app.get("/alerts/{alert_id}/explanation")
def explanation(alert_id: int, conn: Conn, ai: bool = False, refresh: bool = False) -> dict:
    """Explicação do alerta. O template responde na hora (com o resumo do modelo, se já houver
    um guardado); `ai=true` pede o resumo do modelo local, que leva de 20 a 90 s e cai no
    template se o Ollama não responder; `refresh=true` pede um resumo novo. `ai` na resposta
    diz se o texto traz o resumo do modelo."""
    found = _alert_or_404(conn, alert_id)
    text = llm.enhance(conn, alert_id, refresh=refresh) if ai else found.explanation
    text = text or explain(found)
    return {"id": alert_id, "explanation": text, "ai": llm.MARKER in text}


@app.get("/alerts/{alert_id}/logs")
def alert_logs(alert_id: int, conn: Conn, limit: Limit = 500) -> list[LogEvent]:
    """Logs do usuário em volta do alerta: os mesmos que o modelo local lê."""
    found = _alert_or_404(conn, alert_id)
    return db.get_logs(conn, found.user, *llm.context_window(found), limit)


@app.get("/metrics")
def metrics(conn: Conn) -> dict:
    return db.metrics(conn)


@app.post("/run")
def run(conn: Conn) -> dict:
    """Lê data/logs_simulados.jsonl, roda os detectores e substitui os alertas. Linhas
    inválidas são puladas e contadas em `linhas_ignoradas`, com as primeiras em `avisos`."""
    path = Path(os.environ.get("SECOPS_DATA_DIR", "data")) / "logs_simulados.jsonl"
    if not path.exists():
        raise HTTPException(404, f"{path} não existe; rode `make generate`")
    skipped = []
    try:
        events = load_jsonl(path, skipped)
    except LogParseError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {**pipeline.run(conn, events), **pipeline.skipped_summary(skipped)}
