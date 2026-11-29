from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, TemplateNotFound

from secops_core.alert import SEVERITY_LABELS, Alert

_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    undefined=StrictUndefined,
    trim_blocks=True,
    keep_trailing_newline=False,
)


def explain(alert: Alert) -> str:
    try:
        template = _env.get_template(f"{alert.rule}.j2")
    except TemplateNotFound:
        template = _env.get_template("padrao.j2")
    return template.render(
        alert=alert,
        severity=SEVERITY_LABELS.get(alert.severity, alert.severity),
        quando=alert.timestamp.strftime("%d/%m/%Y %H:%M UTC"),
    ).strip()
