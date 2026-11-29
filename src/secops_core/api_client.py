"""Cliente da API para o dashboard: monta a URL, chama e devolve o JSON."""

import json
import os
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlencode


def call(path: str, method: str = "GET", timeout: float = 10, **params):
    """Chama a API. Parâmetros vazios ou falsos ficam fora da URL."""
    base = os.environ.get("SECOPS_API_URL", "http://localhost:8080")
    query = urlencode({k: v for k, v in params.items() if v})
    request = urllib.request.Request(f"{base}{path}{'?' + query if query else ''}", method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def error_detail(exc: HTTPError) -> str:
    """Mensagem que a API mandou no erro, ou o status HTTP se ela não mandou nenhuma."""
    try:
        return json.load(exc)["detail"]
    except (ValueError, KeyError, TypeError):
        return str(exc)
