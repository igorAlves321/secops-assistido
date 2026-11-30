import json
import os
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlencode

DEFAULT_URL = "http://localhost:8080"


def call(path: str, method: str = "GET", timeout: float = 10, **params):
    url = os.environ.get("SECOPS_API_URL", DEFAULT_URL).rstrip("/") + path
    filled_params = {name: value for name, value in params.items() if value}
    if filled_params:
        url += "?" + urlencode(filled_params)
    request = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


def error_detail(exc: HTTPError) -> str:
    try:
        return json.load(exc)["detail"]
    except (ValueError, KeyError, TypeError):
        return str(exc)
