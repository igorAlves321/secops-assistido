import json
import os
from urllib.request import Request, urlopen

DEFAULT_URL = "http://localhost:11434"
DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TOKENS = 150
KEEP_MODEL_LOADED_FOR = "30m"


def _timeout_seconds() -> float:
    try:
        return float(os.environ["OLLAMA_TIMEOUT"])
    except (KeyError, ValueError):
        return DEFAULT_TIMEOUT_SECONDS


def ask(prompt: str) -> str | None:
    url = os.environ.get("OLLAMA_URL", DEFAULT_URL).rstrip("/")
    model = os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL)
    timeout = _timeout_seconds()
    ollama_disabled = not url or not model
    if ollama_disabled:
        return None

    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": KEEP_MODEL_LOADED_FOR,
            "options": {"num_predict": MAX_TOKENS, "temperature": 0.2},
        }
    ).encode()
    request = Request(f"{url}/api/generate", body, {"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=timeout) as response:
            answer = json.load(response)["response"].strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return answer or None
