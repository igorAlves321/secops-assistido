"""Cliente HTTP do Ollama: só sabe mandar um prompt e devolver a resposta (ou None)."""

import json
import os
from urllib.request import Request, urlopen

MAX_TOKENS = 150  # a CPU gera ~5 tokens/s; limita a espera
DEFAULT_URL = "http://localhost:11434"  # Ollama instalado na própria máquina, fora do Docker
DEFAULT_MODEL = "qwen2.5:3b"


def ask(prompt: str) -> str | None:
    """Pergunta ao Ollama. Devolve None se ele estiver desligado (OLLAMA_URL vazio), não
    responder a tempo ou responder algo inútil: quem chama cai no template."""
    url = os.environ.get("OLLAMA_URL", DEFAULT_URL)
    model = os.environ.get("OLLAMA_MODEL", DEFAULT_MODEL)
    if not url or not model:
        return None
    body = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            "keep_alive": "30m",  # evita recarregar o modelo (~30 s) a cada pedido
            "options": {"num_predict": MAX_TOKENS, "temperature": 0.2},
        }
    ).encode()
    request = Request(f"{url}/api/generate", body, {"Content-Type": "application/json"})
    try:
        with urlopen(request, timeout=float(os.environ.get("OLLAMA_TIMEOUT", "120"))) as response:
            answer = json.load(response)["response"].strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):  # rede, JSON ou formato
        return None
    return answer or None
