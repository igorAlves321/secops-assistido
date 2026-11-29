import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


@pytest.fixture(autouse=True)
def ollama_off(monkeypatch):
    """Nenhum teste fala com um Ollama de verdade; quem precisa sobe um falso (test_llm.py)."""
    monkeypatch.setenv("OLLAMA_URL", "")


@pytest.fixture
def fake_ollama(monkeypatch):
    """Ollama falso: responde com `server.reply` (ou dorme `server.delay` s) e guarda o pedido."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            server.requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            time.sleep(server.delay)
            data = (
                server.reply
                if isinstance(server.reply, bytes)
                else json.dumps(server.reply).encode()
            )
            self.send_response(200)
            self.end_headers()
            try:
                self.wfile.write(data)
            except OSError:  # o cliente desistiu por timeout
                pass

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.requests, server.delay, server.reply = [], 0, {"response": " Parece força bruta. "}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OLLAMA_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("OLLAMA_MODEL", "modelo-teste")
    yield server
    server.shutdown()
