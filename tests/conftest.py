import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from secops_core import db


@pytest.fixture(autouse=True)
def ollama_off(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "")


@pytest.fixture
def fake_ollama(monkeypatch):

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
            except OSError:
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


@pytest.fixture
def conn():
    connection = db.connect(":memory:")
    db.create_tables(connection)
    yield connection
    connection.close()
