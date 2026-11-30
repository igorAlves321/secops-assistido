import io

import pytest

from secops_core import ollama


def test_ask_returns_stripped_answer(fake_ollama):
    assert ollama.ask("oi") == "Parece força bruta."
    assert fake_ollama.requests[0]["model"] == "modelo-teste"
    assert fake_ollama.requests[0]["stream"] is False


def test_ask_ignores_trailing_slash_in_url(monkeypatch):
    opened = []

    def fake_urlopen(request, timeout):
        opened.append(request.full_url)
        return io.BytesIO(b'{"response": "ok"}')

    monkeypatch.setenv("OLLAMA_URL", "http://ollama:11434/")
    monkeypatch.setattr(ollama, "urlopen", fake_urlopen)

    assert ollama.ask("oi") == "ok"
    assert opened == ["http://ollama:11434/api/generate"]


@pytest.mark.parametrize("timeout", ["", "dois minutos"])
def test_ask_with_invalid_timeout_uses_the_default(fake_ollama, monkeypatch, timeout):
    monkeypatch.setenv("OLLAMA_TIMEOUT", timeout)

    assert ollama.ask("oi") == "Parece força bruta."


def test_ask_with_empty_url_is_off(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "")

    assert ollama.ask("oi") is None


def test_ask_defaults_to_local_ollama(fake_ollama, monkeypatch):
    monkeypatch.delenv("OLLAMA_URL")
    monkeypatch.delenv("OLLAMA_MODEL")
    monkeypatch.setattr(ollama, "DEFAULT_URL", f"http://127.0.0.1:{fake_ollama.server_port}")

    assert ollama.ask("oi") == "Parece força bruta."
    assert fake_ollama.requests[0]["model"] == "qwen2.5:3b"


def test_ask_unreachable_returns_none(monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("OLLAMA_MODEL", "m")

    assert ollama.ask("oi") is None


def test_ask_timeout_returns_none(fake_ollama, monkeypatch):
    fake_ollama.delay = 1
    monkeypatch.setenv("OLLAMA_TIMEOUT", "0.2")

    assert ollama.ask("oi") is None


@pytest.mark.parametrize("reply", [b"isso nao e json", {"outro": 1}, {"response": "  "}, [1, 2]])
def test_ask_bad_reply_returns_none(fake_ollama, reply):
    fake_ollama.reply = reply

    assert ollama.ask("oi") is None
