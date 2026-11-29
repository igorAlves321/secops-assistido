import pytest


@pytest.fixture(autouse=True)
def ollama_off(monkeypatch):
    """Nenhum teste fala com um Ollama de verdade; quem precisa sobe um falso (test_llm.py)."""
    monkeypatch.setenv("OLLAMA_URL", "")
