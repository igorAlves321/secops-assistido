import io

from secops_core import api_client


def test_call_ignores_trailing_slash_in_api_url(monkeypatch):
    opened = []

    def fake_urlopen(request, timeout):
        opened.append(request.full_url)
        return io.BytesIO(b'{"status": "ok"}')

    monkeypatch.setenv("SECOPS_API_URL", "http://api:8080/")
    monkeypatch.setattr(api_client.urllib.request, "urlopen", fake_urlopen)

    assert api_client.call("/health") == {"status": "ok"}
    assert opened == ["http://api:8080/health"]
