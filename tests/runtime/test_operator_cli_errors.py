from __future__ import annotations

import io
import urllib.error
import urllib.request

import pytest

from portwyrm.cli.client import request
from portwyrm.cli.parser import build_parser


@pytest.mark.parametrize(("status", "detail"), [(404, "Resource missing"), (500, "Service failed")])
def test_request_reports_http_status_and_detail(
    monkeypatch: pytest.MonkeyPatch, status: int, detail: str
) -> None:
    def fake_urlopen(outgoing: urllib.request.Request, *, timeout: float) -> io.BytesIO:
        raise urllib.error.HTTPError(
            outgoing.full_url, status, "HTTP error", None, io.BytesIO(detail.encode())
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    args = build_parser().parse_args(["schema", "--url", "http://example.test", "--token", "dummy"])

    with pytest.raises(RuntimeError) as error:
        request(args, "GET", "/api/schema")

    assert f"HTTP {status}" in str(error.value)
    assert detail in str(error.value)


def test_request_reports_url_and_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(outgoing: urllib.request.Request, *, timeout: float) -> io.BytesIO:
        raise urllib.error.URLError("Connection refused")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    url = "http://example.test:9123"
    args = build_parser().parse_args(["schema", "--url", url, "--token", "dummy"])

    with pytest.raises(RuntimeError) as error:
        request(args, "GET", "/api/schema")

    assert url in str(error.value)
    assert "Connection refused" in str(error.value)
