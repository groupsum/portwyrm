from __future__ import annotations

import io
import urllib.request

import pytest

from portwyrm.cli.client import request
from portwyrm.cli.commands import remote
from portwyrm.cli.parser import build_parser


@pytest.mark.parametrize(
    ("token_args", "env_token", "expected"),
    [
        (["--token", "cli-token"], "env-token", "Bearer cli-token"),
        ([], "env-token", "Bearer env-token"),
        ([], None, None),
    ],
)
def test_request_uses_cli_token_before_environment(
    monkeypatch: pytest.MonkeyPatch,
    token_args: list[str],
    env_token: str | None,
    expected: str | None,
) -> None:
    if env_token is None:
        monkeypatch.delenv("PORTWYRM_TOKEN", raising=False)
    else:
        monkeypatch.setenv("PORTWYRM_TOKEN", env_token)

    def fake_urlopen(outgoing: urllib.request.Request, *, timeout: float) -> io.BytesIO:
        assert outgoing.get_header("Authorization") == expected
        return io.BytesIO(b'{"ok": true}')

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    args = build_parser().parse_args(["schema", "--url", "http://example.test", *token_args])

    assert request(args, "GET", "/api/schema") == {"ok": True}


@pytest.mark.parametrize(
    ("flags", "dry_run", "replace"),
    [
        ([], "true", "false"),
        (["--apply"], "false", "false"),
        (["--replace"], "true", "true"),
        (["--apply", "--replace"], "false", "true"),
    ],
)
def test_npm_import_sends_preview_and_replace_flags(
    monkeypatch: pytest.MonkeyPatch,
    flags: list[str],
    dry_run: str,
    replace: str,
) -> None:
    args = build_parser().parse_args(["npm-import", "--data", "{}", *flags])
    calls = []

    def fake_request(namespace, method, path, payload):
        calls.append((namespace, method, path, payload))
        return {"ok": True}

    monkeypatch.setattr(remote, "request", fake_request)

    assert remote.run_remote(args) == {"ok": True}
    assert calls == [
        (
            args,
            "POST",
            f"/api/v2/migration/npm/import?dry_run={dry_run}&replace={replace}",
            {"source": {}},
        )
    ]
