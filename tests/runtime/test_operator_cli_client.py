from __future__ import annotations

import io
import json
import urllib.request
from pathlib import Path

import pytest

from portwyrm.cli.client import document, request, resource_path
from portwyrm.cli.commands import remote
from portwyrm.cli.parser import build_parser


def test_document_reads_the_same_object_inline_and_from_a_file(tmp_path: Path) -> None:
    source = '{"name": "café", "options": {"enabled": true}}'
    path = tmp_path / "payload.json"
    path.write_text(source, encoding="utf-8")

    expected = {"name": "café", "options": {"enabled": True}}
    assert document(source) == expected
    assert document(str(path)) == expected


def test_document_defaults_to_an_empty_object() -> None:
    assert document(None) == {}


def test_document_reports_malformed_json() -> None:
    with pytest.raises(json.JSONDecodeError):
        document('{"name":')


@pytest.mark.parametrize("source", ["[]", '"name"', "42", "true", "null"])
def test_document_rejects_non_objects(source: str) -> None:
    with pytest.raises(ValueError, match="JSON document must be an object"):
        document(source)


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


@pytest.mark.parametrize(
    ("collection", "expected"),
    [
        ("users", "/api/users"),
        ("settings", "/api/settings"),
        ("proxy-hosts", "/api/nginx/proxy-hosts"),
        ("certificates", "/api/nginx/certificates"),
    ],
)
@pytest.mark.parametrize(("resource_id", "suffix"), [(None, ""), ("42", "/42")])
def test_resource_path_uses_collection_specific_prefix(
    collection: str, expected: str, resource_id: str | None, suffix: str
) -> None:
    assert resource_path(collection, resource_id) == expected + suffix
