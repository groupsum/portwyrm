from __future__ import annotations

from unittest.mock import Mock

import pytest

from portwyrm.__main__ import main
from portwyrm.cli.commands import server


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_top_level_help_lists_operator_commands(
    capsys: pytest.CaptureFixture[str], flag: str
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([flag])

    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    assert "Portwyrm operator CLI" in output
    assert "run the API and UIX server" in output
    assert "show API, setup, and readiness status" in output
    assert "list a control-plane resource" in output
    assert "--port" not in output


@pytest.mark.parametrize("arguments", [["serve", "--help"], ["--host", "127.0.0.1", "--help"]])
def test_server_help_lists_server_options(
    capsys: pytest.CaptureFixture[str], arguments: list[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(arguments)

    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    assert "usage: portwyrm serve" in output
    assert "--host" in output
    assert "--port" in output
    assert "--reload" in output


def test_leading_server_options_still_dispatch_to_serve(monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock()
    monkeypatch.setattr(server.uvicorn, "run", run)

    main(["--host", "127.0.0.1", "--port", "8181", "--reload"])

    run.assert_called_once_with(
        "portwyrm.api:create_app",
        factory=True,
        host="127.0.0.1",
        port=8181,
        reload=True,
    )
