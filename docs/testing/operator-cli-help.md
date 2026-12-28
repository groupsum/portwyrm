# Operator CLI help

`uv run portwyrm --help` and `uv run portwyrm -h` exit successfully and list
operator commands. `uv run portwyrm serve --help` lists the server options.

The [CLI help tests](../../tests/runtime/test_operator_cli_help.py) exercise the
console entry point. They verify command discovery and server options, and
replace the Uvicorn launcher to check that the documented `--host` and `--port`
shorthand still passes those values to the server launcher.

Both top-level flags printed server help at baseline `92fca6d`. All five
checks pass after the fix. Run
`uv run pytest tests/runtime/test_operator_cli_help.py` from the repository root.
