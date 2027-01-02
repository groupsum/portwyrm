# Operator UI distribution

ADR-1008 and SPEC-1017 separate building from installing Portwyrm. Git tracks
React source, public files and the npm lockfile. CI and release builders run
`npm ci` and `npm run build` under `frontend/`. Vite replaces the ignored
`src/portwyrm/uix/static/` tree. The Python release tests and packages the
same UI artifact. Recovery of historical tags retains their bundled UI.

From a clean checkout with Node.js 22 and uv, run the following checks.

```sh
uv sync --locked --dev
npm --prefix frontend ci
npm --prefix frontend run build
uv build
uv run python scripts/check_ui_distribution.py dist
uv run pytest tests/runtime/test_ui_distribution.py tests/runtime/test_ui_assets.py
```

The checker compares every generated file with both distributions. The release
job also checks files installed from the wheel outside the source import path.
The regression tests reject missing JavaScript and CSS. The UI tests request
the HTML, scripts, styles and icons from the application.

Docker builds its own wheel from the same source and lockfile in isolated stages.
The protocol test checks the running image for Node and npm and requests the UI
and its linked bundles.

```sh
docker build -t portwyrm:ui-test .
PORTWYRM_RUN_DOCKER_TESTS=1 PORTWYRM_TEST_IMAGE=portwyrm:ui-test uv run pytest tests/integration/test_s1_container_protocols.py
```

Local verification on 2027-01-01 matched the generated files in the wheel and
sdist. In a disposable runtime container without Node or npm, reinstalling each
distribution with existing dependencies preserved every asset byte for byte.
The default suite passed 318 tests with eight skips. Separate runs passed both
PostgreSQL restart tests and all five Docker protocol tests. Docker exhausted
its automatic address pools, so the rerun supplied a temporary subnet to the
test networks. The hybrid TLS test still requires a compatible Nginx and OpenSSL.
