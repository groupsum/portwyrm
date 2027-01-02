# Contributing to Portwyrm

Describe the affected CLI command, API operation or UI screen. Reproduce the
problem in an isolated test environment. Remove tokens, private keys, hostnames
and customer data from examples. Keep migration tests in preview mode unless
you are explicitly testing a write against disposable resources.

## Set up and test

Use uv from the repository root. For a first CLI change, try the focused test.

```sh
uv sync --dev --locked
uv run pytest tests/runtime/test_operator_cli_errors.py
```

Before running the UI, full test suite or `uv build`, use Node.js 22 in `frontend/`.

```sh
npm ci
npm run build
npx playwright install --with-deps chromium
npm run test:a11y
```

Commit frontend source, public assets and lockfile changes. Leave the generated
`src/portwyrm/uix/static/` directory ignored. CI builds it from scratch and
checks the wheel and sdist. Run the remaining checks from the root.

```sh
uv run ruff check .
uv run ruff format --check .
uv run pytest
uv run ssot-registry validate . --write-report
```

## Compatibility and ownership

Keep Nginx Proxy Manager compatibility behavior in `portwyrm.api.compat`.
Preserve `meta.managed_by`, `meta.owner` and `meta.resource_id`. Never mutate or
prune foreign-owned resources. Adoption and pruning must be explicit and scoped
to the owner.

When observable behavior changes, update the p100 matrix, compatibility
profiles, tests and evidence. Use `uv run ssot-registry` to update registry
records. Link acceptance tests and evidence for any parity claim.

## Shared contribution workflow

See the [Groupsum contribution guide](https://github.com/groupsum/.github/blob/master/CONTRIBUTING.md)
for finding a task and opening a pull request. Follow the local instructions
above for this repository. The discovery question is optional.
