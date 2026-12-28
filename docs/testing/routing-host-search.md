# Routing host search

The Hosts search ignores leading and trailing whitespace and matches case
insensitively. A query containing only whitespace displays the same hosts as
an empty search.

The [browser regression](../../frontend/tests/accessibility.spec.mjs) creates
`health-ui.example.test` and finds it with both an exact query and an uppercase
query padded with spaces. It checks that a nonmatching query hides the row
and that whitespace alone restores it.

Run `npm run build` and `npm run test:a11y -- --grep "login and authenticated"`
from `frontend/` to repeat the check.
