# Routing host pagination

When no routing hosts match the search, the table footer reads `0 hosts`.
Both pagination arrows are disabled, and there are no numbered pages.
Clearing the search returns the table to the first page and restores
navigation according to the number of matching hosts.

The [browser regression](../../frontend/tests/accessibility.spec.mjs) loads
eleven routing hosts, navigates to the second page, and searches for an
unmatched domain. It verifies the empty footer, then clears the search and
checks that the first-page range and second-page navigation work again.

Run `npm run build` and `npm run test:a11y -- --grep "login and authenticated"`
from `frontend/` to repeat the check.
