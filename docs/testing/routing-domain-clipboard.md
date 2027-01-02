# Routing domain clipboard feedback

The Hosts table offers a copy button for each source domain and one for all
domains in the row. Each action shows the copied indicator after the clipboard
write succeeds. If access is denied or unavailable, the action displays a
message explaining how to copy the domain manually.

The [browser regression](../../frontend/tests/accessibility.spec.mjs) exercises
both buttons with rejected, unavailable, and pending writes. It checks that
failures show the error without a copied indicator, and that a delayed success
copies the expected text before the indicator appears.

Run `npm run build` and `npm run test:a11y -- --grep "login and authenticated"`
from `frontend/` to repeat the check.
