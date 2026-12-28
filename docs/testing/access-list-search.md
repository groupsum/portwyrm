# Access list search

The Access Lists screen matches assigned identities by username or display
name without regard to case. List names, owners, and subnet rules also match.

The [authenticated operator test](../../frontend/tests/accessibility.spec.mjs)
opens the Access Lists screen with two lists assigned to different identities.
It verifies that an uppercase search for an assigned username whose display name
is different shows only the expected list. It also checks the other supported
search fields.

Run `npm run build` and then
`npm run test:a11y -- --grep "login and authenticated"` from `frontend/`.
