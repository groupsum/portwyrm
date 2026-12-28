# Keyboard operation in multi-select controls

The combobox identifies an active option only while its list is open and
the option is rendered. Escape closes the list and leaves focus on the
combobox. Reopening restores an active option when one is available. A search
with no matches has no active option.

The [browser regression](../../frontend/tests/accessibility.spec.mjs) exercises
the Authorized identities combobox in the Access Lists editor. It checks the
option's DOM ID on opening and reopening, then checks that the reference is
absent after Escape and after a search with no matches. It also verifies that
Enter still selects an available option.

To reproduce the check, run `npm run build` and
`npm run test:a11y -- --grep "login and authenticated"` from `frontend/`.
