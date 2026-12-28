# UI-01 audit filter reset

Reset filters clears the search, actor, and outcome controls together. The
button is available when a filter control has a value other than its default.
After activation, focus returns to the search field.

The [authenticated operator test](../../frontend/tests/accessibility.spec.mjs)
substitutes four audit records with different resources, actors, and outcomes.
Combining all three controls leaves one matching record. Tab reaches Reset
filters, Enter restores all four records, and the test checks that no write
request was sent.

The test could not find Reset filters on `92fca6d`. It passed after the fix in
Chrome 159 on macOS. To repeat it, run `npm run build` followed by
`npm run test:a11y -- --grep "login and authenticated"` in `frontend/`.
