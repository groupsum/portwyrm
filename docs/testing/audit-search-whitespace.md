# UI-01 audit search whitespace

The audit log ignores whitespace at the start and end of a search. Matching
remains case-insensitive and preserves spaces inside the query. A search that
contains only whitespace leaves the actor and outcome filters in effect.

The authenticated browser test supplies four audit records with different
actors, outcomes, and resource names. With the actor and outcome selected, it
checks these visible results.

| Query | Visible resources |
| --- | --- |
| `proxy host` or `  pRoXy host  ` | `Proxy Host Added` |
| `proxy  host` | `Proxy  Host Updated` |
| Two spaces | `Proxy Host Added` and `Proxy  Host Updated` |

Run `npm run test:a11y` from `frontend` to repeat the check with Playwright.
