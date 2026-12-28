# Access token copy recovery

The one-time access token reveal stays visible if the browser has no clipboard
API or rejects a clipboard write. The error directs the operator to select and
copy the token manually. The notification contains no token value or clipboard
exception text. A successful copy is confirmed after the write completes.

The [authenticated operator browser test](../../frontend/tests/accessibility.spec.mjs)
issues a dummy token through a stubbed API response. It exercises a missing
clipboard API, a rejection that includes the supplied value in the exception,
and a successful write held pending until the test releases it. Both failure
cases check that the token remains visible and no success is shown. The test
also checks for uncaught browser errors.

Both failure cases raised browser errors and showed no manual copy guidance on
`92fca6d`. All three copy scenarios passed after the fix in Chrome 159 on macOS.
Run `npm run build` and
`npm run test:a11y -- --grep "login and authenticated"` in `frontend/`.
