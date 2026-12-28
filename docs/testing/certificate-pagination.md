# UI-01 certificate pagination

The [hosted Chromium test](https://github.com/groupsum/portwyrm/actions/runs/52238795461)
passed on [68fee5d](https://github.com/groupsum/portwyrm/commit/68fee5db54a415584e97a68ef6e814f8a90b71ed).
The authenticated operator test uses eight rows per desktop page.

| Inventory or interaction | Expected and observed range | Navigation checked |
| --- | --- | --- |
| Empty inventory | 0 to 0 of 0 | Both arrows disabled |
| Ten certificates | 1 to 8 of 10 | Previous disabled, Next opens page two |
| Partial final page | 9 to 10 of 10 | Next disabled |
| Remove certificate 10 | 9 to 9 of 9 | Previous enabled |
| Remove certificate 09 | 1 to 8 of 8 | Both arrows disabled, rows 01 and 08 visible |
| Search with no matches | 0 to 0 of 0 | Both arrows disabled |

The test intercepts certificate reads and deletes. Each simulated deletion
triggers the application's normal refresh without a reload or filter change.
It exercises pagination without deleting real certificates or testing server
authorization. The certificate API is unchanged.

To repeat the check with the project dependencies and Chromium installed,
run `npm run test:a11y -- --grep "login and authenticated"` in `frontend`.
