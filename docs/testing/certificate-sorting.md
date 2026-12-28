# UI-02 certificate table sorting

The desktop certificate inventory uses native buttons for Name, Authority,
Status, and Expires. Tab reaches them in column order. The focused button
has an inset focus ring, and the active column header exposes the direction
with `aria-sort`. Its arrow also shows the direction.

The [authenticated operator browser test](../../frontend/tests/accessibility.spec.mjs)
starts with ten synthetic certificate profiles. It checks Name ascending by
default, Enter for descending, and Space to restore ascending. It tabs to and
activates the other three headers, checking that each becomes the only sorted
header. Mouse clicks still toggle the Name sort and reorder the rows.

With the regression added to `92fca6d`, the first Tab assertion failed because
Name had no button. After the change, the test passed in Chrome 159 on macOS.
Run `npm run build` followed by
`npm run test:a11y -- --grep "login and authenticated"` in `frontend/`.
