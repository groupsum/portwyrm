# Keyboard cancellation in confirmation dialogs

Escape dismisses the shared confirmation and resolves the request as a
cancellation. The pending action does not run. Focus returns to the control
that opened the confirmation when that control is still present.

The [browser regression](../../frontend/tests/accessibility.spec.mjs) enters a
draft host name and opens the discard confirmation with the keyboard. After
Escape, the confirmation is closed, the host draft is still open with its
name intact, and focus is back on the editor's Cancel button. Accepting the
confirmation on the next attempt still discards the draft. The test also
checks that the token confirmation has focus, Escape sends no rotation request,
and explicit approval sends one. Cancellation returns focus to the row’s Actions
button after the token action menu has closed.

Run `npm run build` and `npm run test:a11y -- --grep "login and authenticated"`
from `frontend/` to repeat the check.
