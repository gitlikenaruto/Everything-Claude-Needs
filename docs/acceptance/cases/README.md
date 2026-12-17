# Accepted cases

An accepted case is one input from the owner, written down with the field it changes, the check that proves it, and the
result he accepted, so a later change cannot quietly undo it. To file one, add `docs/acceptance/cases/<case-id>.md` with
these four lines: `Input ID`, `Affected field`, `Check command` (an action id or a command that exits 0 when the case
still holds) and `Expected result`; use public-safe wording only. Then link it from [the acceptance index](../index.md)
with one line saying when to read it. This README is not a case and the checker skips it.
