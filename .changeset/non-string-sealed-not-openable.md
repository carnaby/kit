---
"@carnaby/vault": patch
---

A row the store hands back in another shape than `SecretRow` promises is unreadable instead of throwing a raw
`TypeError` or being refused as another target: a `sealed` that is not a string (a BLOB read back from a non-STRICT
SQLite TEXT column, a `null`), or a `binding` that is `null`, has an unknown `kind` or `placement`, or a field of the
wrong type. The resolver throws `SecretUnreadableError` before it checks the target, so such a row is never audited as
a denied use; `rekeyRows` reports a `sealed` that is not a string as `not_openable` and goes on; `isV2Sealed` returns
`false` for anything but a string.
