---
"@carnaby/vault": patch
---

A row the store hands back in another shape than `SecretRow` promises is unreadable instead of throwing a raw
`TypeError` or being refused as another target. A `binding` that is `null`, has an unknown `kind` or `placement`, or
a field of the wrong type (a BLOB read back from a non-STRICT SQLite TEXT column): the resolver throws
`SecretUnreadableError` before it checks the target, so such a row is never audited as a denied use. A `sealed` that
is not a string: `SecretUnreadableError` when the value is opened, `not_openable` in `rekeyRows` (which goes on with
the other rows), and `isV2Sealed` returns `false`.
