---
"@carnaby/vault": patch
---

A sealed value that is not a string (a BLOB read back from a non-STRICT SQLite TEXT column, a `null`) is not
openable: the resolver throws `SecretUnreadableError`, `rekeyRows` reports the row as `not_openable` and goes on, and
`isV2Sealed` returns `false`, instead of a raw `TypeError`.
