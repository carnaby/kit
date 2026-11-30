# @carnaby/vault

## 0.1.1

### Patch Changes

- 73bbb1d: A row the store hands back in another shape than `SecretRow` promises is unreadable instead of throwing a raw
  `TypeError` or being refused as another target. A `binding` that is `null`, has an unknown `kind` or `placement`, or
  a field of the wrong type (a BLOB read back from a non-STRICT SQLite TEXT column): the resolver throws
  `SecretUnreadableError` before it checks the target, so such a row is never audited as a denied use. A `sealed` that
  is not a string: `SecretUnreadableError` when the value is opened, `not_openable` in `rekeyRows` (which goes on with
  the other rows), and `isV2Sealed` returns `false`.
- Updated dependencies [441bbf5]
  - @carnaby/safe-fetch@0.1.1

## 0.1.0

### Minor Changes

- 78c45d3: First public release: an SSRF-guarded HTTP client, and encrypted secrets bound to the target they may be sent to.

### Patch Changes

- Updated dependencies [78c45d3]
  - @carnaby/safe-fetch@0.1.0
