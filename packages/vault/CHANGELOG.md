# @carnaby/vault

## 0.2.2

### Patch Changes

- Updated dependencies [b0dce35]
  - @carnaby/safe-fetch@0.2.0

## 0.2.1

### Patch Changes

- 636b67a: README only: the SDK example now sets the base URL and turns off credentials the SDK would otherwise read from the
  environment, and `isSealedValue` is described as returning a plain `boolean`, not a type guard.

## 0.2.0

### Minor Changes

- 3e63b7a: Add `sealValue`, `openValue`, `resealValue`, `isSealedValue` and `sealedValueAad` for sealing a single local value
  (such as a TOTP secret) into one text column with the existing `Keyring`, bound to a purpose, an owner and an optional
  name. Empty values are refused, and a sealed value has exactly one (canonical) spelling. `SecretUnreadableError` from
  these functions carries a `reason` (`malformed`, `unknown_key`, `not_openable`), the `keyId` and a message that says
  what to do; resolver errors are unchanged. Add `secretHint` and `formatSecretHint` (also in `@carnaby/vault/binding`)
  for showing the last 4 characters of an HTTP secret of at least 20 characters.

## 0.1.2

### Patch Changes

- 6175739: Echo redaction searches in linear time and covers a bounded set of spellings.

  - The search for echoed values is one pass of one automaton (Aho–Corasick) over all of them, with a constant cost per
    character however the values look and however many there are. A repetitive value such as
    `"ab" + "a".repeat(2046)` against a long run of `a` used to cost body × value length (seconds for 1 MB, minutes
    with many escapes) and blocked the event loop; it now costs what any other value does. A number with a huge
    exponent is checked without writing out its zeros, also against many long digits-only values.
  - Building the redaction costs in proportion to the total length of the values; `redactEcho` (and so `sanitize` in
    `@carnaby/vault`) reuses the last one it built while it is passed the same strings.
  - The spellings are bounded on purpose: as they are in any case (letter by letter, in the Basic Multilingual Plane),
    URL-encoded once, JSON-escaped once, URL-encoded inside JSON-escaped text, base64 and base64url, and number
    spellings of a digits-only value; JSON inside a JSON string of a JSON body. Repeated encodings (URL-encoded twice,
    JSON escaped twice in text, three JSON levels deep) are no longer decoded. The README lists what is and is not
    redacted, and `redact-contract.test.ts` tests both sides.
  - An echo in an encoded spelling is replaced in place like a plain one. An encoded echo that overlaps a plain one,
    or a value that starts another value, is no longer left partly readable. When a value holds `%` or a backslash,
    every echo replaces its whole string (in a JSON body, its token): an echo of such a value can take the start of an
    escape that another echo begins with.
  - An error body over 64 kB that is read whole (within the slack read past the limit) is redacted as a whole body,
    as JSON when it is JSON, before it is cut. A longer one is cut first and redacted as text.
  - A value next to a letter whose lowercase is longer (`İ`) is replaced in place instead of replacing the whole
    string; final sigma matches sigma.

- Updated dependencies [6175739]
  - @carnaby/safe-fetch@0.1.2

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
