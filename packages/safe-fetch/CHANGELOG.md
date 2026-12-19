# @carnaby/safe-fetch

## 0.2.0

### Minor Changes

- b0dce35: `maxBytes` now also caps a 2xx body in `limits: 'streaming'` (opt-in, no ceiling, decoded bytes): a declared
  `content-length` above it fails at once, and a body that grows past it fails with `too_large` while it is read, no
  byte past the cap is handed out and the connection is closed. A set `maxBytes` also cuts a streamed error body to
  `min(maxBytes, 64 kB)`, as in `strict`. **If you passed `maxBytes` with `streaming` before, it was ignored up to 0.1.2
  and now applies.** In `streaming`, a `maxBytes` that is present but not a finite number is refused with `failed`
  instead of meaning no cap. Without `maxBytes`, `streaming` is unchanged.

  A response encoded with `deflate` is now refused with the new error code `unsupported_encoding` at its headers, in
  both modes, and `deflate` is no longer offered in the default `accept-encoding`: undici inflates it without
  backpressure, so a body of tens of kilobytes could take hundreds of megabytes whatever the limits said (also in
  0.1.2). `gzip`, `br` and `zstd` are unaffected.

  README: reading only the start of a body, and the TypeScript module resolution the package needs.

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

## 0.1.1

### Patch Changes

- 441bbf5: Echo redaction of a body runs without a parse tree, a reviver, recursion or re-serialising, and its decoders are loops
  that keep only their output. A typical 5 MB JSON body with an echo takes well under 0.1 s instead of up to 1.5 s and
  hundreds of MB, and depth no longer reaches the call stack. The costliest shapes known, built to need every level of
  decoding, take about 0.5 s for 5 MB (up to about 1.5 s with an echo or a value with a double quote) and complete
  in a 64 MB heap, where 0.1.0 runs out of memory (lower `maxBytes` to bound both further). Only the keys, strings and
  numbers that carry a value are rewritten; the rest of the body stays byte for byte (large numbers are no longer
  rounded, formatting is kept). A body that is valid JSON is redacted this way whatever its `content-type` says (also
  `application/JSON` or `text/plain`, with or without a byte order mark), so it stays valid JSON; if a value is still
  found afterwards (a value that is itself JSON echoed as structure, or spread over two tokens, escaped or not), the
  result gets plain-text redaction on top.

  Newly caught: an echo inside JSON carried in a JSON string (escaped more than once), a value with a backslash that a
  server writes into a JSON string unescaped, and a value echoed as a number in another spelling (`1.2345678901e10`,
  `-1.23456789e9`, `1e21`). A number that only shares digits with a value is left alone.

  Plain-text redaction finds the spellings of a value with `indexOf` instead of one regular expression, so a long value
  in a long body no longer backtracks (a 4096-character value in 5 MB took about 8 s); a string with `İ` (U+0130) that
  holds an echo is replaced whole. `redactEchoJson` walks any depth, checks numbers as the JSON text pass does, keeps
  the holes of a sparse array and throws a `TypeError` for a value that contains itself; a redactor for tens of
  thousands of values (the process set of `@carnaby/vault`) no longer throws a `RangeError`.

## 0.1.0

### Minor Changes

- 78c45d3: First public release: an SSRF-guarded HTTP client, and encrypted secrets bound to the target they may be sent to.
