---
"@carnaby/safe-fetch": minor
---

`maxBytes` now also caps a 2xx body in `limits: 'streaming'` (opt-in, no ceiling, decoded bytes): a declared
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
