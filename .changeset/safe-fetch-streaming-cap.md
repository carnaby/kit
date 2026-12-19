---
"@carnaby/safe-fetch": minor
---

`maxBytes` now also caps a 2xx body in `limits: 'streaming'` (opt-in, no ceiling, decoded bytes): a declared
`content-length` above it fails at once, and a body that grows past it fails with `too_large` while it is read, no
byte past the cap is handed out and the connection is closed. A set `maxBytes` also cuts a streamed error body to
`min(maxBytes, 64 kB)`, as in `strict`. Without `maxBytes`, `streaming` is unchanged. README: reading only the start
of a body, and the TypeScript module resolution the package needs.
