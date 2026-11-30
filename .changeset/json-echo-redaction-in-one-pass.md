---
"@carnaby/safe-fetch": patch
---

Echo redaction of a JSON body runs in one pass over the text, without a parse tree, a reviver, recursion or
re-serialising it. A typical 5 MB body with an echo takes about 0.1 s instead of up to 1.5 s and hundreds of MB, and
depth no longer reaches the call stack; the costliest shape known, built to need every level of decoding, takes about
1 s per 5 MB (lower `maxBytes` to bound it further). Only the keys, strings and numbers that carry a value are
rewritten; the rest of the body stays byte for byte (large numbers are no longer rounded, formatting is kept). A body
that is valid JSON is redacted this way whatever its `content-type` says (also `application/JSON` or `text/plain`,
with or without a byte order mark), so it stays valid JSON; if a value is still found in the text afterwards (a value
that is itself JSON echoed as structure, or spread over two tokens), the body gets plain-text redaction instead.

Newly caught: an echo inside JSON carried in a JSON string (escaped more than once), a value with a backslash that a
server writes into a JSON string unescaped, and a value echoed as a number in another spelling (`1.2345678901e10`,
`-1.23456789e9`). A number that only shares digits with a value is left alone.

Plain-text redaction finds the spellings of a value with `indexOf` instead of one regular expression, so a long value
in a long body no longer backtracks (a 4096-character value in 5 MB took about 9 s). `redactEchoJson` walks any depth,
keeps the holes of a sparse array and throws a `TypeError` for a value that contains itself; a redactor for tens of
thousands of values (the process set of `@carnaby/vault`) no longer throws a `RangeError`.
