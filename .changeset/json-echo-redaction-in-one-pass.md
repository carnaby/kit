---
"@carnaby/safe-fetch": patch
---

Echo redaction of a JSON body runs in one pass over the text, without a parse tree, a reviver, recursion or
re-serialising it. On a fast machine a typical 5 MB body with an echo takes about 0.1 s and a few MB instead of up to
1.5 s and hundreds of MB, and depth no longer reaches the call stack. The costliest shapes known take about 1 s per
5 MB; one long string full of escapes still needs about 60 bytes of memory per byte of body for a moment (lower
`maxBytes` to bound both). Only the keys, strings and numbers that carry a value are rewritten; the rest of the body
stays byte for byte (large numbers are no longer rounded, formatting is kept). A body that is valid JSON is redacted
this way whatever its `content-type` says (also `application/JSON` or `text/plain`, with or without a byte order
mark), so it stays valid JSON; if a value is still found afterwards (a value that is itself JSON echoed as structure,
or spread over two tokens, escaped or not), the result gets plain-text redaction on top.

Newly caught: an echo inside JSON carried in a JSON string (escaped more than once), a value with a backslash that a
server writes into a JSON string unescaped, and a value echoed as a number in another spelling (`1.2345678901e10`,
`-1.23456789e9`, `1e21`). A number that only shares digits with a value is left alone.

Plain-text redaction finds the spellings of a value with `indexOf` instead of one regular expression, so a long value
in a long body no longer backtracks (a 4096-character value in 5 MB took about 8 s); a string with `İ` (U+0130) that
holds an echo is replaced whole. `redactEchoJson` walks any depth, checks numbers as the JSON text pass does, keeps
the holes of a sparse array and throws a `TypeError` for a value that contains itself; a redactor for tens of
thousands of values (the process set of `@carnaby/vault`) no longer throws a `RangeError`.
