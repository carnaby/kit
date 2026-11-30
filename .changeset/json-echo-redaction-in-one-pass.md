---
"@carnaby/safe-fetch": patch
---

Echo redaction of a JSON body runs in one pass over the text, without parsing it into a tree, a reviver or
re-serialising it: a 5 MB body with an echo no longer takes over a second and hundreds of MB, and depth does not reach
the call stack. Only the keys, strings and numbers that carry a value are rewritten; the rest of the body stays byte
for byte (large numbers are no longer rounded, formatting is kept). A body that is valid JSON is redacted this way
whatever its `content-type` says (also `application/JSON` or `text/plain`), so it stays valid JSON. Echoes inside JSON
carried in a JSON string (escaped more than once) and a digits-only value echoed as a number in another spelling
(`1.2345678901e10`) are now caught. `redactEchoJson` walks any depth and throws a `TypeError` for a value that
contains itself.
