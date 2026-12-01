---
"@carnaby/safe-fetch": patch
"@carnaby/vault": patch
---

Echo redaction searches in linear time and covers a bounded set of spellings.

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
