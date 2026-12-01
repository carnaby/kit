---
"@carnaby/safe-fetch": patch
"@carnaby/vault": patch
---

Echo redaction searches in linear time and covers a bounded set of spellings.

- The search for echoed values is one pass of one automaton (Aho–Corasick) over all of them. A repetitive value
  such as `"ab" + "a".repeat(2046)` against a long run of `a` used to cost body × value length (seconds for 1 MB,
  minutes with many escapes) and blocked the event loop; it now costs the same as any other value.
- The spellings are bounded on purpose: as they are in any case, URL-encoded once, JSON-escaped once, URL-encoded
  inside JSON-escaped text, base64 and base64url, and number spellings of a digits-only value; JSON inside a JSON
  string of a JSON body. Repeated encodings (URL-encoded twice, JSON escaped twice in text, three JSON levels deep)
  are no longer decoded. The README lists what is and is not redacted, and `redact-contract.test.ts` tests both sides.
- A value next to a letter whose lowercase is longer (`İ`) is replaced in place instead of replacing the whole
  string; final sigma matches sigma.
- `sanitize` in `@carnaby/vault` uses the same redaction.
