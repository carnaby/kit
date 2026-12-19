---
"@carnaby/vault": patch
---

README only: the SDK example now sets the base URL and turns off credentials the SDK would otherwise read from the
environment, and `isSealedValue` is described as returning a plain `boolean`, not a type guard.
