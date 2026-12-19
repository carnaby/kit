---
"@carnaby/totp": minor
---

Add `isValidTotpSecret(secret)`: whether the other functions accept a secret, by exactly their rules, as a `boolean`
that never throws. Useful when importing or migrating stored secrets.
