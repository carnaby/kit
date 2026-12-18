---
"@carnaby/vault": minor
---

Add `sealValue`, `openValue`, `resealValue`, `isSealedValue` and `sealedValueAad` for sealing a single local value
(such as a TOTP secret) into one text column with the existing `Keyring`, bound to a purpose, an owner and an optional
name. Empty values are refused, and a sealed value has exactly one (canonical) spelling. `SecretUnreadableError` from
these functions carries a `reason` (`malformed`, `unknown_key`, `not_openable`), the `keyId` and a message that says
what to do; resolver errors are unchanged. Add `secretHint` and `formatSecretHint` (also in `@carnaby/vault/binding`)
for showing the last 4 characters of an HTTP secret of at least 20 characters.
