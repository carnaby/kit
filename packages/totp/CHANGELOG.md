# @carnaby/totp

## 0.2.0

### Minor Changes

- d84da5d: Add `isValidTotpSecret(secret)`: whether the other functions accept a secret, by exactly their rules, as a `boolean`
  that never throws. Useful when importing or migrating stored secrets.

## 0.1.0

### Minor Changes

- 6da9410: New package: TOTP two-factor authentication (RFC 6238; SHA1, 6 digits, 30 s, one step either side) with replay
  protection through a `ReplayStore`, `otpauth://` URIs for QR codes, and recovery codes matched in constant time. No
  dependencies.
