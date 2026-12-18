# @carnaby/totp

## 0.1.0

### Minor Changes

- 6da9410: New package: TOTP two-factor authentication (RFC 6238; SHA1, 6 digits, 30 s, one step either side) with replay
  protection through a `ReplayStore`, `otpauth://` URIs for QR codes, and recovery codes matched in constant time. No
  dependencies.
