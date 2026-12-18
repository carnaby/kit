import { describe, expect, it } from 'vitest';
import {
  generateTotpSecret,
  TOTP_DIGITS,
  TOTP_PERIOD_SECONDS,
  TOTP_WINDOW,
  totpCode,
  verifyTotp,
} from '../src/index.ts';

/** The RFC 6238 SHA1 key `12345678901234567890` in base32. */
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
/** RFC 6238 appendix B, SHA1: seconds and the last 6 digits of the 8-digit code. */
const VECTORS = [
  [59, '287082'],
  [1111111109, '081804'],
  [1111111111, '050471'],
  [1234567890, '005924'],
  [2000000000, '279037'],
  [20000000000, '353130'],
] as const;
const PERIOD_MS = 30_000;

describe('totpCode', () => {
  it('matches RFC 6238 appendix B', () => {
    for (const [seconds, code] of VECTORS) {
      expect(totpCode({ secret: SECRET, now: seconds * 1000 })).toBe(code);
      expect(totpCode({ secret: SECRET, now: new Date(seconds * 1000) })).toBe(code);
    }
  });

  it('uses the current time by default', () => {
    const before = totpCode({ secret: SECRET, now: Date.now() });
    const code = totpCode({ secret: SECRET });
    const after = totpCode({ secret: SECRET, now: Date.now() });
    expect([before, after]).toContain(code);
  });

  it('refuses an invalid time', () => {
    for (const now of [Number.NaN, Number.POSITIVE_INFINITY, new Date('not a date'), -1]) {
      expect(() => totpCode({ secret: SECRET, now })).toThrow(TypeError);
    }
  });
});

describe('verifyTotp', () => {
  it('accepts the previous, the current and the next step, and returns the step', () => {
    const now = 1111111111_000;
    const step = Math.floor(now / PERIOD_MS);
    for (const delta of [-1, 0, 1]) {
      const code = totpCode({ secret: SECRET, now: now + delta * PERIOD_MS });
      expect(verifyTotp({ secret: SECRET, code, now })).toEqual({ step: step + delta });
    }
    for (const delta of [-2, 2]) {
      const code = totpCode({ secret: SECRET, now: now + delta * PERIOD_MS });
      expect(verifyTotp({ secret: SECRET, code, now })).toBeNull();
    }
  });

  it('changes the step exactly at the period boundary', () => {
    const early = totpCode({ secret: SECRET, now: 29_999 });
    expect(verifyTotp({ secret: SECRET, code: early, now: 29_999 })).toEqual({ step: 0 });
    const late = totpCode({ secret: SECRET, now: 30_000 });
    expect(verifyTotp({ secret: SECRET, code: late, now: 30_000 })).toEqual({ step: 1 });
    expect(verifyTotp({ secret: SECRET, code: late, now: 89_999 })).toEqual({ step: 1 });
    expect(verifyTotp({ secret: SECRET, code: late, now: 90_000 })).toBeNull();
  });

  it('accepts the secret in lower case', () => {
    expect(verifyTotp({ secret: SECRET.toLowerCase(), code: '287082', now: 59_000 })).toEqual({ step: 1 });
  });

  it('returns null for a code that is not exactly 6 ASCII digits', () => {
    const arabic = String.fromCharCode(0x661, 0x662, 0x663, 0x664, 0x665, 0x666);
    const codes: unknown[] = ['', '28708', '2870820', ' 287082', '287082 ', '28708a', arabic, 287082, null];
    for (const code of codes) {
      expect(verifyTotp({ secret: SECRET, code: code as string, now: 59_000 }), String(code)).toBeNull();
    }
  });

  it('refuses a bad secret even when the code is wrong', () => {
    expect(() => verifyTotp({ secret: 'GEZD-GNBV', code: 'nope', now: 59_000 })).toThrow(TypeError);
  });
});

describe('generateTotpSecret', () => {
  it('generates a 160-bit base32 secret', () => {
    const secret = generateTotpSecret();
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(generateTotpSecret()).not.toBe(secret);
    expect(totpCode({ secret, now: 0 })).toMatch(/^[0-9]{6}$/);
  });

  it('exports the parameters', () => {
    expect([TOTP_PERIOD_SECONDS, TOTP_DIGITS, TOTP_WINDOW]).toEqual([30, 6, 1]);
  });
});
