import { describe, expect, it } from 'vitest';
import { generateTotpSecret, isValidTotpSecret, totpCode } from '../src/index.ts';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SIXTEEN = 'GAYTEMZUGU3DOOBZMFRGGZDFMY'; // 16 bytes, 26 characters
const char = (code: number) => String.fromCharCode(code);

const VALID: string[] = [SECRET, SECRET.toLowerCase(), `${SIXTEEN}======`, SIXTEEN, generateTotpSecret()];

const INVALID: unknown[] = [
  'GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ',
  'GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ',
  `${SECRET.slice(0, 15)}0${SECRET.slice(16)}`,
  `${SECRET.slice(0, 15)}1${SECRET.slice(16)}`,
  `${SECRET.slice(0, 15)}8${SECRET.slice(16)}`,
  `${SECRET.slice(0, 16)}=${SECRET.slice(16)}`,
  `${SECRET}A`, // 33 % 8 = 1: no base32 text has this length
  `${SECRET}AAA`, // 35 % 8 = 3
  `${SECRET}AAAAAA`, // 38 % 8 = 6
  `${SIXTEEN}=`, // padding that does not fill the last block
  `${SIXTEEN}=======`,
  `${SECRET}===`,
  'MZXW6YTBMZXW6YTBMZXW6YTB', // 15 bytes
  'A'.repeat(25),
  `${SECRET.slice(0, 30)}${char(0xfb01)}`, // a ligature that Unicode upper-casing turns into base32 letters
  `${SECRET.slice(0, 30)}${char(0x17f)}`,
  char(0xfb01).repeat(16),
  ` ${SECRET}`,
  `${SECRET}\n`,
  '',
  undefined,
  null,
  42,
  {},
  [SECRET],
  Buffer.from(SECRET),
  new String(SECRET),
];

function totpAccepts(secret: unknown): boolean {
  try {
    totpCode({ secret: secret as string, now: 0 });
    return true;
  } catch {
    return false;
  }
}

describe('isValidTotpSecret', () => {
  it('is true for secrets that totpCode accepts', () => {
    for (const secret of VALID) {
      expect(isValidTotpSecret(secret), secret).toBe(true);
    }
  });

  it('is false, without throwing, for every value that totpCode refuses', () => {
    for (const secret of INVALID) {
      expect(isValidTotpSecret(secret), String(secret)).toBe(false);
    }
  });

  it('agrees with totpCode on every value', () => {
    for (const secret of [...VALID, ...INVALID]) {
      expect(isValidTotpSecret(secret), String(secret)).toBe(totpAccepts(secret));
    }
  });

  it('answers a 4 MiB value quickly', () => {
    const long = 'A'.repeat(4 * 1024 * 1024);
    for (const [value, expected] of [
      [long, true],
      [`${long}!`, false],
      [`${long}=`, false],
      [`${'='.repeat(4 * 1024 * 1024)}A`, false],
    ] as const) {
      const started = performance.now();
      expect(isValidTotpSecret(value)).toBe(expected);
      expect(performance.now() - started).toBeLessThan(2_000);
    }
  });
});
