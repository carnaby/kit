import { describe, expect, it } from 'vitest';
import {
  generateTotpSecret,
  isValidTotpSecret,
  memoryReplayStore,
  totpCode,
  totpUri,
  verifyTotp,
  verifyTotpOnce,
} from '../src/index.ts';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SIXTEEN = 'GAYTEMZUGU3DOOBZMFRGGZDFMY'; // 16 bytes, 26 characters
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const char = (code: number) => String.fromCharCode(code);

const VALID: string[] = [
  SECRET,
  SECRET.toLowerCase(),
  'GezDgNbVgY3tQoJqGeZdGnBvGy3TqOjQ', // mixed case
  ALPHABET, // every letter and digit of the alphabet
  ALPHABET.toLowerCase(),
  SIXTEEN, // 26 characters, 16 bytes
  `${SIXTEEN}======`,
  'A'.repeat(28), // 17 bytes
  `${'A'.repeat(28)}====`,
  'A'.repeat(29), // 18 bytes
  `${'A'.repeat(29)}===`,
  'A'.repeat(31), // 19 bytes
  `${'A'.repeat(31)}=`,
  'A'.repeat(104), // 65 bytes, longer than any usual secret
  generateTotpSecret(),
];

const revoked = Proxy.revocable({}, {});
revoked.revoke();
const throwing = () => {
  throw new Error('trap ran');
};

/** Label, value: a label so that a value whose `String()` throws can still name its case. */
const INVALID: [string, unknown][] = [
  ['spaces', 'GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ'],
  ['dashes', 'GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ'],
  ['digit 0', `${SECRET.slice(0, 15)}0${SECRET.slice(16)}`],
  ['digit 1', `${SECRET.slice(0, 15)}1${SECRET.slice(16)}`],
  ['digit 8', `${SECRET.slice(0, 15)}8${SECRET.slice(16)}`],
  ['padding inside', `${SECRET.slice(0, 16)}=${SECRET.slice(16)}`],
  ['length % 8 = 1', `${SECRET}A`],
  ['length % 8 = 3', `${SECRET}AAA`],
  ['length % 8 = 6', `${SECRET}AAAAAA`],
  ['padding short of the block', `${SIXTEEN}=`],
  ['padding past the block', `${SIXTEEN}=======`],
  ['padding after a full block', `${SECRET}===`],
  ['15 bytes', 'MZXW6YTBMZXW6YTBMZXW6YTB'],
  ['25 characters', 'A'.repeat(25)],
  ['ligature fi', `${SECRET.slice(0, 30)}${char(0xfb01)}`],
  ['long s', `${SECRET.slice(0, 30)}${char(0x17f)}`],
  ['only ligatures', char(0xfb01).repeat(16)],
  ['leading space', ` ${SECRET}`],
  ['trailing newline', `${SECRET}\n`],
  ['empty', ''],
  ['undefined', undefined],
  ['null', null],
  ['number', 42],
  ['bigint', 10n],
  ['symbol', Symbol('x')],
  ['function', () => SECRET],
  ['empty object', {}],
  ['array', [SECRET]],
  ['Buffer', Buffer.from(SECRET)],
  ['String object', new String(SECRET)],
  ['object with toString', { toString: () => SECRET }],
  ['object with Symbol.toPrimitive', { [Symbol.toPrimitive]: () => SECRET }],
  ['proxy with throwing traps', new Proxy({}, { get: throwing, getPrototypeOf: throwing, has: throwing })],
  ['revoked proxy', revoked.proxy],
];

const CASES: [string, unknown][] = [
  ...VALID.map((secret): [string, unknown] => [secret, secret]),
  ...INVALID,
];

function accepts(call: () => unknown): boolean {
  try {
    call();
    return true;
  } catch {
    return false;
  }
}

async function acceptsAsync(call: () => Promise<unknown>): Promise<boolean> {
  try {
    await call();
    return true;
  } catch {
    return false;
  }
}

describe('isValidTotpSecret', () => {
  it('is true for valid secrets', () => {
    for (const secret of VALID) {
      expect(isValidTotpSecret(secret), secret).toBe(true);
    }
  });

  it('is false, without throwing, for everything else', () => {
    for (const [label, secret] of INVALID) {
      expect(isValidTotpSecret(secret), label).toBe(false);
    }
  });

  it('agrees with totpCode, verifyTotp and totpUri on every value', () => {
    for (const [label, value] of CASES) {
      const secret = value as string;
      const valid = isValidTotpSecret(value);
      expect(
        accepts(() => totpCode({ secret, now: 0 })),
        label,
      ).toBe(valid);
      expect(
        accepts(() => verifyTotp({ secret, code: '000000', now: 0 })),
        label,
      ).toBe(valid);
      expect(
        accepts(() => totpUri({ secret, issuer: 'Example', account: 'user' })),
        label,
      ).toBe(valid);
    }
  });

  it('agrees with verifyTotpOnce on every value', async () => {
    for (const [label, value] of CASES) {
      const secret = value as string;
      const replay = memoryReplayStore();
      const settled = await acceptsAsync(() =>
        verifyTotpOnce({ secret, code: '000000', owner: 'u1', replay, now: 0 }),
      );
      expect(settled, label).toBe(isValidTotpSecret(value));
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

  it('is a plain boolean, not a type guard', () => {
    // With `secret is string`, `s` would be `never` in the false branch and this would not compile (pnpm typecheck).
    const lengthIfInvalid = (s: string): number => (isValidTotpSecret(s) ? 0 : s.length);
    expect(lengthIfInvalid('x')).toBe(1);
  });
});
