import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { generateRecoveryCodes, matchRecoveryCode, RECOVERY_CODE_COUNT } from '../src/index.ts';

const SHAPE = /^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}$/;
const COUNT_ERROR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^Recovery codes: /),
});

const FIXED_SALT = '00112233445566778899aabbccddeeff';

/** The stored form: rc1.<16-byte salt in hex>.<sha256(salt bytes, then the normalised code) in hex>. */
function hashOf(normalised: string, salt: string = FIXED_SALT): string {
  const digest = createHash('sha256').update(Buffer.from(salt, 'hex')).update(normalised).digest('hex');
  return `rc1.${salt}.${digest}`;
}

describe('generateRecoveryCodes', () => {
  it('generates 10 distinct codes and their hashes', () => {
    const { codes, hashes } = generateRecoveryCodes();
    expect(RECOVERY_CODE_COUNT).toBe(10);
    expect(codes).toHaveLength(10);
    expect(hashes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    codes.forEach((code, index) => {
      expect(code).toMatch(SHAPE);
      const salt = (hashes[index] ?? '').split('.')[1] ?? '';
      expect(hashes[index]).toMatch(/^rc1\.[0-9a-f]{32}\.[0-9a-f]{64}$/);
      expect(hashes[index]).toBe(hashOf(code.replaceAll('-', ''), salt));
    });
  });

  it('accepts a count from 1 to 20 only', () => {
    expect(generateRecoveryCodes(1).codes).toHaveLength(1);
    expect(generateRecoveryCodes(20).codes).toHaveLength(20);
    for (const count of [0, 21, 2.5, Number.NaN, -1, '3']) {
      expect(() => generateRecoveryCodes(count as number), String(count)).toThrow(COUNT_ERROR);
    }
  });
});

describe('matchRecoveryCode', () => {
  it('matches the code as typed in several ways', () => {
    const { codes, hashes } = generateRecoveryCodes(3);
    const code = codes[1] ?? '';
    const tab = String.fromCharCode(9);
    const nbsp = String.fromCharCode(0xa0);
    const enDash = String.fromCharCode(0x2013);
    const minus = String.fromCharCode(0x2212);
    const typed = [
      code,
      code.toLowerCase(),
      code.replaceAll('-', ''),
      code.replaceAll('-', ' '),
      code.replaceAll('-', tab),
      code.replaceAll('-', nbsp),
      code.replaceAll('-', enDash),
      code.replaceAll('-', minus),
      ` ${code}${String.fromCharCode(10)}`,
    ];
    for (const input of typed) {
      expect(matchRecoveryCode(input, hashes), JSON.stringify(input)).toBe(1);
    }
  });

  it('reads O as 0 and I or L as 1', () => {
    const hashes = [hashOf('0000111100001111')];
    expect(matchRecoveryCode('OOOO-IIII-oooo-llll', hashes)).toBe(0);
    expect(matchRecoveryCode('0000-1111-0000-1111', hashes)).toBe(0);
  });

  it('returns null for a wrong, short, long or foreign code', () => {
    const { codes, hashes } = generateRecoveryCodes(2);
    const other = generateRecoveryCodes(1).codes[0] ?? '';
    const code = (codes[0] ?? '').replaceAll('-', '');
    const inputs: unknown[] = [other, code.slice(0, 15), `${code}0`, `${code.slice(0, 15)}U`, '', 42, null];
    for (const input of inputs) {
      expect(matchRecoveryCode(input as string, hashes), String(input)).toBeNull();
    }
  });

  it('ignores damaged stored entries', () => {
    const { codes, hashes } = generateRecoveryCodes(1);
    const real = hashes[0] ?? '';
    const stored = ['x', 'rc1.zz', real.toUpperCase(), `${real}0`, null as unknown as string, real];
    expect(matchRecoveryCode(codes[0] ?? '', stored)).toBe(5);
    expect(matchRecoveryCode(codes[0] ?? '', [])).toBeNull();
    expect(matchRecoveryCode(codes[0] ?? '', [real, real])).toBe(0);
  });
});
