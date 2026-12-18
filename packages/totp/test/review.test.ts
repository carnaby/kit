import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { decodeTotpSecret } from '../src/base32.ts';
import {
  generateRecoveryCodes,
  matchRecoveryCode,
  memoryReplayStore,
  type ReplayStore,
  TOTP_REPLAY_TTL_SECONDS,
  totpCode,
  totpUri,
  verifyTotp,
  verifyTotpOnce,
} from '../src/index.ts';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const PERIOD_MS = 30_000;
const char = (code: number) => String.fromCharCode(code);
const OWNER_ERROR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^TOTP owner: /),
});
const TIME_ERROR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^TOTP time: /),
});

describe('time limits', () => {
  it('refuses a time beyond the largest date, before any step arithmetic', () => {
    for (const now of [8.64e15 + 1, 1e21, 6e23, Number.MAX_VALUE]) {
      expect(() => totpCode({ secret: SECRET, now }), String(now)).toThrow(TIME_ERROR);
    }
    expect(totpCode({ secret: SECRET, now: 8.64e15 })).toMatch(/^[0-9]{6}$/);
    expect(totpCode({ secret: SECRET, now: undefined })).toMatch(/^[0-9]{6}$/);
  });
});

describe('secret strictness', () => {
  const SECRET_ERROR = expect.objectContaining({
    name: 'TypeError',
    message: expect.stringMatching(/^TOTP secret: /),
  });

  it('refuses a secret of 15 bytes', () => {
    expect(() => decodeTotpSecret('MZXW6YTBMZXW6YTBMZXW6YTB')).toThrow(SECRET_ERROR);
  });

  it('refuses letters that only become base32 when upper-cased by Unicode rules', () => {
    for (const odd of [char(0xfb01), char(0xdf), char(0x131), char(0x17f)]) {
      const secret = `${SECRET.slice(0, 30)}${odd}`;
      expect(() => decodeTotpSecret(secret), odd).toThrow(SECRET_ERROR);
    }
    expect(() => decodeTotpSecret(char(0xfb01).repeat(16))).toThrow(SECRET_ERROR);
  });

  it('accepts only the padding a base32 text can have', () => {
    const sixteen = 'GAYTEMZUGU3DOOBZMFRGGZDFMY'; // 16 bytes, 26 characters
    expect(decodeTotpSecret(`${sixteen}======`).length).toBe(16);
    for (const bad of [
      `${sixteen}=`,
      `${sixteen}=======`,
      `${SECRET}===`,
      `${SECRET}========`,
      `${SECRET.slice(0, 16)}=${SECRET.slice(16)}`,
    ]) {
      expect(() => decodeTotpSecret(bad), bad).toThrow(SECRET_ERROR);
    }
  });

  it('refuses a long run of padding quickly', () => {
    const started = performance.now();
    expect(() => decodeTotpSecret(`${'='.repeat(200_000)}A`)).toThrow(SECRET_ERROR);
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe('replay protection across steps', () => {
  it('claims the step the code belongs to, not the current one', async () => {
    const replay = memoryReplayStore();
    const step = 37_037_037;
    const code = totpCode({ secret: SECRET, now: step * PERIOD_MS });
    expect(
      await verifyTotpOnce({ secret: SECRET, code, owner: 'u1', replay, now: step * PERIOD_MS }),
    ).toEqual({
      step,
    });
    const later = (step + 1) * PERIOD_MS;
    expect(verifyTotp({ secret: SECRET, code, now: later })).toEqual({ step });
    expect(await verifyTotpOnce({ secret: SECRET, code, owner: 'u1', replay, now: later })).toBeNull();
  });

  it('puts the matched step into the key', async () => {
    const keys: string[] = [];
    const replay: ReplayStore = {
      claim: async (key) => {
        keys.push(key);
        return true;
      },
    };
    const now = 37_037_037 * PERIOD_MS;
    const previous = totpCode({ secret: SECRET, now: now - PERIOD_MS });
    await verifyTotpOnce({ secret: SECRET, code: previous, owner: 'u1', replay, now });
    expect(keys[0]?.split(':')[2]).toBe(String(37_037_036));
    expect(TOTP_REPLAY_TTL_SECONDS).toBe(30 * (2 * 1 + 2));
  });

  it('returns the earliest of two steps that share a code', () => {
    // With the RFC 6238 key, steps 59061240 and 59061241 both give 963181.
    expect(totpCode({ secret: SECRET, now: 59061240 * PERIOD_MS })).toBe('963181');
    expect(totpCode({ secret: SECRET, now: 59061241 * PERIOD_MS })).toBe('963181');
    expect(verifyTotp({ secret: SECRET, code: '963181', now: 59061241 * PERIOD_MS })).toEqual({
      step: 59061240,
    });
  });
});

describe('checks before the code', () => {
  it('refuses a bad owner even when the code is wrong', async () => {
    const replay = memoryReplayStore();
    for (const owner of ['', `a${char(0)}`, `a${char(0x0d)}`, `a${char(0x1b)}`, `a${char(0x1f)}`]) {
      await expect(verifyTotpOnce({ secret: SECRET, code: 'nope', owner, replay })).rejects.toThrow(
        OWNER_ERROR,
      );
    }
  });

  it('refuses a missing or broken replay store even when the code is wrong', async () => {
    for (const replay of [undefined, null, {}, { claim: 'yes' }]) {
      await expect(
        verifyTotpOnce({
          secret: SECRET,
          code: 'nope',
          owner: 'u1',
          replay: replay as unknown as ReplayStore,
        }),
      ).rejects.toThrow(
        expect.objectContaining({ name: 'TypeError', message: expect.stringMatching(/^TOTP replay: /) }),
      );
    }
  });

  it('refuses every C0 control character in a URI label', () => {
    for (const code of [0x00, 0x0d, 0x1b, 0x1f]) {
      expect(() => totpUri({ secret: SECRET, issuer: 'Example', account: `a${char(code)}b` })).toThrow(
        expect.objectContaining({ name: 'TypeError', message: expect.stringMatching(/^TOTP URI: /) }),
      );
    }
  });
});

describe('recovery codes after review', () => {
  it('draws a new random salt for every hash', () => {
    const salts = [...generateRecoveryCodes(20).hashes, ...generateRecoveryCodes(20).hashes].map(
      (stored) => stored.split('.')[1],
    );
    expect(new Set(salts).size).toBe(40);
  });

  it('salts every hash, so the same code is stored differently each time', () => {
    const one = generateRecoveryCodes(1);
    const code = one.codes[0] ?? '';
    const salt = 'ffeeddccbbaa99887766554433221100';
    const normalised = code.replaceAll('-', '');
    const other = `rc1.${salt}.${createHash('sha256').update(Buffer.from(salt, 'hex')).update(normalised).digest('hex')}`;
    expect(other).not.toBe(one.hashes[0]);
    expect(matchRecoveryCode(code, [other])).toBe(0);
    expect(
      matchRecoveryCode(code, [`rc1.${createHash('sha256').update(normalised).digest('hex')}`]),
    ).toBeNull();
  });

  it('matches through every dash, Unicode space, invisible character and full-width form', () => {
    const { codes, hashes } = generateRecoveryCodes(1);
    const code = codes[0] ?? '';
    const separators = [
      ...[0x2d, 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2015, 0x2212, 0xff0d, 0xfe63].map(char),
      ...[0x2009, 0x202f, 0x3000, 0xfeff, 0x200b, 0x200c, 0x2060, 0xad].map(char),
    ];
    for (const separator of separators) {
      const typed = code.replaceAll('-', separator);
      expect(matchRecoveryCode(typed, hashes), separator.charCodeAt(0).toString(16)).toBe(0);
    }
    const fullWidth = Array.from(code, (c) => (c === '-' ? c : char(c.charCodeAt(0) + 0xfee0))).join('');
    expect(matchRecoveryCode(fullWidth, hashes)).toBe(0);
  });

  it('refuses input longer than a person would type', () => {
    const { codes, hashes } = generateRecoveryCodes(1);
    const padded = `${codes[0] ?? ''}${' '.repeat(300)}`;
    expect(matchRecoveryCode(padded, hashes)).toBeNull();
    expect(matchRecoveryCode(`${codes[0] ?? ''}${' '.repeat(200)}`, hashes)).toBe(0);
  });

  it('does not upper-case by Unicode rules', () => {
    const salt = '00112233445566778899aabbccddeeff';
    const stored = `rc1.${salt}.${createHash('sha256').update(Buffer.from(salt, 'hex')).update('SS00112233445566').digest('hex')}`;
    expect(matchRecoveryCode('SS00-1122-3344-5566', [stored])).toBe(0);
    expect(matchRecoveryCode(`${char(0xdf)}00-1122-3344-5566`, [stored])).toBeNull();
  });
});

describe('tests and spies stay honest', () => {
  it('does not call the store when the owner is bad', async () => {
    const claim = vi.fn(async () => true);
    await expect(
      verifyTotpOnce({ secret: SECRET, code: '000000', owner: '', replay: { claim } }),
    ).rejects.toThrow();
    expect(claim).not.toHaveBeenCalled();
  });
});
