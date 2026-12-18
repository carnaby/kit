import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import {
  isSealedValue,
  Keyring,
  openValue,
  resealValue,
  SEALED_VALUE_UNREADABLE_REASONS,
  type SealedValueContext,
  SecretUnreadableError,
  sealedValueAad,
  sealValue,
} from '../src/index.ts';
import { KEY_ID_LABEL } from './helpers.ts';

const CTX: SealedValueContext = { purpose: 'app-totp-v1', owner: 'user-1' };
const SECRET = 'secret-value-xyz';
const NUL = String.fromCharCode(0);
const DEL = String.fromCharCode(0x7f);
const LONE_HIGH = String.fromCharCode(0xd800);
const LONE_LOW = String.fromCharCode(0xdc00);
/** A TypeError about the context or the value, not one about a missing function. */
const CONTEXT_ERROR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^Sealed value context: /),
});
const VALUE_ERROR = expect.objectContaining({
  name: 'TypeError',
  message: expect.stringMatching(/^sealValue: /),
});

function keyring(current: Buffer = randomBytes(32), previous: readonly Buffer[] = []): Keyring {
  return new Keyring({ current, previous, keyIdLabel: KEY_ID_LABEL });
}

/** The error a call throws, checked to be a SecretUnreadableError; reason and keyId only when present. */
function unreadable(fn: () => unknown): SecretUnreadableError {
  try {
    fn();
  } catch (error) {
    expect(error).toBeInstanceOf(SecretUnreadableError);
    return error as SecretUnreadableError;
  }
  throw new Error('expected a SecretUnreadableError, nothing was thrown');
}

function reasonOf(fn: () => unknown): { reason?: string; keyId?: string } {
  const error = unreadable(fn);
  return {
    ...(error.reason === undefined ? {} : { reason: error.reason }),
    ...(error.keyId === undefined ? {} : { keyId: error.keyId }),
  };
}

/** Changes one character of part `index` of a sealed value, keeping it base64url. */
function flip(sealed: string, index: number): string {
  const parts = sealed.split('.');
  const part = parts[index] ?? '';
  const first = part[0] === 'A' ? 'B' : 'A';
  parts[index] = first + part.slice(1);
  return parts.join('.');
}

describe('sealed values', () => {
  const k = keyring();

  it('round-trips a value', () => {
    for (const value of ['', 'JBSWY3DPEHPK3PXP', 'a.b.c', '😀 ž', 'x'.repeat(4096), SECRET]) {
      expect(openValue(k, sealValue(k, value, CTX), CTX)).toBe(value);
    }
  });

  it('has the sv1 shape with the current key id and a fresh IV each time', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(sealed).toMatch(/^sv1\.[0-9a-f]{16}\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]*$/);
    expect(sealed.split('.')[1]).toBe(k.currentKeyId);
    expect(sealValue(k, 'v', CTX)).not.toBe(sealed);
  });

  it('builds the AAD with a domain label', () => {
    expect(sealedValueAad(CTX)).toBe('carnaby-vault-value-v1\napp-totp-v1\nuser-1\n');
    expect(sealedValueAad({ ...CTX, name: 'n' })).toBe('carnaby-vault-value-v1\napp-totp-v1\nuser-1\nn');
    expect(sealedValueAad({ ...CTX, name: '' })).toBe(sealedValueAad(CTX));
  });

  it('refuses an empty purpose or owner, control characters and lone surrogates in the context', () => {
    const bad: SealedValueContext[] = [
      { ...CTX, purpose: '' },
      { ...CTX, owner: '' },
      { ...CTX, owner: 'a\nb' },
      { ...CTX, purpose: `p${NUL}` },
      { ...CTX, name: `x${NUL}` },
      { ...CTX, name: DEL },
      { ...CTX, owner: LONE_HIGH },
      { ...CTX, name: `n${LONE_LOW}` },
    ];
    for (const ctx of bad) {
      expect(() => sealedValueAad(ctx)).toThrow(CONTEXT_ERROR);
      expect(() => sealValue(k, 'v', ctx)).toThrow(CONTEXT_ERROR);
    }
  });

  it('refuses a bad context before it looks at the sealed text', () => {
    expect(() => openValue(k, 'not sealed', { ...CTX, owner: '' })).toThrow(CONTEXT_ERROR);
  });

  it('refuses a value that is not a well-formed string', () => {
    expect(() => sealValue(k, `v${LONE_LOW}`, CTX)).toThrow(VALUE_ERROR);
    expect(() => sealValue(k, 42 as unknown as string, CTX)).toThrow(VALUE_ERROR);
  });

  it('does not open in another context: purpose, owner, owner spelling or name', () => {
    const owner = 'ab-cd';
    const sealed = sealValue(k, 'v', { ...CTX, owner });
    const others: SealedValueContext[] = [
      { ...CTX, owner: 'AB-CD' },
      { ...CTX, owner, name: 'n' },
      { purpose: 'app-other-v1', owner },
      { ...CTX, owner: 'ab-cd ' },
    ];
    for (const ctx of others) {
      expect(reasonOf(() => openValue(k, sealed, ctx))).toEqual({
        reason: 'not_openable',
        keyId: k.currentKeyId,
      });
    }
    const named = sealValue(k, 'v', { ...CTX, name: 'a' });
    expect(reasonOf(() => openValue(k, named, { ...CTX, name: 'b' }))).toEqual({
      reason: 'not_openable',
      keyId: k.currentKeyId,
    });
  });

  it('is not_openable when the IV, the tag or the ciphertext changes', () => {
    const sealed = sealValue(k, SECRET, CTX);
    for (const index of [2, 3, 4]) {
      const changed = flip(sealed, index);
      expect(changed).not.toBe(sealed);
      expect(reasonOf(() => openValue(k, changed, CTX))).toEqual({
        reason: 'not_openable',
        keyId: k.currentKeyId,
      });
    }
  });

  it('is not_openable when the key id names another known key', () => {
    const old = randomBytes(32);
    const ring = keyring(randomBytes(32), [old]);
    const previousId = ring.previousKeyIds[0] ?? '';
    const sealed = sealValue(ring, 'v', CTX);
    const swapped = sealed.replace(ring.currentKeyId, previousId);
    expect(reasonOf(() => openValue(ring, swapped, CTX))).toEqual({
      reason: 'not_openable',
      keyId: previousId,
    });
  });

  it('is unknown_key for a key the keyring does not know', () => {
    const other = keyring();
    const sealed = sealValue(other, 'v', CTX);
    expect(reasonOf(() => openValue(k, sealed, CTX))).toEqual({
      reason: 'unknown_key',
      keyId: other.currentKeyId,
    });
  });

  it('opens a value sealed under a previous key', () => {
    const old = randomBytes(32);
    const sealed = sealValue(keyring(old), 'v', CTX);
    expect(openValue(keyring(randomBytes(32), [old]), sealed, CTX)).toBe('v');
  });

  it('is malformed for any other shape, and never trims', () => {
    const sealed = sealValue(k, 'v', CTX);
    const bad: unknown[] = [
      `${sealed}\n`,
      ` ${sealed}`,
      `${sealed} `,
      sealed.replace(/^sv1/, 'v2'),
      sealed.replace(/^sv1/, 'SV1'),
      'JBSWY3DPEHPK3PXP',
      '',
      `sv1.${k.currentKeyId}`,
      `${sealed}.x`,
      sealed.replace(/^sv1\.[0-9a-f]{16}/, `sv1.${'G'.repeat(16)}`),
      sealed.replace(/^sv1\.[0-9a-f]{16}/, `sv1.${k.currentKeyId.toUpperCase().replace(/[0-9]/g, 'A')}`),
      sealed.replace(/^(sv1\.[0-9a-f]{16}\.)[A-Za-z0-9_-]{16}/, '$1AAAA'),
      sealed.replace(/^(sv1\.[0-9a-f]{16}\.[A-Za-z0-9_-]{16}\.)[A-Za-z0-9_-]{22}/, '$1AAAA'),
      sealed.replace(/\.([A-Za-z0-9_-]*)$/, '.$1='),
      null,
      undefined,
      42,
      Buffer.from(sealed),
    ];
    for (const value of bad) {
      expect(reasonOf(() => openValue(k, value as string, CTX))).toEqual({ reason: 'malformed' });
    }
  });

  it('never quotes the value, the sealed text or the owner, and has no cause', () => {
    const owner = 'owner-4f2a';
    const sealed = sealValue(k, SECRET, { ...CTX, owner });
    const failures = [
      () => openValue(k, sealed, { ...CTX, owner: 'owner-other' }),
      () => openValue(k, flip(sealed, 4), { ...CTX, owner }),
      () => openValue(keyring(), sealed, { ...CTX, owner }),
      () => openValue(k, `${sealed} `, { ...CTX, owner }),
      () => resealValue(keyring(), sealed, { ...CTX, owner }),
    ];
    for (const fail of failures) {
      const error = unreadable(fail);
      expect(error.code).toBe('SECRET_UNREADABLE');
      expect(error.cause).toBeUndefined();
      expect(error.ref).toBe('app-totp-v1');
      for (const text of [error.message, String(error), inspect(error), JSON.stringify(error)]) {
        expect(text).not.toContain(SECRET);
        expect(text).not.toContain(sealed);
        expect(text).not.toContain(sealed.split('.')[4] ?? '');
        expect(text).not.toContain('owner-');
      }
    }
  });

  it('names the purpose and the setting in ref', () => {
    const sealed = sealValue(k, 'v', { ...CTX, name: 'api' });
    expect(unreadable(() => openValue(k, sealed, { ...CTX, name: 'other' })).ref).toBe('app-totp-v1/other');
  });

  it('isSealedValue matches only the exact shape', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(isSealedValue(sealed)).toBe(true);
    expect(isSealedValue(sealValue(k, '', CTX))).toBe(true);
    for (const value of [
      'JBSWY3DPEHPK3PXP',
      'v2.a.b.c',
      null,
      undefined,
      1,
      {},
      `${sealed} `,
      `x${sealed}`,
    ]) {
      expect(isSealedValue(value)).toBe(false);
    }
  });

  it('lists its reasons', () => {
    expect(SEALED_VALUE_UNREADABLE_REASONS).toEqual(['malformed', 'unknown_key', 'not_openable']);
  });

  it('resealValue keeps a value under the current key unchanged', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(resealValue(k, sealed, CTX)).toBe(sealed);
  });

  it('resealValue moves a value from a previous key to the current one', () => {
    const old = randomBytes(32);
    const sealed = sealValue(keyring(old), 'v', CTX);
    const ring = keyring(randomBytes(32), [old]);
    const resealed = resealValue(ring, sealed, CTX);
    expect(resealed.split('.')[1]).toBe(ring.currentKeyId);
    expect(openValue(ring, resealed, CTX)).toBe('v');
  });

  it('resealValue fails like openValue', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(reasonOf(() => resealValue(k, sealed, { ...CTX, owner: 'x' }))).toEqual({
      reason: 'not_openable',
      keyId: k.currentKeyId,
    });
    const other = keyring();
    expect(reasonOf(() => resealValue(other, sealed, CTX))).toEqual({
      reason: 'unknown_key',
      keyId: k.currentKeyId,
    });
    expect(reasonOf(() => resealValue(k, `${sealed} `, CTX))).toEqual({ reason: 'malformed' });
  });

  it('resealValue does not keep a current-key value that does not open', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(reasonOf(() => resealValue(k, flip(sealed, 4), CTX))).toEqual({
      reason: 'not_openable',
      keyId: k.currentKeyId,
    });
  });

  it('leaves the errors of the resolver without a reason', () => {
    const error = new SecretUnreadableError('ref');
    expect(error.reason).toBeUndefined();
    expect(error.keyId).toBeUndefined();
    expect(Object.keys(error)).not.toContain('reason');
  });
});
