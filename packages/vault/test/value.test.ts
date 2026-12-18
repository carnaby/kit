import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, expectTypeOf, it } from 'vitest';
import {
  getResolvedSecretValues,
  type HttpSecretBinding,
  isSealedValue,
  Keyring,
  openValue,
  resealValue,
  SEALED_VALUE_UNREADABLE_REASONS,
  type SealedValueContext,
  SecretUnreadableError,
  sanitize,
  sealedValueAad,
  sealValue,
  secretRowAad,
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
    for (const value of ['JBSWY3DPEHPK3PXP', 'a.b.c', '😀 ž', 'x'.repeat(4096), SECRET]) {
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

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** The same last character with its lowest bit flipped: base64url that decodes to the same bytes when the bit is padding. */
function flipLastBit(part: string): string {
  const last = part[part.length - 1] ?? 'A';
  return part.slice(0, -1) + (B64URL[B64URL.indexOf(last) ^ 1] ?? 'A');
}

function withPart(sealed: string, index: number, change: (part: string) => string): string {
  const parts = sealed.split('.');
  parts[index] = change(parts[index] ?? '');
  return parts.join('.');
}

describe('sealed values after review', () => {
  const k = keyring();

  it('refuses an empty value', () => {
    expect(() => sealValue(k, '', CTX)).toThrow(VALUE_ERROR);
  });

  it('accepts only the canonical spelling of each part', () => {
    const one = sealValue(k, 'a', CTX); // 1 byte: 2 characters, 4 padding bits
    const two = sealValue(k, 'ab', CTX); // 2 bytes: 3 characters, 2 padding bits
    const three = sealValue(k, 'abc', CTX); // 3 bytes: 4 characters, no padding
    const altered = [
      `${three}A`,
      `${three}AA`.slice(0, -1),
      withPart(one, 4, flipLastBit),
      withPart(two, 4, flipLastBit),
      withPart(three, 3, flipLastBit),
      withPart(three, 2, (iv) => `${iv}A`),
      withPart(three, 3, (tag) => `${tag}A`),
    ];
    for (const sealed of altered) {
      expect(isSealedValue(sealed), sealed).toBe(false);
      expect(reasonOf(() => openValue(k, sealed, CTX))).toEqual({ reason: 'malformed' });
      expect(reasonOf(() => resealValue(k, sealed, CTX))).toEqual({ reason: 'malformed' });
    }
    for (const sealed of [one, two, three, sealValue(k, 'x'.repeat(31), CTX)]) {
      expect(isSealedValue(sealed)).toBe(true);
    }
  });

  it('isSealedValue is false for a Buffer or a String object holding a sealed value', () => {
    const sealed = sealValue(k, 'v', CTX);
    expect(isSealedValue(Buffer.from(sealed))).toBe(false);
    expect(isSealedValue(new String(sealed))).toBe(false);
  });

  it('refuses a context field that is not a string', () => {
    expect(() => sealedValueAad({ ...CTX, owner: 42 as unknown as string })).toThrow(CONTEXT_ERROR);
    expect(() => sealedValueAad({ ...CTX, name: 7 as unknown as string })).toThrow(CONTEXT_ERROR);
  });

  it('never quotes the context or the value in a TypeError', () => {
    const owner = `owner-secret${NUL}`;
    const value = `value-secret${LONE_LOW}`;
    const errors: unknown[] = [];
    for (const fn of [
      () => sealedValueAad({ ...CTX, owner }),
      () => sealValue(k, 'v', { ...CTX, name: `name-secret${DEL}` }),
      () => sealValue(k, value, CTX),
    ]) {
      try {
        fn();
      } catch (error) {
        errors.push(error);
      }
    }
    expect(errors).toHaveLength(3);
    for (const error of errors) {
      expect(String(error)).not.toMatch(/secret/);
      expect(inspect(error)).not.toMatch(/-secret/);
    }
  });

  it('explains each reason in the message, with the key id and without the old advice', () => {
    const sealed = sealValue(k, SECRET, CTX);
    const other = keyring();
    const malformed = unreadable(() => openValue(k, 'JBSWY3DPEHPK3PXP', CTX));
    const unknown = unreadable(() => openValue(other, sealed, CTX));
    const notOpenable = unreadable(() => openValue(k, sealed, { ...CTX, owner: 'user-2' }));
    expect(malformed.message).toBe(
      'Sealed value `app-totp-v1` is not in the sealed format: a plaintext value not migrated yet, or a damaged column.',
    );
    expect(unknown.message).toBe(
      `Sealed value \`app-totp-v1\` names the key ${k.currentKeyId}, which is not configured: add it to the previous keys.`,
    );
    expect(notOpenable.message).toBe(
      `Sealed value \`app-totp-v1\` does not open under the key ${k.currentKeyId}: another context, or the stored data changed.`,
    );
    expect(new SecretUnreadableError('ref').message).toBe(
      'Secret `ref` cannot be decrypted with the configured keys; replace its value.',
    );
  });

  it('never opens a vault row as a sealed value, nor a sealed value as a row, under one keyring', () => {
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: 'https://api.example',
      pathPrefix: '/',
      placement: 'bearer',
      paramName: null,
    };
    // The closest a row AAD can come: the value label as the row label, purpose as the id, owner as the ref.
    const rowAad = secretRowAad({
      label: 'carnaby-vault-value-v1',
      id: CTX.purpose,
      ref: CTX.owner,
      binding,
    });
    const row = k.seal(SECRET, rowAad);
    const asValue = `sv1.${row.keyId}.${row.sealed.slice('v2.'.length)}`;
    expect(isSealedValue(asValue)).toBe(true);
    expect(reasonOf(() => openValue(k, asValue, CTX))).toEqual({
      reason: 'not_openable',
      keyId: k.currentKeyId,
    });

    const value = sealValue(k, SECRET, CTX);
    const asRow = `v2.${value.split('.').slice(2).join('.')}`;
    expect(k.open(k.currentKeyId, asRow, rowAad)).toBeNull();
    expect(k.openAny(asRow, rowAad)).toBeNull();
  });

  it('keeps opened values out of the process redaction set', () => {
    const value = `local-only-${randomBytes(8).toString('hex')}`;
    const old = randomBytes(32);
    const sealed = sealValue(keyring(old), value, CTX);
    const ring = keyring(randomBytes(32), [old]);
    expect(openValue(ring, sealed, CTX)).toBe(value);
    expect(openValue(ring, resealValue(ring, sealed, CTX), CTX)).toBe(value);
    expect(getResolvedSecretValues()).not.toContain(value);
    expect(sanitize(`log ${value}`)).toBe(`log ${value}`);
  });
});

describe('sealed values after re-review', () => {
  const k = keyring();

  it('opens and checks a value of 4 MiB', () => {
    const value = 'x'.repeat(4 * 1024 * 1024);
    const sealed = sealValue(k, value, CTX);
    expect(isSealedValue(sealed)).toBe(true);
    expect(openValue(k, sealed, CTX)).toBe(value);
    expect(resealValue(k, sealed, CTX)).toBe(sealed);
  });

  it('calls a long non-canonical value malformed, not a RangeError', () => {
    const sealed = sealValue(k, 'x'.repeat(4 * 1024 * 1024), CTX);
    for (const bad of [
      withPart(sealed, 4, flipLastBit),
      withPart(sealed, 4, (ct) => `${ct}AAA`),
      withPart(sealed, 4, (ct) => `${ct.slice(0, -1)}!`),
    ]) {
      expect(isSealedValue(bad)).toBe(false);
      expect(reasonOf(() => openValue(k, bad, CTX))).toEqual({ reason: 'malformed' });
    }
  });

  it('keeps a string argument a string when it is not sealed', () => {
    const text: string = 'JBSWY3DPEHPK3PXP';
    if (!isSealedValue(text)) {
      expectTypeOf(text).toEqualTypeOf<string>();
      expect(text.length).toBe(16);
    }
  });
});

describe('sealed value messages without a key id', () => {
  it('leaves no hole where the key id would be', () => {
    expect(new SecretUnreadableError('r', { reason: 'unknown_key' }).message).toBe(
      'Sealed value `r` names a key that is not configured: add it to the previous keys.',
    );
    expect(new SecretUnreadableError('r', { reason: 'not_openable' }).message).toBe(
      'Sealed value `r` does not open: another context, or the stored data changed.',
    );
  });
});
