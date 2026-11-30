import { createHash, randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import {
  type HttpSecretBinding,
  isV2Sealed,
  Keyring,
  keyringFromEnv,
  parseSecretsKey,
  type SecretBinding,
  SecretsKeyConfigError,
  type SmtpSecretBinding,
  secretRowAad,
  secretsKeyId,
} from '../src/index.ts';

const LABEL = 'app-secret-v1';
const KEY_ID_LABEL = 'app-secrets-key-id';

const HTTP: HttpSecretBinding = {
  kind: 'http',
  origin: 'https://api.example',
  pathPrefix: '/',
  placement: 'bearer',
  paramName: null,
};
const SMTP: SmtpSecretBinding = {
  kind: 'smtp',
  host: 'smtp.example.com',
  port: 587,
  user: 'robot@example.com',
};

const ROW = { label: LABEL, id: '6f1c9c0e-8a7b-4b8e-9d1f-0c2b3a4d5e6f', ref: 'api-token', binding: HTTP };

function newKey(): Buffer {
  return randomBytes(32);
}

function keyring(current: Buffer = newKey(), previous: readonly Buffer[] = []): Keyring {
  return new Keyring({ current, previous, keyIdLabel: KEY_ID_LABEL });
}

describe('Keyring', () => {
  it('parses base64 and base64url keys of exactly 32 bytes', () => {
    const key = newKey();
    expect(parseSecretsKey(key.toString('base64'))?.equals(key)).toBe(true);
    expect(parseSecretsKey(` ${key.toString('base64url')} `)?.equals(key)).toBe(true);
    expect(parseSecretsKey(randomBytes(31).toString('base64'))).toBeNull();
    expect(parseSecretsKey('not-a-key')).toBeNull();
  });

  it('derives a 16-hex key id from sha256(label ‖ key)', () => {
    const key = newKey();
    const expected = createHash('sha256').update(KEY_ID_LABEL).update(key).digest('hex').slice(0, 16);
    expect(secretsKeyId(key, KEY_ID_LABEL)).toBe(expected);
    expect(secretsKeyId(key, KEY_ID_LABEL)).toMatch(/^[0-9a-f]{16}$/);
    expect(secretsKeyId(key, 'other-label')).not.toBe(expected);
    expect(keyring(key).currentKeyId).toBe(expected);
  });

  it('seals into v2.<iv>.<tag>.<ct> and opens only with the same AAD', () => {
    const cipher = keyring();
    const aad = secretRowAad(ROW);
    expect(aad).toBe(
      'app-secret-v1\n6f1c9c0e-8a7b-4b8e-9d1f-0c2b3a4d5e6f\napi-token\nhttp\nhttps://api.example\n/\nbearer\n\n\n\n',
    );
    const { keyId, sealed } = cipher.seal('top-secret-value', aad);
    expect(keyId).toBe(cipher.currentKeyId);
    expect(sealed).toMatch(/^v2\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]+$/);
    expect(isV2Sealed(sealed)).toBe(true);
    expect(cipher.open(keyId, sealed, aad)).toBe('top-secret-value');

    expect(cipher.open(keyId, sealed, secretRowAad({ ...ROW, id: 'other-row' }))).toBeNull();
    expect(
      cipher.open(
        keyId,
        sealed,
        secretRowAad({ ...ROW, binding: { ...HTTP, origin: 'https://evil.example' } }),
      ),
    ).toBeNull();
    expect(
      cipher.open(
        keyId,
        sealed,
        secretRowAad({ ...ROW, binding: { ...HTTP, placement: 'query', paramName: 'k' } }),
      ),
    ).toBeNull();
    const [v, iv, tag, ct] = sealed.split('.');
    const flipped = `${v}.${iv}.${tag}.${(ct ?? '').startsWith('A') ? `B${(ct ?? '').slice(1)}` : `A${(ct ?? '').slice(1)}`}`;
    expect(cipher.open(keyId, flipped, aad)).toBeNull();
    expect(cipher.open('0000000000000000', sealed, aad)).toBeNull();
    expect(cipher.open(keyId, 'v1.a.b.c', aad)).toBeNull();
  });

  it('treats a sealed value that is not a string as not openable', () => {
    const cipher = keyring();
    const { keyId, sealed } = cipher.seal('top-secret-value', 'aad');
    // A BLOB read back from a non-STRICT SQLite TEXT column comes back as bytes.
    for (const odd of [new TextEncoder().encode(sealed), Buffer.from(sealed), 42, null, undefined, {}]) {
      const value = odd as unknown as string;
      expect(cipher.open(keyId, value, 'aad'), String(odd)).toBeNull();
      expect(cipher.openAny(value, 'aad'), String(odd)).toBeNull();
      expect(isV2Sealed(value), String(odd)).toBe(false);
    }
  });

  it('opens rows sealed under a previous key and reseals under the current one', () => {
    const oldKey = newKey();
    const sealedOld = keyring(oldKey).seal('rotate-me', 'aad');
    const rotated = keyring(newKey(), [oldKey]);
    expect(rotated.knows(sealedOld.keyId)).toBe(true);
    expect(rotated.previousKeyIds).toEqual([sealedOld.keyId]);
    expect(rotated.open(sealedOld.keyId, sealedOld.sealed, 'aad')).toBe('rotate-me');
    expect(rotated.openAny(sealedOld.sealed, 'aad')).toBe('rotate-me');
    expect(rotated.openAny(sealedOld.sealed, 'other-aad')).toBeNull();
    expect(rotated.seal('rotate-me', 'aad').keyId).toBe(rotated.currentKeyId);
    expect(keyring().knows(sealedOld.keyId)).toBe(false);
  });

  it('never prints key material when inspected or serialized', () => {
    const key = newKey();
    const oldKey = newKey();
    const cipher = keyring(key, [oldKey]);
    for (const printed of [inspect(cipher, { depth: 8, showHidden: true }), inspect(cipher)]) {
      expect(printed).not.toContain('<Buffer');
      for (const secret of [key, oldKey]) {
        const hex = secret.toString('hex');
        expect(printed).not.toContain(hex);
        expect(printed).not.toContain((hex.match(/../g) ?? []).join(' '));
        expect(printed).not.toContain(secret.toString('base64'));
      }
    }
    expect(JSON.stringify(cipher)).toBe(JSON.stringify({ currentKeyId: cipher.currentKeyId }));
  });

  it('prints no key material', () => {
    const kr = new Keyring({ current: randomBytes(32), keyIdLabel: 'l' });
    expect(JSON.stringify(kr)).toBe(JSON.stringify({ currentKeyId: kr.currentKeyId }));
    expect(Object.keys(kr)).not.toContain('current');
  });

  it('copies the keys it is given', () => {
    const key = newKey();
    const cipher = keyring(key);
    const { sealed } = cipher.seal('value', 'aad');
    key.fill(0);
    expect(cipher.open(cipher.currentKeyId, sealed, 'aad')).toBe('value');
  });

  it('refuses keys that are not 32 bytes without echoing them', () => {
    const short = Buffer.from('short-key-material-0123456789');
    for (const build of [
      () => keyring(short),
      () => keyring(newKey(), [newKey(), short]),
      () => keyring(randomBytes(33)),
    ]) {
      let caught: unknown;
      try {
        build();
      } catch (error) {
        caught = error;
      }
      expect(caught).toBeInstanceOf(SecretsKeyConfigError);
      expect((caught as SecretsKeyConfigError).code).toBe('SECRETS_KEY_CONFIG');
      expect((caught as Error).name).toBe('SecretsKeyConfigError');
      expect(String(caught)).not.toContain(short.toString('utf8'));
    }
    expect(() => keyring(newKey(), [newKey(), short])).toThrow(/previous key 2/);
  });
});

function expectConfigError(env: Parameters<typeof keyringFromEnv>[0], raw: string, message: RegExp): void {
  let caught: unknown;
  try {
    keyringFromEnv(env);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(SecretsKeyConfigError);
  expect((caught as SecretsKeyConfigError).code).toBe('SECRETS_KEY_CONFIG');
  expect(String(caught)).toMatch(message);
  expect(String(caught)).not.toContain(raw);
  expect(JSON.stringify(caught)).not.toContain(raw);
}

const ENV = { envName: 'APP_SECRETS_KEY', keyIdLabel: KEY_ID_LABEL };

describe('keyringFromEnv', () => {
  it('returns null (vault disabled) without APP_SECRETS_KEY', () => {
    expect(keyringFromEnv({ ...ENV, current: undefined, previous: undefined })).toBeNull();
    expect(keyringFromEnv({ ...ENV, current: '   ', previous: undefined })).toBeNull();
  });

  it('refuses an invalid key without echoing it', () => {
    const raw = 'definitely-not-32-bytes-of-base64';
    expectConfigError({ ...ENV, current: raw, previous: undefined }, raw, /APP_SECRETS_KEY/);
  });

  it('refuses a bad previous key without echoing it and numbers it by original position', () => {
    const raw = 'bad-previous-entry-not-a-key';
    const current = newKey().toString('base64');
    expectConfigError({ ...ENV, current, previous: `,,${raw}` }, raw, /APP_SECRETS_KEY_PREVIOUS: entry 3 /);
  });

  it('tolerates empty entries, spaces and the current key in APP_SECRETS_KEY_PREVIOUS', () => {
    const currentKey = newKey();
    const previousKey = newKey();
    const current = currentKey.toString('base64');
    const cipher = keyringFromEnv({
      ...ENV,
      current,
      previous: ` ${previousKey.toString('base64url')},, ${current} ,`,
    });
    expect(cipher?.currentKeyId).toBe(secretsKeyId(currentKey, KEY_ID_LABEL));
    expect(cipher?.previousKeyIds).toEqual([secretsKeyId(previousKey, KEY_ID_LABEL)]);
    expect(() => keyringFromEnv({ ...ENV, current, previous: 'bad' })).toThrow(/APP_SECRETS_KEY_PREVIOUS/);
  });

  it('uses the key id label it is given', () => {
    const key = newKey();
    const cipher = keyringFromEnv({
      ...ENV,
      keyIdLabel: 'other-label',
      current: key.toString('base64'),
      previous: '',
    });
    expect(cipher?.currentKeyId).toBe(secretsKeyId(key, 'other-label'));
  });
});

describe('secretRowAad', () => {
  it('binds the ciphertext to its row and binding (AAD)', () => {
    const cipher = keyring();
    const rowA = { label: LABEL, id: 'id-a', ref: 'a-key', binding: HTTP };
    const rowB = { label: LABEL, id: 'id-b', ref: 'b-key', binding: HTTP };
    const a = cipher.seal('value-a', secretRowAad(rowA));
    // The sealed value copied to another row does not open there.
    expect(cipher.open(a.keyId, a.sealed, secretRowAad(rowB))).toBeNull();
    // Changing the row's binding makes its own value unreadable.
    expect(
      cipher.open(
        a.keyId,
        a.sealed,
        secretRowAad({ ...rowA, binding: { ...HTTP, origin: 'https://evil.example' } }),
      ),
    ).toBeNull();
    expect(cipher.open(a.keyId, a.sealed, secretRowAad(rowA))).toBe('value-a');
  });

  it('lays out an smtp binding with empty http fields and the port as a decimal', () => {
    expect(secretRowAad({ label: LABEL, id: 's1', ref: 'smtp-password', binding: SMTP })).toBe(
      'app-secret-v1\ns1\nsmtp-password\nsmtp\n\n\n\n\nsmtp.example.com\n587\nrobot@example.com',
    );
    expect(
      secretRowAad({
        label: LABEL,
        id: 's1',
        ref: 'k',
        binding: { ...HTTP, placement: 'header', paramName: 'X-Api-Key' },
      }).split('\n'),
    ).toEqual([LABEL, 's1', 'k', 'http', 'https://api.example', '/', 'header', 'X-Api-Key', '', '', '']);
  });

  it('puts the owner right after the id and changes the AAD', () => {
    const base = { label: 'app-secret-v1', id: 's1', ref: 'k', binding: HTTP };
    expect(
      secretRowAad({ ...base, owner: 'u1' })
        .split('\n')
        .slice(0, 4),
    ).toEqual(['app-secret-v1', 's1', 'u1', 'k']);
    expect(secretRowAad({ ...base, owner: 'u1' })).not.toBe(secretRowAad({ ...base, owner: 'u2' }));
    expect(secretRowAad({ ...base, owner: 'u1' })).not.toBe(secretRowAad(base));
    expect(secretRowAad({ ...base, owner: undefined })).toBe(secretRowAad(base));
  });

  it.each(['a\nb', 'a\rb', 'a\u0000b'])('refuses a control character in an AAD field', (bad) =>
    expect(() => secretRowAad({ label: 'l', id: bad, ref: 'k', binding: HTTP })).toThrow(TypeError),
  );

  it.each([
    ['label', { label: 'l\u001f' }],
    ['id', { id: 'i\td' }],
    ['owner', { owner: 'u\n1' }],
    ['ref', { ref: 'k\u007f' }],
    ['origin', { binding: { ...HTTP, origin: 'https://a.example\n/' } }],
    ['pathPrefix', { binding: { ...HTTP, pathPrefix: '/a\r\n' } }],
    ['paramName', { binding: { ...HTTP, placement: 'header', paramName: 'X-K\n' } }],
    ['smtp host', { binding: { ...SMTP, host: 'smtp.example.com\n' } }],
    ['smtp user', { binding: { ...SMTP, user: 'robot\n@example.com' } }],
  ] as const)('refuses a control character in the %s field without quoting it', (_name, patch) => {
    const fields = { label: 'l', id: 'i', ref: 'k', binding: HTTP as SecretBinding, ...patch };
    let caught: unknown;
    try {
      secretRowAad(fields);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(TypeError);
    expect((caught as Error).message).toBe('AAD field contains a control character');
  });

  it.each([
    ['high', 'label', { label: 'l\uD800' }],
    ['high', 'id', { id: 'i\uD800d' }],
    ['low', 'id', { id: 'i\uDC00d' }],
    ['high', 'ref', { ref: 'k\uDBFF' }],
    ['low', 'ref', { ref: '\uDFFFk' }],
    ['high', 'owner', { owner: 'u\uD83D' }],
    ['low', 'owner', { owner: 'u\uDE00' }],
    ['high', 'smtp user', { binding: { ...SMTP, user: 'robot\uD800@example.com' } }],
    ['low', 'smtp user', { binding: { ...SMTP, user: 'robot\uDC00@example.com' } }],
  ] as const)('refuses a lone %s surrogate in the %s field without quoting it', (_half, _name, patch) => {
    const fields = { label: 'l', id: 'i', ref: 'k', binding: HTTP as SecretBinding, ...patch };
    let caught: unknown;
    try {
      secretRowAad(fields);
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(TypeError);
    expect((caught as Error).message).toBe('AAD field is not well-formed Unicode');
  });

  it('accepts a well-formed surrogate pair and keeps distinct lone surrogates from colliding', () => {
    const base = { label: 'l', id: 'i', binding: HTTP };
    expect(secretRowAad({ ...base, ref: 'k😀' }).split('\n')[2]).toBe('k\u{1F600}');
    // Both would encode to the same UTF-8 bytes (U+FFFD); refusing them keeps the AAD injective.
    expect(() => secretRowAad({ ...base, ref: 'a\uD800' })).toThrow(TypeError);
    expect(() => secretRowAad({ ...base, ref: 'a\uDBFF' })).toThrow(TypeError);
  });

  it('refuses an unknown binding kind', () => {
    const binding = { ...HTTP, kind: 'ftp' } as unknown as SecretBinding;
    expect(() => secretRowAad({ label: 'l', id: 'i', ref: 'k', binding })).toThrow(TypeError);
  });
});
