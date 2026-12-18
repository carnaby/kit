import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';

/** Version prefix of a sealed vault row; a sealed single value (`value.ts`) reuses its body. */
export const SEALED_VERSION = 'v2';
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** A missing or malformed vault key. The message names the setting, never the key. */
export class SecretsKeyConfigError extends Error {
  readonly code = 'SECRETS_KEY_CONFIG';

  constructor(message: string) {
    super(message);
    this.name = 'SecretsKeyConfigError';
  }
}

/** Standard or URL-safe base64 of exactly 32 bytes; null for anything else. */
export function parseSecretsKey(raw: string): Buffer | null {
  const text = raw.trim();
  if (!/^[A-Za-z0-9+/_-]{43}=?$/.test(text)) {
    return null;
  }
  const key = Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  return key.length === KEY_BYTES ? key : null;
}

/** Names a key in the database without revealing anything useful about it: 16 hex of sha256(label ‖ key). */
export function secretsKeyId(key: Buffer, label: string): string {
  return createHash('sha256').update(label).update(key).digest('hex').slice(0, 16);
}

/** Not openable for anything but a string: a store may hand back a BLOB or a null at run time. */
function openWithKey(key: Buffer, sealed: string, aad: string): string | null {
  if (typeof sealed !== 'string') {
    return null;
  }
  const parts = sealed.split('.');
  if (parts.length !== 4 || parts[0] !== SEALED_VERSION) {
    return null;
  }
  const [, ivB64 = '', tagB64 = '', ctB64 = ''] = parts;
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    return null;
  }
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(Buffer.from(ctB64, 'base64url')), decipher.final()]).toString(
      'utf8',
    );
  } catch {
    return null;
  }
}

export interface KeyringOptions {
  current: Buffer;
  previous?: readonly Buffer[];
  /** Domain label of the key id; keep it stable, it is stored with every row. */
  keyIdLabel: string;
}

/**
 * AES-256-GCM keyring for vault values. Key material lives in `#private` fields, so logging, inspecting or
 * serializing a config or runtime object never prints it.
 */
export class Keyring {
  readonly currentKeyId: string;
  readonly #current: Buffer;
  readonly #previous: Map<string, Buffer>;

  constructor({ current, previous = [], keyIdLabel }: KeyringOptions) {
    if (current.length !== KEY_BYTES) {
      throw new SecretsKeyConfigError('Keyring: the current key must be 32 bytes.');
    }
    this.#current = Buffer.from(current);
    this.currentKeyId = secretsKeyId(current, keyIdLabel);
    this.#previous = new Map();
    previous.forEach((key, index) => {
      if (key.length !== KEY_BYTES) {
        throw new SecretsKeyConfigError(`Keyring: previous key ${index + 1} must be 32 bytes.`);
      }
      const id = secretsKeyId(key, keyIdLabel);
      if (id !== this.currentKeyId) {
        this.#previous.set(id, Buffer.from(key));
      }
    });
  }

  get previousKeyIds(): readonly string[] {
    return [...this.#previous.keys()];
  }

  knows(keyId: string): boolean {
    return keyId === this.currentKeyId || this.#previous.has(keyId);
  }

  seal(plaintext: string, aad: string): { keyId: string; sealed: string } {
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.#current, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return {
      keyId: this.currentKeyId,
      sealed: [
        SEALED_VERSION,
        iv.toString('base64url'),
        cipher.getAuthTag().toString('base64url'),
        ciphertext.toString('base64url'),
      ].join('.'),
    };
  }

  /** Plaintext, or null when the key is unknown or data/tag/AAD do not match. */
  open(keyId: string, sealed: string, aad: string): string | null {
    const key = keyId === this.currentKeyId ? this.#current : this.#previous.get(keyId);
    return key ? openWithKey(key, sealed, aad) : null;
  }

  /** For rows stored without a key id: tries the current key first, then the previous ones. */
  openAny(sealed: string, aad: string): string | null {
    for (const key of [this.#current, ...this.#previous.values()]) {
      const value = openWithKey(key, sealed, aad);
      if (value !== null) {
        return value;
      }
    }
    return null;
  }

  toJSON(): { currentKeyId: string } {
    return { currentKeyId: this.currentKeyId };
  }
}

export function isV2Sealed(value: string): boolean {
  return typeof value === 'string' && value.startsWith(`${SEALED_VERSION}.`);
}

export interface KeyringEnvOptions {
  /** Value of the current key variable, e.g. `process.env.APP_SECRETS_KEY`. */
  current: string | undefined;
  /** Comma-separated previous keys, e.g. `process.env.APP_SECRETS_KEY_PREVIOUS`. */
  previous: string | undefined;
  /** Name of the current key variable, used in error messages; the previous one is `<envName>_PREVIOUS`. */
  envName: string;
  keyIdLabel: string;
}

/** null = vault disabled (no key). Throws {@link SecretsKeyConfigError} for a malformed key. */
export function keyringFromEnv({
  current,
  previous,
  envName,
  keyIdLabel,
}: KeyringEnvOptions): Keyring | null {
  const raw = current?.trim();
  if (!raw) {
    return null;
  }
  const currentKey = parseSecretsKey(raw);
  if (!currentKey) {
    throw new SecretsKeyConfigError(
      `${envName} must be 32 bytes encoded as base64 or base64url (for example \`openssl rand -base64 32\`).`,
    );
  }
  const previousKeys = (previous ?? '')
    .split(',')
    .map((entry, index) => ({ entry: entry.trim(), position: index + 1 }))
    .filter(({ entry }) => entry.length > 0)
    .map(({ entry, position }) => {
      const key = parseSecretsKey(entry);
      if (!key) {
        throw new SecretsKeyConfigError(
          `${envName}_PREVIOUS: entry ${position} is not a 32-byte key in base64 or base64url.`,
        );
      }
      return key;
    });
  return new Keyring({ current: currentKey, previous: previousKeys, keyIdLabel });
}
