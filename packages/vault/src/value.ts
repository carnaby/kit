import { type Keyring, SEALED_VERSION } from './cipher.ts';
import { type SealedValueUnreadableReason, SecretUnreadableError } from './errors.ts';

/** Where a sealed value belongs: copying it to another purpose, owner or name makes it unreadable. */
export interface SealedValueContext {
  /**
   * One label per kind of value (per column), e.g. `app-totp-v1`; keep it stable, every sealed value depends on it.
   * `purpose` and `name` appear in `ref` and in error messages: put nothing private in them.
   */
  purpose: string;
  /** The user or tenant the value belongs to, in one spelling: the vault does not normalise it. */
  owner: string;
  /** The setting, when one owner has several values of the same purpose. */
  name?: string;
}

const AAD_LABEL = 'carnaby-vault-value-v1';
const PREFIX = 'sv1';
/**
 * sv1.<key id: 16 hex>.<IV: 12 bytes>.<tag: 16 bytes>.<ciphertext: 1 byte or more>, all base64url without padding.
 * The tag's last character carries 4 padding bits, which must be zero (`[AQgw]`); the ciphertext's end is checked by
 * `canonicalEnd`. No repeated group: a long value must not exhaust the regex engine's stack.
 */
const SHAPE = /^sv1\.([0-9a-f]{16})\.([A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{21}[AQgw]\.([A-Za-z0-9_-]+))$/;
/** True when the last character of a base64url text has zero padding bits, so the text is the canonical spelling. */
function canonicalEnd(text: string): boolean {
  const last = text.charAt(text.length - 1);
  switch (text.length % 4) {
    case 0:
      return true;
    case 2:
      return 'AQgw'.includes(last);
    case 3:
      return 'AEIMQUYcgkosw048'.includes(last);
    default:
      return false; // a lone character never encodes a whole byte
  }
}

/** The key id and the `v2` body of a sealed value, or null for any other text. */
function parse(text: unknown): { keyId: string; body: string } | null {
  if (typeof text !== 'string') {
    return null;
  }
  const match = SHAPE.exec(text);
  if (!match) {
    return null;
  }
  const [, keyId = '', body = '', ciphertext = ''] = match;
  return canonicalEnd(ciphertext) ? { keyId, body } : null;
}

function checkField(name: string, value: unknown, required: boolean): void {
  if (typeof value !== 'string') {
    throw new TypeError(`Sealed value context: ${name} must be a string`);
  }
  if (required && value.length === 0) {
    throw new TypeError(`Sealed value context: ${name} must not be empty`);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new TypeError(`Sealed value context: ${name} contains a control character`);
    }
  }
  // A lone surrogate is encoded as U+FFFD, so two different fields could give the same AAD bytes.
  if (!value.isWellFormed()) {
    throw new TypeError(`Sealed value context: ${name} is not well-formed Unicode`);
  }
}

/**
 * AAD of a sealed value: `carnaby-vault-value-v1`, purpose, owner and name (empty when absent), joined with `\n`.
 * The label keeps it apart from `secretRowAad`, whose row label must never be `carnaby-vault-value-v1`.
 */
export function sealedValueAad({ purpose, owner, name }: SealedValueContext): string {
  checkField('purpose', purpose, true);
  checkField('owner', owner, true);
  checkField('name', name ?? '', false);
  return [AAD_LABEL, purpose, owner, name ?? ''].join('\n');
}

function refOf({ purpose, name }: SealedValueContext): string {
  return name ? `${purpose}/${name}` : purpose;
}

/** True only for the exact shape `sealValue` writes; a plaintext value or a vault row (`v2.`) is false. */
export function isSealedValue(text: unknown): boolean {
  return parse(text) !== null;
}

/**
 * Seals `value` under the keyring's current key for `context`, as one string for one text column. An empty value is
 * refused: an empty result of `openValue` would read as "no value".
 */
export function sealValue(keyring: Keyring, value: string, context: SealedValueContext): string {
  const aad = sealedValueAad(context);
  if (typeof value !== 'string' || value.length === 0 || !value.isWellFormed()) {
    throw new TypeError('sealValue: the value must be a non-empty, well-formed string');
  }
  const { keyId, sealed } = keyring.seal(value, aad);
  return `${PREFIX}.${keyId}.${sealed.slice(SEALED_VERSION.length + 1)}`;
}

function open(
  keyring: Keyring,
  sealed: string,
  context: SealedValueContext,
): { keyId: string; value: string } {
  const aad = sealedValueAad(context);
  const fail = (reason: SealedValueUnreadableReason, keyId?: string): never => {
    throw new SecretUnreadableError(refOf(context), keyId === undefined ? { reason } : { reason, keyId });
  };
  const parsed = parse(sealed);
  if (!parsed) {
    return fail('malformed');
  }
  const { keyId, body } = parsed;
  if (!keyring.knows(keyId)) {
    return fail('unknown_key', keyId);
  }
  const value = keyring.open(keyId, `${SEALED_VERSION}.${body}`, aad);
  if (value === null) {
    return fail('not_openable', keyId);
  }
  return { keyId, value };
}

/**
 * The value sealed by `sealValue` for this context. Never returns an empty stand-in: anything that does not open
 * throws `SecretUnreadableError` with `reason` (`malformed`, `unknown_key`, `not_openable`) and, when known, `keyId`.
 * A bad context throws a `TypeError` first. The value does not join the process redaction set.
 */
export function openValue(keyring: Keyring, sealed: string, context: SealedValueContext): string {
  return open(keyring, sealed, context).value;
}

/** The same value under the current key: unchanged when it already is, resealed otherwise. Fails like `openValue`. */
export function resealValue(keyring: Keyring, sealed: string, context: SealedValueContext): string {
  const { keyId, value } = open(keyring, sealed, context);
  return keyId === keyring.currentKeyId ? sealed : sealValue(keyring, value, context);
}
