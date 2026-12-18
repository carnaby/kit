import type { Keyring } from './cipher.ts';
import { type SealedValueUnreadableReason, SecretUnreadableError } from './errors.ts';

/** Where a sealed value belongs: copying it to another purpose, owner or name makes it unreadable. */
export interface SealedValueContext {
  /** Domain label of the application's values, e.g. `app-totp-v1`; keep it stable, every sealed value depends on it. */
  purpose: string;
  /** The user or tenant the value belongs to, in one spelling: the vault does not normalise it. */
  owner: string;
  /** The setting, when one owner has several values of the same purpose. */
  name?: string;
}

const AAD_LABEL = 'carnaby-vault-value-v1';
const PREFIX = 'sv1';
const ROW_PREFIX = 'v2';
/** sv1.<key id: 16 hex>.<IV: 12 bytes>.<tag: 16 bytes>.<ciphertext>, all base64url without padding. */
const SHAPE = /^sv1\.([0-9a-f]{16})\.([A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]*)$/;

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
  return typeof text === 'string' && SHAPE.test(text);
}

/** Seals `value` under the keyring's current key for `context`, as one string for one text column. */
export function sealValue(keyring: Keyring, value: string, context: SealedValueContext): string {
  const aad = sealedValueAad(context);
  if (typeof value !== 'string' || !value.isWellFormed()) {
    throw new TypeError('sealValue: the value must be a well-formed string');
  }
  const { keyId, sealed } = keyring.seal(value, aad);
  return `${PREFIX}.${keyId}.${sealed.slice(ROW_PREFIX.length + 1)}`;
}

function open(
  keyring: Keyring,
  sealed: string,
  context: SealedValueContext,
): { keyId: string; value: string; aad: string } {
  const aad = sealedValueAad(context);
  const fail = (reason: SealedValueUnreadableReason, keyId?: string): never => {
    throw new SecretUnreadableError(refOf(context), keyId === undefined ? { reason } : { reason, keyId });
  };
  const match = typeof sealed === 'string' ? SHAPE.exec(sealed) : null;
  if (!match) {
    return fail('malformed');
  }
  const [, keyId = '', body = ''] = match;
  if (!keyring.knows(keyId)) {
    return fail('unknown_key', keyId);
  }
  const value = keyring.open(keyId, `${ROW_PREFIX}.${body}`, aad);
  if (value === null) {
    return fail('not_openable', keyId);
  }
  return { keyId, value, aad };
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
