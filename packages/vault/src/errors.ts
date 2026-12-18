/** The application has no secret under this reference. */
export class SecretNotFoundError extends Error {
  readonly code = 'SECRET_NOT_FOUND';
  readonly ref: string;

  constructor(ref: string) {
    super(`Secret \`${ref}\` does not exist.`);
    this.name = 'SecretNotFoundError';
    this.ref = ref;
  }
}

/** Why a sealed value (`openValue`, `resealValue`) could not be opened. */
export const SEALED_VALUE_UNREADABLE_REASONS = ['malformed', 'unknown_key', 'not_openable'] as const;
export type SealedValueUnreadableReason = (typeof SEALED_VALUE_UNREADABLE_REASONS)[number];

function rowMessage(ref: string): string {
  return `Secret \`${ref}\` cannot be decrypted with the configured keys; replace its value.`;
}

/** What an operator should do about a sealed value; never the value, the stored text or the owner. */
function sealedValueMessage(ref: string, reason: SealedValueUnreadableReason, keyId?: string): string {
  if (reason === 'malformed') {
    return `Sealed value \`${ref}\` is not in the sealed format: a plaintext value not migrated yet, or a damaged column.`;
  }
  if (reason === 'unknown_key') {
    const key = keyId ? `the key ${keyId}, which is` : 'a key that is';
    return `Sealed value \`${ref}\` names ${key} not configured: add it to the previous keys.`;
  }
  const under = keyId ? ` under the key ${keyId}` : '';
  return `Sealed value \`${ref}\` does not open${under}: another context, or the stored data changed.`;
}

/**
 * The secret's key is not configured (any more), or its row no longer matches its ciphertext. `reason` and `keyId`
 * are set only for a sealed value (`openValue`, `resealValue`); the key id is not secret.
 */
export class SecretUnreadableError extends Error {
  readonly code = 'SECRET_UNREADABLE';
  readonly ref: string;
  declare readonly reason?: SealedValueUnreadableReason;
  declare readonly keyId?: string;

  constructor(ref: string, details?: { reason: SealedValueUnreadableReason; keyId?: string }) {
    super(details ? sealedValueMessage(ref, details.reason, details.keyId) : rowMessage(ref));
    this.name = 'SecretUnreadableError';
    this.ref = ref;
    if (details) {
      Object.assign(this, { reason: details.reason });
      if (details.keyId !== undefined) {
        Object.assign(this, { keyId: details.keyId });
      }
    }
  }
}

/**
 * A secret asked for a target outside its binding. `target` is origin and path only (or the SMTP server), never a
 * query; `allowed` describes the binding.
 */
export class SecretBindingError extends Error {
  readonly code = 'SECRET_BINDING_MISMATCH';
  readonly ref: string;
  readonly target: string;
  readonly allowed: string;

  constructor(ref: string, target: string, allowed: string) {
    super(`Secret \`${ref}\` does not match the target ${target}; it may only be sent to ${allowed}.`);
    this.name = 'SecretBindingError';
    this.ref = ref;
    this.target = target;
    this.allowed = allowed;
  }
}

/** The vault has no key, so no secret can be used. */
export class SecretsDisabledError extends Error {
  readonly code = 'SECRETS_DISABLED';

  constructor() {
    super('The secret vault is disabled (no key is configured).');
    this.name = 'SecretsDisabledError';
  }
}

export type SecretError =
  | SecretNotFoundError
  | SecretUnreadableError
  | SecretBindingError
  | SecretsDisabledError;

/** Every `code` a `SecretError` can carry. */
export const SECRET_ERROR_CODES = [
  'SECRET_NOT_FOUND',
  'SECRET_UNREADABLE',
  'SECRET_BINDING_MISMATCH',
  'SECRETS_DISABLED',
] as const;
export type SecretErrorCode = (typeof SECRET_ERROR_CODES)[number];

const SECRET_ERROR_CODE_SET: ReadonlySet<string> = new Set(SECRET_ERROR_CODES);

/**
 * By `code`, not `instanceof`: a bundler may put this module into several chunks, each with its own classes. A
 * malformed key (`SecretsKeyConfigError`) is a configuration error, not a secret error.
 */
export function isSecretError(error: unknown): error is SecretError {
  return (
    error instanceof Error &&
    'code' in error &&
    typeof error.code === 'string' &&
    SECRET_ERROR_CODE_SET.has(error.code)
  );
}
