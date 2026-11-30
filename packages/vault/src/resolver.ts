import type { AttachableCredential } from '@carnaby/safe-fetch';
import { describeRequestTarget, httpBindingMatches } from './binding/http.ts';
import { describeSecretBinding, smtpBindingMatches } from './binding/smtp.ts';
import type { SecretBinding } from './binding/types.ts';
import type { Keyring } from './cipher.ts';
import {
  SecretBindingError,
  SecretNotFoundError,
  SecretsDisabledError,
  SecretUnreadableError,
} from './errors.ts';
import { rememberSecretValue } from './redaction.ts';

/**
 * Whether a binding read back from a store has the shape its type promises. A store can hand back a null, a BLOB or
 * a number from a loose column at run time; such a row is damaged, not a request for another target.
 */
function soundBinding(binding: unknown): binding is SecretBinding {
  if (binding === null || typeof binding !== 'object') {
    return false;
  }
  const b = binding as Record<string, unknown>;
  if (b.kind === 'http') {
    return (
      typeof b.origin === 'string' &&
      typeof b.pathPrefix === 'string' &&
      (b.placement === 'bearer' || b.placement === 'header' || b.placement === 'query') &&
      (b.paramName === null || b.paramName === undefined || typeof b.paramName === 'string')
    );
  }
  if (b.kind === 'smtp') {
    return typeof b.host === 'string' && Number.isInteger(b.port) && typeof b.user === 'string';
  }
  return false;
}

/** One stored secret: metadata, binding and the sealed value, as one read of the application's table. */
export interface SecretRow {
  id: string;
  ref: string;
  /** Owner of the row when one table holds secrets of several users; part of the AAD through `aadFor`. */
  owner?: string;
  revision: number;
  binding: SecretBinding;
  keyId: string;
  sealed: string;
}

/**
 * The application's secret table. `U` is the application's use context (who uses the secret and for what); the
 * resolver only passes it on. Scoping rows to an owner is the store's job.
 */
export interface SecretStore<U> {
  readonly enabled: boolean;
  get(ref: string): Promise<SecretRow | null>;
  /** Called after a value was opened or a binding check passed (last use, a `used` audit; dedupe is the app's). */
  recordUse(row: SecretRow, use: U): Promise<void>;
}

export interface AuditSink<U> {
  /** A secret was asked for a target outside its binding; `target` has no query. */
  useDenied(row: SecretRow, target: string, use: U): Promise<void>;
}

export interface SecretResolverOptions<U> {
  store: SecretStore<U>;
  /** null = vault disabled. */
  keyring: Keyring | null;
  /** The AAD the row was sealed with, usually `secretRowAad` with the application's label. */
  aadFor: (row: SecretRow) => string;
  audit?: AuditSink<U>;
  /**
   * Add every decrypted value to the process redaction set (`sanitize`, `getResolvedSecretValues`); default true.
   * That set is never emptied, so with true every value this resolver ever opened, also of replaced and deleted
   * secrets, stays in memory for the life of the process. Pass false when nothing reads the set, e.g. in a
   * multi-user application that redacts per request only. With false, `sanitize` and `getResolvedSecretValues` do not
   * know the values this resolver opens. Only false turns it off. Per-request redaction does not use the set and works
   * either way.
   */
  rememberValues?: boolean;
}

export interface SmtpTarget {
  host: string;
  port: number;
  user: string | undefined;
}

/**
 * Options of one binding check, a required argument of `resolveForHttp` and `checkHttpUse`: a wrapper around the
 * resolver that forwards three arguments then fails to compile instead of silently dropping the hop's redactor. A
 * caller that drives the resolver itself, without a hop, passes `{}`.
 */
export interface ResolveOptions {
  /**
   * Redacts the refused target in the error and the audit, usually `HopContext.redact`: the values this request sent
   * on earlier hops, which a redirect target may echo. Without it the target is left as given, since it is then the
   * caller's own URL; the process redaction set is never used here, as it would confirm a guess of another owner's
   * value.
   */
  redact?: (text: string) => string;
}

export interface SecretVersion {
  id: string;
  revision: number;
  binding: SecretBinding;
}

/**
 * The only place that decrypts a secret: on every use, without a cache, from the very row whose binding it checked
 * (one read per call), and only for a target matching that binding.
 */
export class SecretResolver<U> {
  readonly #store: SecretStore<U>;
  readonly #keyring: Keyring | null;
  readonly #aadFor: (row: SecretRow) => string;
  readonly #audit: AuditSink<U> | undefined;
  readonly #rememberValues: boolean;

  constructor({ store, keyring, aadFor, audit, rememberValues }: SecretResolverOptions<U>) {
    this.#store = store;
    this.#keyring = keyring;
    this.#aadFor = aadFor;
    this.#audit = audit;
    // Only false turns it off, as in staticHttpCredential.
    this.#rememberValues = rememberValues !== false;
  }

  get enabled(): boolean {
    return this.#store.enabled && this.#keyring !== null;
  }

  async resolveForHttp(
    ref: string,
    url: string,
    use: U,
    options: ResolveOptions,
  ): Promise<AttachableCredential> {
    const { row, keyring } = await this.#read(ref);
    const binding = row.binding;
    if (binding.kind !== 'http' || !httpBindingMatches(binding, url).ok) {
      throw await this.#deny(ref, row, describeRequestTarget(url), use, options?.redact);
    }
    const value = this.#open(ref, row, keyring);
    await this.#store.recordUse(row, use);
    return { placement: binding.placement, paramName: binding.paramName, value };
  }

  async resolveForSmtp(ref: string, target: SmtpTarget, use: U): Promise<{ value: string }> {
    const { row, keyring } = await this.#read(ref);
    const binding = row.binding;
    if (binding.kind !== 'smtp' || !smtpBindingMatches(binding, target)) {
      throw await this.#deny(ref, row, `smtp://${target.user ?? ''}@${target.host}:${target.port}`, use);
    }
    const value = this.#open(ref, row, keyring);
    await this.#store.recordUse(row, use);
    return { value };
  }

  /** Binding check and use record without decrypting, for clients that attach the key themselves. */
  async checkHttpUse(ref: string, url: string, use: U, options: ResolveOptions): Promise<void> {
    const { row, keyring } = await this.#read(ref);
    const binding = row.binding;
    if (binding.kind !== 'http' || !httpBindingMatches(binding, url).ok) {
      throw await this.#deny(ref, row, describeRequestTarget(url), use, options?.redact);
    }
    if (!keyring.knows(row.keyId)) {
      throw new SecretUnreadableError(ref);
    }
    await this.#store.recordUse(row, use);
  }

  /**
   * Identity, revision and binding of the current row, without decrypting or recording a use; null when the vault is
   * disabled or the secret is missing. A deleted and re-created secret starts again at revision 1, so a cache of the
   * value keys on `id` too.
   */
  async getVersion(ref: string): Promise<SecretVersion | null> {
    if (!this.enabled) {
      return null;
    }
    const row = await this.#store.get(ref);
    return row ? { id: row.id, revision: row.revision, binding: row.binding } : null;
  }

  async #read(ref: string): Promise<{ row: SecretRow; keyring: Keyring }> {
    const keyring = this.#keyring;
    if (!this.#store.enabled || keyring === null) {
      throw new SecretsDisabledError();
    }
    const row = await this.#store.get(ref);
    if (!row) {
      throw new SecretNotFoundError(ref);
    }
    if (!soundBinding(row.binding)) {
      throw new SecretUnreadableError(ref);
    }
    return { row, keyring };
  }

  #open(ref: string, row: SecretRow, keyring: Keyring): string {
    let aad: string;
    try {
      aad = this.#aadFor(row);
    } catch {
      // A row whose AAD cannot be built is damaged; the exception may quote its fields, so it is not kept as a cause.
      throw new SecretUnreadableError(ref);
    }
    const value = keyring.open(row.keyId, row.sealed, aad);
    if (value === null) {
      throw new SecretUnreadableError(ref);
    }
    if (this.#rememberValues) {
      rememberSecretValue(value);
    }
    return value;
  }

  /**
   * The target of a redirect comes from the server's `Location`, which can echo a value sent on an earlier hop: the
   * audit and the error get it through `redact`, the redactor of that request. An SMTP target is the application's.
   */
  async #deny(
    ref: string,
    row: SecretRow,
    target: string,
    use: U,
    redact?: (text: string) => string,
  ): Promise<SecretBindingError> {
    const safe = redact ? redact(target) : target;
    await this.#audit?.useDenied(row, safe, use);
    return new SecretBindingError(ref, safe, describeSecretBinding(row.binding));
  }
}
