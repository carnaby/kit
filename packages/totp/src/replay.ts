import { createHash } from 'node:crypto';
import { decodeTotpSecret } from './base32.ts';
import { verifyTotp } from './totp.ts';

/**
 * Remembers which time steps were used. `claim` must be atomic: set the key only when it is absent, with an expiry,
 * and resolve `true` only for the caller that set it (Redis: `SET key 1 NX EX ttl` answers `'OK'`). Anything but
 * `true` counts as "already used". A rejection is passed on to the caller of `verifyTotpOnce`.
 */
export interface ReplayStore {
  claim(key: string, ttlSeconds: number): Promise<boolean>;
}

/**
 * How long a used step is remembered: the 3 steps a code is accepted in, plus one for whole seconds and clock skew
 * (`TOTP_PERIOD_SECONDS * (2 * TOTP_WINDOW + 2)`).
 */
export const TOTP_REPLAY_TTL_SECONDS = 120;

function checkOwner(owner: unknown): asserts owner is string {
  if (typeof owner !== 'string' || owner.length === 0) {
    throw new TypeError('TOTP owner: must be a non-empty string');
  }
  for (let i = 0; i < owner.length; i += 1) {
    const code = owner.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new TypeError('TOTP owner: contains a control character');
    }
  }
  if (!owner.isWellFormed()) {
    throw new TypeError('TOTP owner: is not well-formed Unicode');
  }
}

/**
 * `verifyTotp`, and then the matching step is claimed in `replay` for this owner and secret, so each time step is
 * accepted at most once. A wrong code never reaches the store. A store that rejects makes this reject (fail closed).
 * `owner` is the account's stable id (its primary key) in one spelling, never text the user typed: two spellings of
 * one account would each accept the same code once. A missing store or a bad owner is a `TypeError`, whatever the
 * code.
 */
export async function verifyTotpOnce({
  secret,
  code,
  owner,
  replay,
  now,
}: {
  secret: string;
  code: string;
  owner: string;
  replay: ReplayStore;
  now?: Date | number | undefined;
}): Promise<{ step: number } | null> {
  checkOwner(owner);
  if (typeof replay?.claim !== 'function') {
    throw new TypeError('TOTP replay: a ReplayStore with a claim function is required');
  }
  const result = verifyTotp({ secret, code, ...(now === undefined ? {} : { now }) });
  if (!result) {
    return null;
  }
  // A new secret does not inherit the used steps of the old one; the same bytes in another spelling share them.
  const tag = createHash('sha256').update(decodeTotpSecret(secret)).digest('hex').slice(0, 16);
  const claimed = await replay.claim(`totp-used:${tag}:${result.step}:${owner}`, TOTP_REPLAY_TTL_SECONDS);
  return claimed === true ? result : null;
}

const SIZES = new WeakMap<ReplayStore, () => number>();

/**
 * A `ReplayStore` in this process's memory, for tests and for an application with a single process. Expired keys are
 * removed whenever a key is claimed. Several instances of an application need a shared store instead.
 */
export function memoryReplayStore(options: { now?: () => number } = {}): ReplayStore {
  const clock = options.now ?? Date.now;
  const expiries = new Map<string, number>();
  const store: ReplayStore = {
    async claim(key, ttlSeconds) {
      const now = clock();
      for (const [stored, expiry] of expiries) {
        if (expiry <= now) {
          expiries.delete(stored);
        }
      }
      if (expiries.has(key)) {
        return false;
      }
      expiries.set(key, now + ttlSeconds * 1000);
      return true;
    },
  };
  SIZES.set(store, () => expiries.size);
  return store;
}

/** For tests only (not exported from the package): how many keys a memory store holds. */
export function memoryReplayStoreSize(store: ReplayStore): number {
  return SIZES.get(store)?.() ?? 0;
}
