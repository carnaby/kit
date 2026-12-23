import { createClock } from './clock.ts';
import { Gate, type Slot } from './gate.ts';
import { KnownPairs } from './known-pairs.ts';
import { retryAfterSeconds } from './limiter.ts';
import { widerNetwork } from './net.ts';
import { digest, type Hit, type Refusal, type StoreWindow, WindowStore } from './store.ts';

/** Failures allowed in any 15 minutes and in any 24 hours. */
export interface LoginLimits {
  per15Minutes?: number;
  perDay?: number;
}

/** Every setting can only make the guard stricter than its default. */
export interface LoginGuardOptions {
  /** Failures of one client over all accounts: at most, and by default, 5 and 20. An IPv6 /48 gets four times that. */
  client?: LoginLimits;
  /** Failures on one account from clients it does not know: at most, and by default, 20 and 100. */
  account?: LoginLimits;
  /** How many checks run at a time: 1 to 16, 4 by default. */
  maxConcurrent?: number;
  /** Milliseconds, for tests. The default does not follow the system time. */
  now?: () => number;
}

export type LoginAttempt =
  | {
      allowed: false;
      /** Whole seconds, at least 1, for a `Retry-After` header. */
      retryAfterSeconds: number;
      /** For your log only. Tell the user the same thing whatever it is. */
      reason: 'client' | 'account' | 'busy' | 'full';
      /** Does nothing; it lets `using attempt = await guard.begin(...)` work for a refusal too. */
      [Symbol.dispose](): void;
    }
  | {
      allowed: true;
      /** The sign-in is complete: gives this attempt back and remembers the client for the account. */
      succeeded(): void;
      /** This step was right, but another one follows: gives this attempt back and remembers nothing. */
      passed(): void;
      /** Keeps the attempt counted. */
      failed(): void;
      /** `failed()`, unless there was an outcome already. */
      [Symbol.dispose](): void;
    };

export interface LoginGuard {
  /**
   * Counts an attempt and waits for a place to check it. Call it before every check of a password or a code, and
   * report the outcome; only the first outcome counts. `client` is a key from `createClientKey`; `account` is the name
   * the user typed or the account's id, whether the account exists or not.
   */
  begin(who: { client: string; account: string }): Promise<LoginAttempt>;
  /**
   * After the owner proved who they are and set a new password: forgets the clients and the failures of the account.
   * `client` is where the owner did it from; it is known from now on.
   */
  resetAccount(who: { account: string; client?: string }): void;
}

const PREFIX = 'Login guard: ';
const MAX_KEYS = 50_000;
const NETWORK_FACTOR = 4;

function wholeNumber(value: unknown, name: string, fallback: number, most: number): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > most) {
    throw new TypeError(`${PREFIX}${name} must be a whole number from 1 to ${most}`);
  }
  return value as number;
}

function readLimits(limits: unknown, name: string, quarter: number, day: number, factor = 1): StoreWindow[] {
  if (limits !== undefined && (typeof limits !== 'object' || limits === null)) {
    throw new TypeError(`${PREFIX}${name} must be an object with per15Minutes and perDay`);
  }
  const { per15Minutes, perDay } = (limits ?? {}) as LoginLimits;
  return [
    { max: factor * wholeNumber(per15Minutes, `${name}.per15Minutes`, quarter, quarter), ms: 900_000 },
    { max: factor * wholeNumber(perDay, `${name}.perDay`, day, day), ms: 86_400_000 },
  ];
}

function refusedAttempt(reason: 'client' | 'account' | 'busy' | 'full', waitMs: number): LoginAttempt {
  return { allowed: false, reason, retryAfterSeconds: retryAfterSeconds(waitMs), [Symbol.dispose]() {} };
}

/** One key for every spelling. Never shortened first: padding would then give one account many keys. */
function accountKey(account: unknown): string {
  if (typeof account !== 'string') throw new TypeError(`${PREFIX}account must be a string`);
  return digest(account.normalize('NFKC').toLowerCase().trim());
}

function clientText(client: unknown): string {
  if (typeof client !== 'string' || client === '') {
    throw new TypeError(`${PREFIX}client must be a key from createClientKey`);
  }
  return client;
}

/** `createLoginGuard` with the size of its memory, which only the tests change. */
export function buildLoginGuard(options: LoginGuardOptions, maxKeys: number): LoginGuard {
  if (typeof options !== 'object' || options === null)
    throw new TypeError(`${PREFIX}options must be an object`);
  const clients = new WindowStore(readLimits(options.client, 'client', 5, 20), maxKeys);
  const networks = new WindowStore(readLimits(options.client, 'client', 5, 20, NETWORK_FACTOR), maxKeys);
  const accounts = new WindowStore(readLimits(options.account, 'account', 20, 100), maxKeys);
  const gate = new Gate(wholeNumber(options.maxConcurrent, 'maxConcurrent', 4, 16));
  const clock = createClock(options.now, PREFIX);
  const pairs = new KnownPairs();
  /** Attempts without an outcome; the gate keeps them few. */
  const open = new Set<{ account: string; mayRemember: boolean }>();

  return {
    async begin(who) {
      const text = clientText(who?.client);
      const client = digest(text);
      const account = accountKey(who.account);
      const network = widerNetwork(text, 48);
      const now = clock();
      const known = pairs.has(account, client, now);

      // From the first check to the last count nothing is awaited, so parallel attempts cannot slip in between.
      const limits: { store: WindowStore; key: string; reason: 'client' | 'account' }[] = [
        { store: clients, key: client, reason: 'client' },
      ];
      if (network) limits.push({ store: networks, key: digest(network), reason: 'client' });
      if (!known) limits.push({ store: accounts, key: account, reason: 'account' });
      let refused: (Refusal & { reason: 'client' | 'account' }) | null = null;
      for (const { store, key, reason } of limits) {
        const refusal = store.check(key, now);
        if (refusal && refusal.waitMs > (refused?.waitMs ?? 0)) refused = { ...refusal, reason };
      }
      if (refused) {
        return refusedAttempt(refused.window === null ? 'full' : refused.reason, refused.waitMs);
      }
      const hits: Hit[] = limits.map(({ store, key }) => store.add(key, now));

      const state = { account, mayRemember: true };
      open.add(state);
      let slot: Slot | null = null;
      /** True for the first outcome only. */
      const settle = (giveBack: boolean): boolean => {
        if (!open.delete(state)) return false;
        if (giveBack) for (const hit of hits) hit.undo();
        slot?.release();
        return true;
      };
      slot = await gate.enter(client, known, () => settle(false));
      if (!slot) {
        settle(true);
        return refusedAttempt('busy', 1000);
      }
      return {
        allowed: true,
        succeeded() {
          if (settle(true) && state.mayRemember) pairs.remember(account, client, clock());
        },
        passed() {
          settle(true);
        },
        failed() {
          settle(false);
        },
        [Symbol.dispose]() {
          settle(false);
        },
      };
    },

    resetAccount(who) {
      const account = accountKey(who?.account);
      const client = who.client === undefined ? null : digest(clientText(who.client));
      pairs.forget(account);
      accounts.delete(account);
      // A check of the old password may still be running.
      for (const state of open) if (state.account === account) state.mayRemember = false;
      if (client) pairs.remember(account, client, clock());
    },
  };
}

/**
 * Protects a sign-in against guessing, in the memory of this process. It limits failures per client and per account
 * and how many checks run at a time. A client that signed in to an account in the last 30 days is not held up by an
 * attack on that account from elsewhere, only by its own failures.
 */
export function createLoginGuard(options: LoginGuardOptions = {}): LoginGuard {
  return buildLoginGuard(options, MAX_KEYS);
}
