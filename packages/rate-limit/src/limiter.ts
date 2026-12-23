import { createClock } from './clock.ts';
import { digest, type StoreWindow, WindowStore } from './store.ts';

export interface LimiterOptions {
  /** One to four windows; a hit must fit into all of them. `max` is 1 to 1000, `seconds` 1 to 604800 (a week). */
  windows: readonly { readonly max: number; readonly seconds: number }[];
  /** How many keys are remembered at a time: 100 to 100000, 10000 by default. */
  maxKeys?: number;
  /** Milliseconds, for tests. The default does not follow the system time. */
  now?: () => number;
}

export type LimitDecision =
  | {
      allowed: true;
      /** Takes this hit back, for a limit that should count only failures. A second call does nothing. */
      refund(): void;
    }
  | {
      allowed: false;
      /** Whole seconds, at least 1, for a `Retry-After` header. */
      retryAfterSeconds: number;
      /** The index of the window that refused; null when no more keys can be remembered. */
      window: number | null;
    };

export interface Limiter {
  /** Counts one attempt, unless it is refused. Call it before the work it protects. */
  hit(key: string): LimitDecision;
}

const PREFIX = 'Limiter: ';

const isWholeNumber = (value: unknown, from: number, to: number): value is number =>
  Number.isInteger(value) && (value as number) >= from && (value as number) <= to;

/** Seconds for a caller, from the milliseconds of a refusal. */
export function retryAfterSeconds(waitMs: number): number {
  return Math.max(1, Math.ceil(waitMs / 1000));
}

function readWindows(windows: unknown): StoreWindow[] {
  if (!Array.isArray(windows) || windows.length < 1 || windows.length > 4) {
    throw new TypeError(`${PREFIX}windows must be a list of 1 to 4 windows`);
  }
  return windows.map((window: Partial<LimiterOptions['windows'][number]> | null, i) => {
    const { max, seconds } = window ?? {};
    if (!isWholeNumber(max, 1, 1000)) {
      throw new TypeError(`${PREFIX}windows[${i}].max must be a whole number from 1 to 1000`);
    }
    if (!isWholeNumber(seconds, 1, 604_800)) {
      throw new TypeError(`${PREFIX}windows[${i}].seconds must be a whole number from 1 to 604800`);
    }
    return { max, ms: seconds * 1000 };
  });
}

/**
 * Limits how often something may happen per key, in the memory of this process. The windows slide: in no stretch of
 * `seconds` do more than `max` hits pass. A refused hit is not counted anywhere, so trying again does not extend it.
 */
export function createLimiter(options: LimiterOptions): Limiter {
  const windows = readWindows(options?.windows);
  const { maxKeys = 10_000 } = options;
  if (!isWholeNumber(maxKeys, 100, 100_000)) {
    throw new TypeError(`${PREFIX}maxKeys must be a whole number from 100 to 100000`);
  }
  const clock = createClock(options.now, PREFIX);
  const store = new WindowStore(windows, maxKeys);
  return {
    hit(key) {
      if (typeof key !== 'string') throw new TypeError(`${PREFIX}the key must be a string`);
      const now = clock();
      const stored = digest(key);
      const refusal = store.check(stored, now);
      if (refusal) {
        return {
          allowed: false,
          retryAfterSeconds: retryAfterSeconds(refusal.waitMs),
          window: refusal.window,
        };
      }
      const { undo } = store.add(stored, now);
      return { allowed: true, refund: undo };
    },
  };
}
