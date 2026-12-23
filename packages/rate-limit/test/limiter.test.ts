import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createLimiter, type LimiterOptions } from '../src/index.ts';
import { WindowStore } from '../src/store.ts';
import { seeded, typeError } from './helpers.ts';

let t = 0;
const now = () => t;
beforeEach(() => {
  t = 0;
});

/** How many of `n` hits pass. */
function passes(limiter: ReturnType<typeof createLimiter>, key: string, n: number): number {
  let allowed = 0;
  for (let i = 0; i < n; i += 1) if (limiter.hit(key).allowed) allowed += 1;
  return allowed;
}

describe('createLimiter', () => {
  it('allows max hits in any window of that length, not only in aligned ones', () => {
    const limiter = createLimiter({ windows: [{ max: 2, seconds: 10 }], now });
    t = 9_000;
    limiter.hit('k');
    t = 9_500;
    limiter.hit('k');
    t = 10_500;
    expect(limiter.hit('k')).toEqual({ allowed: false, retryAfterSeconds: 9, window: 0 });
    t = 18_999;
    expect(limiter.hit('k')).toEqual({ allowed: false, retryAfterSeconds: 1, window: 0 });
    t = 19_000;
    expect(limiter.hit('k').allowed).toBe(true);
    expect(limiter.hit('k').allowed).toBe(false);
  });

  it('counts keys apart', () => {
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }], now });
    expect(passes(limiter, 'a', 3)).toBe(1);
    expect(passes(limiter, 'b', 3)).toBe(1);
    expect(passes(limiter, '', 3)).toBe(1);
  });

  it('a refused hit uses up no window', () => {
    const windows = [
      { max: 5, seconds: 900 },
      { max: 20, seconds: 86_400 },
    ];
    const limiter = createLimiter({ windows, now });
    for (let round = 0; round < 4; round += 1) {
      expect(passes(limiter, 'k', 105)).toBe(5);
      t += 900_000;
    }
    expect(limiter.hit('k')).toEqual({ allowed: false, retryAfterSeconds: 86_400 - 3_600, window: 1 });
  });

  it('reports the refusing window with the longest wait, by its place in the options', () => {
    const windows = [
      { max: 2, seconds: 100 },
      { max: 2, seconds: 10 },
    ];
    const limiter = createLimiter({ windows, now });
    passes(limiter, 'k', 2);
    expect(limiter.hit('k')).toEqual({ allowed: false, retryAfterSeconds: 100, window: 0 });
    const reversed = createLimiter({ windows: windows.toReversed(), now });
    passes(reversed, 'k', 2);
    expect(reversed.hit('k')).toEqual({ allowed: false, retryAfterSeconds: 100, window: 1 });
  });

  it('passes after retryAfterSeconds', () => {
    const random = seeded(11);
    for (let run = 0; run < 200; run += 1) {
      t = random(100_000) + random(1000) / 1000;
      const windows = [
        { max: 1 + random(5), seconds: 1 + random(20) },
        { max: 1 + random(9), seconds: 1 + random(200) },
      ];
      const limiter = createLimiter({ windows, now });
      let decision = limiter.hit('k');
      while (decision.allowed) {
        t += random(3_000);
        decision = limiter.hit('k');
        if (t > 10_000_000) break;
      }
      if (decision.allowed) continue;
      t += decision.retryAfterSeconds * 1000;
      expect(limiter.hit('k').allowed, `run ${run}`).toBe(true);
    }
  });

  it('refund gives back exactly one hit', () => {
    const limiter = createLimiter({ windows: [{ max: 3, seconds: 10 }], now });
    limiter.hit('k');
    limiter.hit('k');
    const decision = limiter.hit('k');
    if (!decision.allowed) throw new Error('expected a hit');
    decision.refund();
    decision.refund();
    expect(passes(limiter, 'k', 5)).toBe(1);
  });

  it('a late refund does not touch a newer count of the same key', () => {
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }], now });
    const old = limiter.hit('k');
    t = 10_000;
    limiter.hit('k');
    if (old.allowed) old.refund();
    expect(limiter.hit('k').allowed).toBe(false);
  });

  it('never lets parallel callers past the limit', async () => {
    const limiter = createLimiter({ windows: [{ max: 7, seconds: 10 }], now });
    const results = await Promise.all(Array.from({ length: 50 }, async () => limiter.hit('k').allowed));
    expect(results.filter(Boolean)).toHaveLength(7);
  });

  it('stores a hash, not the key', () => {
    const check = vi.spyOn(WindowStore.prototype, 'check');
    try {
      createLimiter({ windows: [{ max: 1, seconds: 10 }], now }).hit('198.51.100.9');
      expect(check).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/^[\w-]{43}$/), 0);
    } finally {
      check.mockRestore();
    }
  });

  it('takes a very long key like any other', () => {
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }], now });
    const long = 'x'.repeat(1024 * 1024);
    expect(passes(limiter, long, 2)).toBe(1);
    expect(passes(limiter, `${long}y`, 2)).toBe(1);
  });

  it('keeps its own copy of the windows', () => {
    const windows = [{ max: 1, seconds: 10 }];
    const limiter = createLimiter({ windows, now });
    windows[0]!.max = 1000;
    windows.length = 0;
    expect(passes(limiter, 'k', 5)).toBe(1);
  });
});

describe('the clock', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, '1', undefined])('refuses to work with %j', (value) => {
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }], now: () => value as number });
    expect(() => limiter.hit('k')).toThrow(typeError('Limiter: '));
  });

  it('does not forget or extend anything when it goes back', () => {
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }], now });
    t = 3_600_000;
    limiter.hit('k');
    t = 0;
    expect(limiter.hit('k')).toMatchObject({ allowed: false, retryAfterSeconds: 10 });
    t = 3_610_000;
    expect(limiter.hit('k').allowed).toBe(true);
  });

  it('does not follow the system time by default', () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const limiter = createLimiter({ windows: [{ max: 1, seconds: 10 }] });
    limiter.hit('k');
    vi.setSystemTime(Date.now() + 86_400_000);
    expect(limiter.hit('k').allowed).toBe(false);
  });
});

describe('options', () => {
  const window = { max: 1, seconds: 1 };
  it.each([
    undefined,
    {},
    { windows: [] },
    { windows: [window, window, window, window, window] },
    { windows: window },
    { windows: [null] },
    { windows: [{ max: 0, seconds: 1 }] },
    { windows: [{ max: 1001, seconds: 1 }] },
    { windows: [{ max: 1.5, seconds: 1 }] },
    { windows: [{ max: '5', seconds: 1 }] },
    { windows: [{ max: 1, seconds: 0 }] },
    { windows: [{ max: 1, seconds: 604_801 }] },
    { windows: [{ max: 1 }] },
    { windows: [window], maxKeys: 99 },
    { windows: [window], maxKeys: 100_001 },
    { windows: [window], maxKeys: null },
    { windows: [window], now: 5 },
  ])('refuses %j', (options) => {
    expect(() => createLimiter(options as unknown as LimiterOptions)).toThrow(typeError('Limiter: '));
  });

  it('accepts the edges', () => {
    const edge = { max: 1000, seconds: 604_800 };
    expect(() => createLimiter({ windows: [edge, window, window, window], maxKeys: 100 })).not.toThrow();
    expect(() => createLimiter({ windows: [window], maxKeys: 100_000 })).not.toThrow();
  });

  it.each([undefined, null, 7, {}, ['k']])('refuses the key %j without quoting it', (key) => {
    const limiter = createLimiter({ windows: [window] });
    expect(() => limiter.hit(key as string)).toThrow(typeError('Limiter: the key must be a string'));
  });
});
