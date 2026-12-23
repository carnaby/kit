import { describe, expect, it } from 'vitest';
import { type Hit, WindowStore } from '../src/store.ts';
import { seeded } from './helpers.ts';

/** Checks and counts, like the limiter does. */
function hit(store: WindowStore, key: string, now: number): boolean {
  if (store.check(key, now)) return false;
  store.add(key, now);
  return true;
}

function count(n: number, f: (i: number) => boolean): number {
  let passed = 0;
  for (let i = 0; i < n; i += 1) if (f(i)) passed += 1;
  return passed;
}

it('matches a naive model', () => {
  const random = seeded(3);
  const windows = [
    { max: 3, ms: 50 },
    { max: 8, ms: 400 },
  ];
  const store = new WindowStore(windows, 100);
  let model: { key: string; at: number; hit: Hit }[] = [];
  let now = 0;
  for (let i = 0; i < 20_000; i += 1) {
    now += random(4);
    const key = `k${random(30)}`;
    const action = random(20);
    if (action === 0) {
      store.delete(key);
      model = model.filter((m) => m.key !== key);
    } else if (action < 4 && model.length > 0) {
      const [undone] = model.splice(random(model.length), 1);
      undone?.hit.undo();
      undone?.hit.undo();
    } else {
      const times = model.filter((m) => m.key === key).map((m) => m.at);
      let expected: { waitMs: number; window: number } | null = null;
      windows.forEach(({ max, ms }, window) => {
        const live = times.filter((at) => at + ms > now);
        const waitMs = live.length >= max ? (live.at(-max) as number) + ms - now : 0;
        if (waitMs > (expected?.waitMs ?? 0)) expected = { waitMs, window };
      });
      expect(store.check(key, now), `step ${i}`).toEqual(expected);
      if (!expected) model.push({ key, at: now, hit: store.add(key, now) });
    }
    model = model.filter((m) => m.at + 400 > now);
  }
});

describe('a full store', () => {
  const FIVE = [{ max: 5, ms: 900_000 }];

  it('flooding with new keys does not clear an attempt count', () => {
    const store = new WindowStore(FIVE, 100);
    expect(count(4, () => hit(store, 'victim', 0))).toBe(4);
    expect(count(10_000, (i) => hit(store, `flood ${i}`, 1 + i))).toBe(10_000);
    expect(count(10, () => hit(store, 'victim', 20_000))).toBe(1);
  });

  it('forgets the lowest count first, also when it was used last', () => {
    const store = new WindowStore(FIVE, 100);
    for (let i = 0; i < 99; i += 1) count(2, () => hit(store, `two ${i}`, i));
    hit(store, 'one', 200);
    hit(store, 'new', 201);
    expect(store.size).toBe(100);
    // "one" was forgotten: it has five attempts again. Every other key still has three.
    expect(count(10, () => hit(store, 'two 0', 202))).toBe(3);
    expect(count(10, () => hit(store, 'one', 203))).toBe(5);
  });

  it('flooding never clears a refusal', () => {
    const store = new WindowStore(FIVE, 100);
    count(5, () => hit(store, 'attacker', 0));
    for (let round = 0; round < 4; round += 1) {
      count(1_000, (i) => hit(store, `flood ${i}`, 1 + round));
      expect(store.check('attacker', 10)).toEqual({ waitMs: 899_990, window: 0 });
    }
  });

  it('refuses new keys when every record refuses, and only then', () => {
    const store = new WindowStore([{ max: 1, ms: 60_000 }], 100);
    expect(count(100, (i) => hit(store, `k${i}`, i * 10))).toBe(100);
    expect(store.check('new', 1_000)).toEqual({ waitMs: 59_000, window: null });
    expect(store.check('k50', 1_000)).toEqual({ waitMs: 59_500, window: 0 });
    expect(store.size).toBe(100);
    expect(hit(store, 'new', 60_000)).toBe(true);
    expect(store.size).toBe(100);
  });

  it('takes a refusing record that got a hit back', () => {
    const store = new WindowStore([{ max: 1, ms: 60_000 }], 100);
    const hits = Array.from({ length: 100 }, (_, i) => store.add(`k${i}`, i));
    expect(store.check('new', 200)).toMatchObject({ window: null });
    hits[42]?.undo();
    expect(store.size).toBe(99);
    expect(hit(store, 'new', 200)).toBe(true);
    expect(store.check('k41', 200)).toMatchObject({ window: 0 });
  });

  it('forgets a record whose short window has passed before it refuses anyone', () => {
    const windows = [
      { max: 1, ms: 1_000 },
      { max: 5, ms: 900_000 },
    ];
    const store = new WindowStore(windows, 100);
    count(100, (i) => hit(store, `k${i}`, 0));
    expect(store.check('new', 999)).toEqual({ waitMs: 1, window: null });
    expect(hit(store, 'new', 1_000)).toBe(true);
  });

  it('drops empty records before live ones, whatever they counted', () => {
    const store = new WindowStore(FIVE, 100);
    for (let i = 0; i < 99; i += 1) count(4, () => hit(store, `old ${i}`, 0));
    hit(store, 'live', 899_999);
    hit(store, 'new', 900_001);
    expect(count(10, () => hit(store, 'live', 900_002))).toBe(4);
  });

  it('frees the memory of old keys while others are used', () => {
    const store = new WindowStore(FIVE, 100);
    count(100, (i) => hit(store, `old ${i}`, 0));
    count(50, () => store.check('one', 900_000) === null);
    expect(store.size).toBe(0);
  });

  it('never holds more than maxKeys', () => {
    const random = seeded(5);
    const store = new WindowStore([{ max: 3, ms: 500 }], 100);
    const hits: Hit[] = [];
    for (let now = 0; now < 20_000; now += 1) {
      const key = `k${random(400)}`;
      if (!store.check(key, now)) hits.push(store.add(key, now));
      if (random(5) === 0) hits[random(hits.length)]?.undo();
      expect(store.size).toBeLessThanOrEqual(100);
    }
  });
});

describe('the work of one call is bounded', () => {
  const KEYS = 10_000;
  const windows = [
    { max: 2, ms: 60_000 },
    { max: 50, ms: 3_600_000 },
  ];

  function worst(store: WindowStore, calls: number, call: (i: number) => void): number {
    let most = 0;
    for (let i = 0; i < calls; i += 1) {
      const before = store.visited;
      call(i);
      most = Math.max(most, store.visited - before);
    }
    return most;
  }

  function filled(perKey: number): WindowStore {
    const store = new WindowStore(windows, KEYS);
    for (let i = 0; i < KEYS; i += 1) count(perKey, () => hit(store, `k${i}`, 0));
    expect(store.size).toBe(KEYS);
    return store;
  }

  it('counts its work', () => {
    const store = filled(1);
    expect(store.visited).toBeGreaterThanOrEqual(KEYS);
  });

  it('when every record refuses', () => {
    const store = filled(2);
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 1))).toBeLessThanOrEqual(16);
  });

  it('when every refusal ends at once', () => {
    const store = filled(2);
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 60_000))).toBeLessThanOrEqual(16);
  });

  it('when every record is empty at once', () => {
    const store = filled(2);
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 3_600_000))).toBeLessThanOrEqual(16);
  });

  it('when new keys keep coming', () => {
    const store = filled(1);
    expect(worst(store, 50_000, (i) => hit(store, `new ${i}`, 1 + i))).toBeLessThanOrEqual(16);
  });

  it('when hits are given back in any order', () => {
    const random = seeded(9);
    const store = new WindowStore(windows, KEYS);
    const hits = Array.from({ length: KEYS }, (_, i) => store.add(`k${i}`, i));
    expect(worst(store, KEYS, () => hits.splice(random(hits.length), 1)[0]?.undo())).toBeLessThanOrEqual(16);
    expect(store.size).toBe(0);
  });
});
