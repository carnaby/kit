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

  it('takes a new key as soon as one record stops refusing, not a window after its last hit', () => {
    const store = new WindowStore(FIVE, 100);
    for (let i = 0; i < 100; i += 1) {
      count(4, () => hit(store, `k${i}`, 0));
      store.add(`k${i}`, 800_000 + i);
    }
    expect(store.check('new', 899_999)).toEqual({ waitMs: 1, window: null });
    expect(hit(store, 'new', 900_000)).toBe(true);
  });

  it('says when the first record stops refusing', () => {
    const windows = [
      { max: 2, ms: 1_000 },
      { max: 3, ms: 60_000 },
    ];
    const store = new WindowStore(windows, 100);
    // The long window holds 99 of them, the short one holds "short".
    for (let i = 0; i < 99; i += 1) for (const at of [0, 2_000, 4_000]) store.add(`k${i}`, at);
    store.add('short', 4_100);
    store.add('short', 4_300);
    expect(store.check('new', 4_500)).toEqual({ waitMs: 600, window: null });
    expect(hit(store, 'new', 5_100)).toBe(true);
  });

  it('is not kept full by asking about a key that is refused', () => {
    const windows = [
      { max: 1, ms: 60_000 },
      { max: 5, ms: 3_600_000 },
    ];
    const store = new WindowStore(windows, 100);
    count(100, (i) => hit(store, `k${i}`, i * 10));
    for (let i = 0; i < 10; i += 1) expect(store.check('k0', 1_000 + i)).toMatchObject({ window: 0 });
    expect(hit(store, 'new', 60_000)).toBe(true);
  });

  it('drops a record that a returned hit left empty before a live one', () => {
    const store = new WindowStore(FIVE, 100);
    hit(store, 'empty', 0);
    for (let i = 0; i < 99; i += 1) hit(store, `live ${i}`, 100);
    store.add('empty', 500).undo();
    hit(store, 'new', 900_000);
    for (let i = 0; i < 99; i += 1) expect(count(10, () => hit(store, `live ${i}`, 900_001))).toBe(4);
  });

  it('compares the hits that still count, not the ones that ran out', () => {
    const store = new WindowStore(FIVE, 100);
    count(3, () => hit(store, 'stale', 0));
    for (let i = 0; i < 99; i += 1) count(2, () => hit(store, `live ${i}`, 500_000));
    hit(store, 'stale', 899_999);
    hit(store, 'new', 900_001);
    // "stale" had one hit left, the others two.
    expect(count(10, () => hit(store, 'live 0', 900_002))).toBe(3);
  });

  it('forgets like a naive model', () => {
    const random = seeded(11);
    const windows = [
      { max: 2, ms: 150 },
      { max: 4, ms: 500 },
    ];
    const store = new WindowStore(windows, 10);
    const model = new Map<string, { at: number; hit: Hit }[]>();
    const freeAt = (times: number[]) =>
      Math.max(
        0,
        ...windows.map(({ max, ms }) => (times.length < max ? 0 : (times.at(-max) as number) + ms)),
      );
    let forgotten = 0;
    let full = 0;
    let now = 0;
    for (let i = 0; i < 40_000; i += 1) {
      now += random(5);
      for (const [key, hits] of model) {
        const live = hits.filter(({ at }) => at + 500 > now);
        if (live.length > 0) model.set(key, live);
        else model.delete(key);
      }
      const key = `k${random(random(2) === 0 ? 14 : 40)}`;
      const hits = model.get(key) ?? [];
      if (random(8) === 0) {
        const [undone] = hits.splice(random(hits.length || 1), 1);
        undone?.hit.undo();
        if (hits.length === 0) model.delete(key);
        continue;
      }
      const frees = [...model.values()].map((all) => freeAt(all.map(({ at }) => at)));
      const own = freeAt(hits.map(({ at }) => at));
      const refusal = store.check(key, now);
      if (own > now) {
        expect(refusal, `step ${i}`).toMatchObject({ waitMs: own - now });
        continue;
      }
      if (hits.length === 0 && model.size === 10 && Math.min(...frees) > now) {
        full += 1;
        expect(refusal, `step ${i}`).toEqual({ waitMs: Math.min(...frees) - now, window: null });
        continue;
      }
      expect(refusal, `step ${i}`).toBeNull();
      const evicts = hits.length === 0 && model.size === 10;
      const hit = store.add(key, now);
      if (evicts) {
        forgotten += 1;
        // Which one went shows by its hits: a forgotten key cannot give one back, so ask the store itself.
        const gone = [...model.keys()].filter((known) => !store.has(known));
        expect(gone, `step ${i}`).toHaveLength(1);
        const candidates = [...model.values()].filter((all) => freeAt(all.map(({ at }) => at)) <= now);
        const fewest = Math.min(...candidates.map(({ length }) => length));
        const lost = model.get(gone[0] as string) ?? [];
        expect(lost.length, `step ${i}`).toBe(fewest);
        expect(freeAt(lost.map(({ at }) => at)), `step ${i}`).toBeLessThanOrEqual(now);
        model.delete(gone[0] as string);
      }
      model.set(key, [...hits, { at: now, hit }]);
    }
    expect(forgotten).toBeGreaterThan(500);
    expect(full).toBeGreaterThan(50);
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
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 1))).toBeLessThanOrEqual(18);
  });

  it('when every refusal ends at once', () => {
    const store = filled(2);
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 60_000))).toBeLessThanOrEqual(18);
  });

  it('when every record is empty at once', () => {
    const store = filled(2);
    expect(worst(store, 5_000, (i) => hit(store, `new ${i}`, 3_600_000))).toBeLessThanOrEqual(18);
  });

  it('when new keys keep coming', () => {
    const store = filled(1);
    expect(worst(store, 50_000, (i) => hit(store, `new ${i}`, 1 + i))).toBeLessThanOrEqual(18);
  });

  it('when hits are given back in any order', () => {
    const random = seeded(9);
    const store = new WindowStore(windows, KEYS);
    const hits = Array.from({ length: KEYS }, (_, i) => store.add(`k${i}`, i));
    expect(worst(store, KEYS, () => hits.splice(random(hits.length), 1)[0]?.undo())).toBeLessThanOrEqual(18);
    expect(store.size).toBe(0);
  });
});
