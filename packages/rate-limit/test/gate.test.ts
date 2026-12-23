import { execFile } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Gate, type Slot } from '../src/gate.ts';

const nothing = () => {};

/** Follows one `enter`: `slot` is undefined while it waits and null when it was refused. */
function enter(gate: Gate, client: string, known = false, onExpire: () => void = nothing) {
  const attempt: { slot: Slot | null | undefined } = { slot: undefined };
  void gate.enter(client, known, onExpire).then((slot) => {
    attempt.slot = slot;
  });
  return attempt;
}

const settled = () => vi.advanceTimersByTimeAsync(0);

describe('Gate', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('runs at most maxConcurrent at once, the longest waiting next', async () => {
    const gate = new Gate(2);
    const [a, b, c, d] = ['a', 'b', 'c', 'd'].map((client) => enter(gate, client));
    await settled();
    expect(a?.slot).toBeTruthy();
    expect(b?.slot).toBeTruthy();
    expect(c?.slot).toBeUndefined();
    b?.slot?.release();
    b?.slot?.release();
    await settled();
    expect(c?.slot).toBeTruthy();
    expect(d?.slot).toBeUndefined();
  });

  it('gives one client at most two places, waiting ones included', async () => {
    const gate = new Gate(1);
    const first = enter(gate, 'a');
    const second = enter(gate, 'a');
    const third = enter(gate, 'a');
    const other = enter(gate, 'b');
    await settled();
    expect(first.slot).toBeTruthy();
    expect(second.slot).toBeUndefined();
    expect(third.slot).toBeNull();
    expect(other.slot).toBeUndefined();
    first.slot?.release();
    const again = enter(gate, 'a');
    await settled();
    expect(again.slot).toBeUndefined();
  });

  it('refuses the 17th waiting attempt', async () => {
    const gate = new Gate(1);
    enter(gate, 'running');
    const waiting = Array.from({ length: 17 }, (_, i) => enter(gate, `w${i}`));
    await settled();
    expect(waiting.map(({ slot }) => slot)).toEqual([...Array(16).fill(undefined), null]);
  });

  it('keeps 8 seats for known attempts and lets them go first', async () => {
    const gate = new Gate(1);
    const running = enter(gate, 'running');
    const strangers = Array.from({ length: 16 }, (_, i) => enter(gate, `w${i}`));
    const known = Array.from({ length: 9 }, (_, i) => enter(gate, `k${i}`, true));
    await settled();
    expect(known.map(({ slot }) => slot)).toEqual([...Array(8).fill(undefined), null]);
    running.slot?.release();
    await settled();
    expect(known[0]?.slot).toBeTruthy();
    expect(strangers[0]?.slot).toBeUndefined();
  });

  it('stops waiting after 10 seconds', async () => {
    const gate = new Gate(1);
    const running = enter(gate, 'running');
    const waiting = enter(gate, 'a');
    const known = enter(gate, 'a', true);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(waiting.slot).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(waiting.slot).toBeNull();
    expect(known.slot).toBeNull();
    const next = [enter(gate, 'a'), enter(gate, 'a')];
    running.slot?.release();
    await settled();
    expect(next[0]?.slot).toBeTruthy();
    expect(next[1]?.slot).toBeUndefined();
  });

  it('frees a place that was held for 60 seconds', async () => {
    const gate = new Gate(1);
    const expired = vi.fn();
    const slow = enter(gate, 'slow', false, expired);
    await vi.advanceTimersByTimeAsync(59_000);
    const second = enter(gate, 'b');
    const third = enter(gate, 'c');
    await vi.advanceTimersByTimeAsync(999);
    expect(expired).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(expired).toHaveBeenCalledTimes(1);
    expect(second.slot).toBeTruthy();
    slow.slot?.release();
    await settled();
    expect(third.slot).toBeUndefined();
    second.slot?.release();
    await vi.advanceTimersByTimeAsync(120_000);
    expect(expired).toHaveBeenCalledTimes(1);
  });

  it('leaves no timer behind', async () => {
    const gate = new Gate(1);
    const running = enter(gate, 'a');
    const waiting = enter(gate, 'b');
    await settled();
    running.slot?.release();
    await settled();
    waiting.slot?.release();
    expect(vi.getTimerCount()).toBe(0);
  });
});

it('does not keep the process alive', async () => {
  const gate = pathToFileURL(fileURLToPath(new URL('../src/gate.ts', import.meta.url))).href;
  const script = `const { Gate } = await import(${JSON.stringify(gate)});
    const gate = new Gate(1);
    await gate.enter('a', false, () => {});
    void gate.enter('b', false, () => {});
    console.log('held');`;
  const args = ['--no-warnings', '--input-type=module', '-e', script];
  const { stdout } = await promisify(execFile)(process.execPath, args, { timeout: 8_000 });
  expect(stdout.trim()).toBe('held');
}, 10_000);
