/**
 * Whole milliseconds that never go back. The default clock does not follow the system time, so setting that forward
 * does not end a refusal. A clock that returns no number throws: compared with `NaN`, every attempt would pass.
 */
export function createClock(now: (() => number) | undefined, prefix: string): () => number {
  if (now !== undefined && typeof now !== 'function') {
    throw new TypeError(`${prefix}now must be a function that returns milliseconds`);
  }
  const read = now ?? (() => performance.now());
  let latest = Number.NEGATIVE_INFINITY;
  return () => {
    const value: unknown = read();
    if (typeof value !== 'number' || !Number.isFinite(value)) {
      throw new TypeError(`${prefix}now() must return a finite number of milliseconds`);
    }
    latest = Math.max(latest, Math.floor(value));
    return latest;
  };
}
