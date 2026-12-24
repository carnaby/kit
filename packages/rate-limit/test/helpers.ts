/** A small seeded generator, so a random test runs the same way every time. */
export function seeded(seed: number): (below: number) => number {
  let state = seed >>> 0;
  return (below) => {
    state = (Math.imul(state ^ (state >>> 15), 0x2c1b3c6d) + 0x9e3779b9) >>> 0;
    return Math.floor(((state ^ (state >>> 13)) >>> 0) / (2 ** 32 / below));
  };
}

/** Matches a `TypeError` by the start of its message, so an unrelated `TypeError` does not pass. */
export const typeError = (prefix: string) =>
  ({
    asymmetricMatch: (e: unknown) => e instanceof TypeError && e.message.startsWith(prefix),
  }) as unknown as Error;
