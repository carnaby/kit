import { beforeEach, describe, expect, it, vi } from 'vitest';

const counter = vi.hoisted(() => ({ calls: 0 }));

vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  return {
    ...actual,
    timingSafeEqual: (a: NodeJS.ArrayBufferView, b: NodeJS.ArrayBufferView) => {
      counter.calls += 1;
      return actual.timingSafeEqual(a, b);
    },
  };
});

const { totpCode, verifyTotp } = await import('../src/index.ts');

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('constant-time comparison', () => {
  beforeEach(() => {
    counter.calls = 0;
  });

  it('compares all three candidate codes, also when the first one matches', () => {
    const now = 1111111111_000;
    const previous = totpCode({ secret: SECRET, now: now - 30_000 });
    counter.calls = 0;
    expect(verifyTotp({ secret: SECRET, code: previous, now })).not.toBeNull();
    expect(counter.calls).toBe(3);
    counter.calls = 0;
    expect(verifyTotp({ secret: SECRET, code: '000000', now })).toBeNull();
    expect(counter.calls).toBe(3);
  });

  it('compares nothing for a malformed code', () => {
    expect(verifyTotp({ secret: SECRET, code: '12345', now: 0 })).toBeNull();
    expect(counter.calls).toBe(0);
  });
});
