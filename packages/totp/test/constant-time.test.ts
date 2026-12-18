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

const { generateRecoveryCodes, matchRecoveryCode, totpCode, verifyTotp } = await import('../src/index.ts');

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

describe('constant-time recovery code matching', () => {
  beforeEach(() => {
    counter.calls = 0;
  });

  it('compares against every valid stored hash, also after a match', () => {
    const { codes, hashes } = generateRecoveryCodes(10);
    const stored = [...hashes, 'damaged', 'rc1.zz'];
    counter.calls = 0;
    expect(matchRecoveryCode(codes[0] ?? '', stored)).toBe(0);
    expect(counter.calls).toBe(10);
  });

  it('compares nothing for a malformed input', () => {
    const { hashes } = generateRecoveryCodes(3);
    counter.calls = 0;
    expect(matchRecoveryCode('too-short', hashes)).toBeNull();
    expect(matchRecoveryCode('UUUU-UUUU-UUUU-UUUU', hashes)).toBeNull();
    expect(counter.calls).toBe(0);
  });
});
