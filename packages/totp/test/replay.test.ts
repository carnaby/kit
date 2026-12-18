import { createHash } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import {
  memoryReplayStore,
  type ReplayStore,
  TOTP_REPLAY_TTL_SECONDS,
  totpCode,
  verifyTotpOnce,
} from '../src/index.ts';
import { memoryReplayStoreSize } from '../src/replay.ts';

const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const NOW = 59_000;
const CODE = totpCode({ secret: SECRET, now: NOW });

describe('verifyTotpOnce', () => {
  it('accepts a step once per owner and secret', async () => {
    const replay = memoryReplayStore();
    expect(await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW })).toEqual({
      step: 1,
    });
    expect(await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW })).toBeNull();
    expect(await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u2', replay, now: NOW })).toEqual({
      step: 1,
    });
  });

  it('claims the exact key for the exact TTL', async () => {
    const calls: [string, number][] = [];
    const replay: ReplayStore = {
      claim: async (key, ttlSeconds) => {
        calls.push([key, ttlSeconds]);
        return true;
      },
    };
    await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u:1', replay, now: NOW });
    const tag = createHash('sha256').update(Buffer.from('12345678901234567890')).digest('hex').slice(0, 16);
    expect(calls).toEqual([[`totp-used:${tag}:1:u:1`, 120]]);
    expect(TOTP_REPLAY_TTL_SECONDS).toBe(120);
  });

  it('gives a secret in lower case the same key', async () => {
    const replay = memoryReplayStore();
    expect(
      await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW }),
    ).not.toBeNull();
    const lower = SECRET.toLowerCase();
    expect(await verifyTotpOnce({ secret: lower, code: CODE, owner: 'u1', replay, now: NOW })).toBeNull();
  });

  it('gives a new secret its own steps', async () => {
    const replay = memoryReplayStore();
    const other = 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U';
    const otherCode = totpCode({ secret: other, now: NOW });
    expect(
      await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW }),
    ).not.toBeNull();
    expect(
      await verifyTotpOnce({ secret: other, code: otherCode, owner: 'u1', replay, now: NOW }),
    ).not.toBeNull();
  });

  it('never calls the store for a wrong or malformed code', async () => {
    const claim = vi.fn(async () => true);
    const wrong = CODE === '000000' ? '111111' : '000000';
    for (const code of [wrong, '12345', '']) {
      expect(
        await verifyTotpOnce({ secret: SECRET, code, owner: 'u1', replay: { claim }, now: NOW }),
      ).toBeNull();
    }
    expect(claim).not.toHaveBeenCalled();
  });

  it('lets an error of the store through', async () => {
    const replay: ReplayStore = { claim: async () => Promise.reject(new Error('store down')) };
    await expect(
      verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW }),
    ).rejects.toThrow('store down');
  });

  it('treats anything but true from the store as already used', async () => {
    for (const answer of [false, 1, 'OK', undefined, null]) {
      const replay: ReplayStore = { claim: async () => answer as unknown as boolean };
      const result = await verifyTotpOnce({ secret: SECRET, code: CODE, owner: 'u1', replay, now: NOW });
      expect(result, String(answer)).toBeNull();
    }
  });

  it('refuses an empty owner, control characters and lone surrogates, before the store', async () => {
    const claim = vi.fn(async () => true);
    for (const owner of [
      '',
      `a${String.fromCharCode(10)}b`,
      `a${String.fromCharCode(0x7f)}`,
      String.fromCharCode(0xd800),
      7,
    ]) {
      await expect(
        verifyTotpOnce({ secret: SECRET, code: CODE, owner: owner as string, replay: { claim }, now: NOW }),
      ).rejects.toThrow(TypeError);
    }
    expect(claim).not.toHaveBeenCalled();
  });
});

describe('memoryReplayStore', () => {
  it('expires a key after its TTL', async () => {
    let now = 0;
    const store = memoryReplayStore({ now: () => now });
    expect(await store.claim('k', 120)).toBe(true);
    expect(await store.claim('k', 120)).toBe(false);
    now = 119_999;
    expect(await store.claim('k', 120)).toBe(false);
    now = 120_000;
    expect(await store.claim('k', 120)).toBe(true);
  });

  it('forgets expired keys when it claims', async () => {
    let now = 0;
    const store = memoryReplayStore({ now: () => now });
    for (let i = 0; i < 1000; i += 1) {
      await store.claim(`k${i}`, 120);
    }
    expect(memoryReplayStoreSize(store)).toBe(1000);
    now = 200_000;
    await store.claim('fresh', 120);
    expect(memoryReplayStoreSize(store)).toBe(1);
  });
});
