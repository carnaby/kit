import { expect, it } from 'vitest';
import { KnownPairs } from '../src/known-pairs.ts';

const DAY = 86_400_000;

it('knows a pair for 30 days after its last success', () => {
  const pairs = new KnownPairs();
  expect(pairs.has('a', 'c', 0)).toBe(false);
  pairs.remember('a', 'c', 0);
  expect(pairs.has('a', 'c', 30 * DAY - 1)).toBe(true);
  expect(pairs.has('a', 'other', 1)).toBe(false);
  expect(pairs.has('other', 'c', 1)).toBe(false);
  pairs.remember('a', 'c', 10 * DAY);
  expect(pairs.has('a', 'c', 40 * DAY - 1)).toBe(true);
  expect(pairs.has('a', 'c', 40 * DAY)).toBe(false);
});

it('remembers the last 10 clients of an account', () => {
  const pairs = new KnownPairs();
  pairs.remember('b', 'c0', 0);
  for (let i = 0; i < 10; i += 1) pairs.remember('a', `c${i}`, i);
  pairs.remember('a', 'c0', 20);
  pairs.remember('a', 'c10', 21);
  expect(pairs.size).toBe(11);
  expect(pairs.has('a', 'c1', 22)).toBe(false);
  for (const client of ['c0', 'c2', 'c9', 'c10']) expect(pairs.has('a', client, 22), client).toBe(true);
  expect(pairs.has('b', 'c0', 22)).toBe(true);
});

it('drops the pair unused the longest when it is full', () => {
  const pairs = new KnownPairs(3);
  for (const account of ['a', 'b', 'c']) pairs.remember(account, 'x', 0);
  pairs.remember('a', 'x', 1);
  pairs.remember('d', 'x', 2);
  expect(pairs.size).toBe(3);
  expect(['a', 'b', 'c', 'd'].map((account) => pairs.has(account, 'x', 3))).toEqual([
    true,
    false,
    true,
    true,
  ]);
});

it('holds 100000 pairs by default', () => {
  const pairs = new KnownPairs();
  for (let i = 0; i <= 100_000; i += 1) pairs.remember(`a${i}`, 'x', 0);
  expect(pairs.size).toBe(100_000);
  expect(pairs.has('a0', 'x', 1)).toBe(false);
  expect(pairs.has('a1', 'x', 1)).toBe(true);
});

it('forgets one account and leaves the others', () => {
  const pairs = new KnownPairs();
  pairs.remember('a', 'x', 0);
  pairs.remember('a', 'y', 0);
  pairs.remember('b', 'x', 0);
  pairs.forget('a');
  pairs.forget('nobody');
  expect(pairs.has('a', 'x', 1) || pairs.has('a', 'y', 1)).toBe(false);
  expect(pairs.has('b', 'x', 1)).toBe(true);
  expect(pairs.size).toBe(1);
});

it('frees expired pairs', () => {
  const pairs = new KnownPairs();
  for (let i = 0; i < 5; i += 1) pairs.remember(`a${i}`, 'x', 0);
  for (let i = 0; i < 5; i += 1) pairs.remember('b', 'x', 30 * DAY);
  expect(pairs.size).toBe(1);
  pairs.forget('b');
  expect(pairs.size).toBe(0);
});
