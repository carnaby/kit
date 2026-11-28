import { describe, expect, it } from 'vitest';
import { dispatcherFor } from '../src/hop.ts';
import { parsePrivateHosts } from '../src/index.ts';
import { fakeResolver } from './helpers.ts';

describe('dispatcherFor', () => {
  it('keeps one agent per policy, mode and resolver', () => {
    const a = parsePrivateHosts('box.lan')!;
    const b = parsePrivateHosts('box.lan')!;
    expect(dispatcherFor('mixed', a)).toBe(dispatcherFor('mixed', a));
    expect(dispatcherFor('mixed', a)).not.toBe(dispatcherFor('mixed', b));
    expect(dispatcherFor('mixed', a)).not.toBe(dispatcherFor('lan', a));
    expect(dispatcherFor('public', null)).toBe(dispatcherFor('public', null));
    expect(dispatcherFor('public', null)).not.toBe(dispatcherFor('mixed', a));
    const r = fakeResolver(['192.168.1.5']);
    expect(dispatcherFor('mixed', a, r)).toBe(dispatcherFor('mixed', a, r));
    expect(dispatcherFor('mixed', a, r)).not.toBe(dispatcherFor('mixed', a));
    expect(dispatcherFor('public', null, r)).not.toBe(dispatcherFor('public', null));
  });

  // Task 5 turns this on with safeFetch: the same fake DNS answer, one request under the policy `box.lan` that
  // succeeds, then one without a policy that must still end as `blocked_address`.
  it.todo(
    'keeps two policies in one process apart (blocked_address without the list after a success with it)',
  );
});
