import { describe, expect, it } from 'vitest';
import { dispatcherFor } from '../src/hop.ts';
import { parsePrivateHosts, SafeFetchError, safeFetch } from '../src/index.ts';
import type { DnsResolver } from '../src/types.ts';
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

  it('keeps two policies in one process apart (blocked_address without the list after a success with it)', async () => {
    const answer = fakeResolver(['192.168.1.5']);
    const asked: string[] = [];
    const resolver: DnsResolver = (hostname, options, callback) => {
      asked.push(hostname);
      answer(hostname, options, callback);
    };
    const policy = parsePrivateHosts('box.lan')!;
    // The listed name passes the lookup; the address is no test server, so the request is cut short after it.
    const listed = await safeFetch(
      'https://box.lan/',
      { signal: AbortSignal.timeout(300) },
      {
        privateHosts: policy,
        dnsResolver: resolver,
      },
    ).catch((e: unknown) => e);
    expect(asked).toEqual(['box.lan']);
    expect(listed).toBeInstanceOf(SafeFetchError);
    expect((listed as SafeFetchError).code).not.toBe('blocked_address');
    // Same name, same DNS answer, no list: the agent of the policy must not serve it.
    await expect(
      safeFetch('https://box.lan/', undefined, { privateHosts: null, dnsResolver: resolver }),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', hop: 0, host: 'box.lan' });
    // Same policy, a name it does not list: the LAN address is refused.
    await expect(
      safeFetch('https://other.example/', undefined, { privateHosts: policy, dnsResolver: resolver }),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', hop: 0, host: 'other.example' });
    // Another policy that does not list the name: the same mode (mixed) as the first request, its own agent.
    await expect(
      safeFetch('https://box.lan/', undefined, {
        privateHosts: parsePrivateHosts('nas.lan'),
        dnsResolver: resolver,
      }),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', hop: 0, host: 'box.lan' });
  });
});
