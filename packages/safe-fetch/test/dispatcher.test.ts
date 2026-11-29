import { describe, expect, it } from 'vitest';
import { dispatcherFor } from '../src/dispatcher.ts';
import { parsePrivateHosts, safeFetch } from '../src/index.ts';
import type { DnsResolver } from '../src/types.ts';
import { fakeResolver, startServer } from './helpers.ts';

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
    const server = await startServer();
    try {
      const port = new URL(server.origin).port;
      const url = `http://box.lan:${port}/`;
      // Every name resolves to loopback, so nothing but the local server is ever connected to.
      const answer = fakeResolver(['127.0.0.1']);
      const asked: string[] = [];
      const resolver: DnsResolver = (hostname, options, callback) => {
        asked.push(hostname);
        answer(hostname, options, callback);
      };
      // The name is listed and the address entry admits loopback for it: plain http on another port, mode lan.
      const policy = parsePrivateHosts('box.lan, 127.0.0.1')!;
      const res = await safeFetch(url, undefined, { privateHosts: policy, dnsResolver: resolver });
      expect(await res.text()).toBe('ok');
      expect(asked).toEqual(['box.lan']);
      expect(server.requests).toHaveLength(1);

      // Another policy object, same URL, same DNS answer, same mode (lan): an agent cached without regard to the
      // policy would let it through.
      await expect(
        safeFetch(url, undefined, { privateHosts: parsePrivateHosts('nas.lan'), dnsResolver: resolver }),
      ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', hop: 0, host: 'box.lan' });
      // No list: plain http is refused before any lookup, and https (mode public) by the lookup.
      await expect(
        safeFetch(url, undefined, { privateHosts: null, dnsResolver: resolver }),
      ).rejects.toMatchObject({ code: 'plain_http_not_allowed', phase: 'url', hop: 0, host: 'box.lan' });
      await expect(
        safeFetch('https://box.lan/', undefined, { privateHosts: null, dnsResolver: resolver }),
      ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', hop: 0, host: 'box.lan' });
      expect(server.requests).toHaveLength(1);
    } finally {
      await server.close();
    }
  });
});
