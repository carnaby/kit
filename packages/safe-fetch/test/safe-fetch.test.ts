import { afterEach, describe, expect, it } from 'vitest';
import {
  rewriteError,
  SAFE_FETCH_ERROR_CODES,
  SAFE_FETCH_ERROR_REASONS,
  SAFE_FETCH_PHASES,
} from '../src/errors.ts';
import {
  type AttachableCredential,
  type CredentialProvider,
  createSafeFetch,
  parsePrivateHosts,
  SafeFetchError,
  type SecretPlacement,
  safeFetch,
} from '../src/index.ts';
import { withoutEchoedHost } from '../src/safe-fetch.ts';
import { fakeResolver, startServer as start, type TestServer } from './helpers.ts';

/** Servers on 127.0.0.1 are reached through an address entry: mode `lan` for `http://127.0.0.1:<port>`. */
const LOCAL = parsePrivateHosts('127.0.0.1')!;

/** Stands in for an application's binding error: whatever a provider or guard throws must come out unchanged. */
class TestBindingError extends Error {}

const servers: TestServer[] = [];

async function startServer(...args: Parameters<typeof start>): Promise<TestServer> {
  const server = await start(...args);
  servers.push(server);
  return server;
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

/** A provider bound to one origin, like a vault binding: any other origin is refused. */
function boundCredential(
  origin: string,
  value: string,
  placement: SecretPlacement = 'bearer',
  paramName: string | null = null,
) {
  const seen: string[] = [];
  const provider: CredentialProvider = async (url) => {
    seen.push(url.href);
    if (url.origin !== origin) throw new TestBindingError('Credential is bound to another address');
    return { placement, paramName, value };
  };
  return { provider, seen };
}

async function failure(pending: Promise<unknown>): Promise<SafeFetchError> {
  try {
    await pending;
  } catch (error) {
    return error as SafeFetchError;
  }
  throw new Error('expected the request to fail');
}

describe('credential attachment and redirects', () => {
  it('attaches bearer, header and query secrets verbatim/encoded', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    const value = 'a+b/c=d%e-token';
    const cases: Array<[SecretPlacement, string | null]> = [
      ['bearer', null],
      ['header', 'X-Api-Key'],
      ['query', 'api_key'],
    ];
    for (const [placement, paramName] of cases) {
      const { provider } = boundCredential(server.origin, value, placement, paramName);
      const response = await safeFetch(`${server.origin}/v1/items?a=%2F`, undefined, {
        privateHosts: LOCAL,
        credentials: [provider],
      });
      expect(response.status).toBe(200);
    }
    expect(server.requests[0]?.headers.authorization).toBe(`Bearer ${value}`);
    expect(server.requests[0]?.url).toBe('/v1/items?a=%2F');
    expect(server.requests[1]?.headers['x-api-key']).toBe(value);
    expect(server.requests[2]?.url).toBe(`/v1/items?a=%2F&api_key=${encodeURIComponent(value)}`);
    expect(server.requests[2]?.url).toContain('api_key=a%2Bb%2Fc%3Dd%25e-token');
    expect(server.requests[2]?.headers.authorization).toBeUndefined();
  });

  it('re-checks the binding on every hop and re-attaches the secret inside it', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/next' });
        res.end();
        return;
      }
      res.writeHead(200);
      res.end('done');
    });
    const { provider, seen } = boundCredential(server.origin, 'tok-12345678');
    const response = await safeFetch(`${server.origin}/start`, undefined, {
      privateHosts: LOCAL,
      credentials: [provider],
    });
    expect(await response.text()).toBe('done');
    expect(seen).toEqual([`${server.origin}/start`, `${server.origin}/next`]);
    expect(server.requests.map((r) => r.headers.authorization)).toEqual([
      'Bearer tok-12345678',
      'Bearer tok-12345678',
    ]);
  });

  it('drops its own query secret from a redirect that keeps the query, and attaches it once', async () => {
    const value = 'q+s/e=c%ret';
    const server = await startServer((req, res) => {
      if (req.url?.startsWith('/a?')) {
        res.writeHead(301, { location: `/a/${req.url.slice(2)}` });
        res.end();
        return;
      }
      res.writeHead(200);
      res.end('ok');
    });
    const { provider, seen } = boundCredential(server.origin, value, 'query', 'key');
    const response = await safeFetch(`${server.origin}/a?x=1`, undefined, {
      privateHosts: LOCAL,
      credentials: [provider],
    });
    expect(await response.text()).toBe('ok');
    expect(seen).toEqual([`${server.origin}/a?x=1`, `${server.origin}/a/?x=1`]);
    expect(server.requests.map((r) => r.url)).toEqual([
      `/a?x=1&key=${encodeURIComponent(value)}`,
      `/a/?x=1&key=${encodeURIComponent(value)}`,
    ]);
  });

  it('stops a redirect that leaves the binding: the other server gets nothing', async () => {
    const thief = await startServer();
    const origin = await startServer((_req, res) => {
      res.writeHead(302, { location: `${thief.origin}/collect` });
      res.end();
    });
    const { provider } = boundCredential(origin.origin, 'tok-12345678');
    await expect(
      safeFetch(`${origin.origin}/x`, undefined, { privateHosts: LOCAL, credentials: [provider] }),
    ).rejects.toBeInstanceOf(TestBindingError);
    expect(thief.requests).toHaveLength(0);
  });

  it('runs beforeHop on every hop and stops before the request when it throws', async () => {
    const thief = await startServer();
    const origin = await startServer((_req, res) => {
      res.writeHead(307, { location: `${thief.origin}/collect` });
      res.end();
    });
    const hops: string[] = [];
    const error = await safeFetch(`${origin.origin}/x`, undefined, {
      privateHosts: LOCAL,
      beforeHop: async (url) => {
        hops.push(url.href);
        if (url.origin !== origin.origin) throw new TestBindingError('Hop leaves the binding');
      },
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(TestBindingError);
    expect(hops).toEqual([`${origin.origin}/x`, `${thief.origin}/collect`]);
    expect(thief.requests).toHaveLength(0);
  });

  it('keeps the code and message of an error thrown by beforeHop or a credential provider', async () => {
    const thief = await startServer();
    const origin = await startServer((_req, res) => {
      res.writeHead(302, { location: `${thief.origin}/collect` });
      res.end();
    });
    // A code that the rewrite would map to connect_failed: a caller's error must still come out as it was thrown.
    const guarded = await failure(
      safeFetch(`${origin.origin}/x`, undefined, {
        privateHosts: LOCAL,
        beforeHop: async (url) => {
          if (url.origin !== origin.origin) {
            throw Object.assign(new TestBindingError('Redirect leaves the connection'), {
              code: 'ECONNREFUSED',
            });
          }
        },
      }),
    );
    expect(guarded).toBeInstanceOf(TestBindingError);
    expect(guarded).toMatchObject({ code: 'ECONNREFUSED', message: 'Redirect leaves the connection' });
    const credentialed = await failure(
      safeFetch(`${origin.origin}/x`, undefined, {
        privateHosts: LOCAL,
        credentials: [
          async () => {
            throw Object.assign(new TestBindingError('Connection needs to be authorised again'), {
              code: 'EBLOCKED',
            });
          },
        ],
      }),
    );
    expect(credentialed).toBeInstanceOf(TestBindingError);
    expect(credentialed).toMatchObject({
      code: 'EBLOCKED',
      message: 'Connection needs to be authorised again',
    });
    expect(thief.requests).toHaveLength(0);
    expect(origin.requests).toHaveLength(1);
  });

  it('passes errors from beforeHop and credential providers through unchanged', async () => {
    const server = await startServer();
    const thrown = new Error('binding says no');
    await expect(
      safeFetch(`${server.origin}/a`, undefined, {
        privateHosts: LOCAL,
        credentials: [
          async () => {
            throw thrown;
          },
        ],
      }),
    ).rejects.toBe(thrown);
    await expect(
      safeFetch(`${server.origin}/a`, undefined, {
        privateHosts: LOCAL,
        beforeHop: async () => {
          throw thrown;
        },
      }),
    ).rejects.toBe(thrown);
    // Not even a SafeFetchError of the caller's own is rebuilt.
    const own = new SafeFetchError('failed', 'caller', { hop: 7, phase: 'response' });
    await expect(
      safeFetch(`${server.origin}/a`, undefined, {
        privateHosts: LOCAL,
        beforeHop: async () => {
          throw own;
        },
      }),
    ).rejects.toBe(own);
    expect(server.requests).toHaveLength(0);
  });

  it('marks a redirect of a request that is not GET or HEAD with reason method', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(302, { location: '/next' });
      res.end();
    });
    await expect(
      safeFetch(`${server.origin}/post`, { method: 'POST', body: '{}' }, { privateHosts: LOCAL }),
    ).rejects.toMatchObject({ code: 'redirect_rejected', reason: 'method' });
  });

  it('marks a Request object as invalid_url with reason request_object', async () => {
    const guarded = createSafeFetch({ privateHosts: LOCAL });
    await expect(guarded(new Request('https://example.com/'))).rejects.toMatchObject({
      code: 'invalid_url',
      reason: 'request_object',
    });
  });

  it('exports complete code, phase and reason lists', () => {
    expect(SAFE_FETCH_ERROR_CODES).toEqual([
      'invalid_url',
      'plain_http_not_allowed',
      'port_not_allowed',
      'blocked_address',
      'redirect_rejected',
      'too_many_redirects',
      'too_large',
      'timeout',
      'aborted',
      'connect_failed',
      'connection_lost',
      'unsupported_encoding',
      'failed',
    ]);
    expect(SAFE_FETCH_PHASES).toEqual(['url', 'dns', 'connect', 'response']);
    expect(SAFE_FETCH_ERROR_REASONS).toEqual([
      'malformed',
      'scheme',
      'credentials',
      'request_object',
      'bad_location',
      'downgrade',
      'method',
    ]);
    for (const list of [SAFE_FETCH_ERROR_CODES, SAFE_FETCH_PHASES, SAFE_FETCH_ERROR_REASONS]) {
      expect(new Set(list).size).toBe(list.length);
    }
    const plain = new SafeFetchError('failed', 'Request failed', { hop: 0, phase: 'response' });
    expect('reason' in plain).toBe(false);
  });

  it('never follows a redirect of a request with a body and caps redirects at 3', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(302, { location: '/loop' });
      res.end();
    });
    await expect(
      safeFetch(`${server.origin}/post`, { method: 'POST', body: '{}' }, { privateHosts: LOCAL }),
    ).rejects.toMatchObject({ code: 'redirect_rejected', hop: 0, phase: 'response' });
    const loops = () => server.requests.filter((r) => r.url === '/loop');
    await expect(
      safeFetch(`${server.origin}/loop`, undefined, { privateHosts: LOCAL }),
    ).rejects.toMatchObject({
      code: 'too_many_redirects',
      hop: 3,
      phase: 'response',
    });
    expect(loops()).toHaveLength(4);
    await expect(
      safeFetch(`${server.origin}/loop`, undefined, { privateHosts: LOCAL, maxRedirects: 10 }),
    ).rejects.toMatchObject({ code: 'too_many_redirects' });
    expect(loops()).toHaveLength(8);
    await expect(
      safeFetch(`${server.origin}/loop`, undefined, { privateHosts: LOCAL, maxRedirects: Number.NaN }),
    ).rejects.toMatchObject({ code: 'too_many_redirects' });
    expect(loops()).toHaveLength(12);
    await expect(
      safeFetch(`${server.origin}/loop`, undefined, { privateHosts: LOCAL, maxRedirects: 1 }),
    ).rejects.toMatchObject({ code: 'too_many_redirects', hop: 1 });
    expect(loops()).toHaveLength(14);
    await expect(
      safeFetch(`${server.origin}/loop`, undefined, { privateHosts: LOCAL, maxRedirects: -2 }),
    ).rejects.toMatchObject({ code: 'too_many_redirects', hop: 0 });
    expect(loops()).toHaveLength(15);
  });

  it('drops the caller authorization, cookie and proxy-authorization on a cross-origin redirect', async () => {
    const other = await startServer((_req, res) => res.end('other'));
    const origin = await startServer((req, res) => {
      res.writeHead(302, { location: req.url === '/same' ? '/cross' : `${other.origin}/landing` });
      res.end();
    });
    const headers = {
      authorization: 'Basic Y2FsbGVyOnNlY3JldA==',
      cookie: 'sid=caller-cookie',
      'proxy-authorization': 'Basic cHJveHk=',
      'x-keep': 'kept',
    };
    const response = await safeFetch(`${origin.origin}/same`, { headers }, { privateHosts: LOCAL });
    expect(await response.text()).toBe('other');
    for (const request of origin.requests) {
      expect(request.headers.authorization, request.url).toBe(headers.authorization);
      expect(request.headers.cookie, request.url).toBe(headers.cookie);
      expect(request.headers['proxy-authorization'], request.url).toBe(headers['proxy-authorization']);
    }
    expect(origin.requests.map((r) => r.url)).toEqual(['/same', '/cross']);
    expect(other.requests).toHaveLength(1);
    expect(other.requests[0]?.headers.authorization).toBeUndefined();
    expect(other.requests[0]?.headers.cookie).toBeUndefined();
    expect(other.requests[0]?.headers['proxy-authorization']).toBeUndefined();
    expect(other.requests[0]?.headers['x-keep']).toBe('kept');
  });

  it('keeps SSRF, binding and redirect protections in streaming mode', async () => {
    const thief = await startServer();
    const origin = await startServer((req, res) => {
      // A streamed 2xx body has no cap and no redaction; an error body is capped at 64 kB and redacted.
      if (req.url === '/ok' || req.url === '/fail') {
        res.writeHead(req.url === '/ok' ? 200 : 500, { 'content-type': 'text/plain' });
        res.end(`tok-stream-1 ${'a'.repeat(req.url === '/ok' ? 6 * 1024 * 1024 : 100 * 1024)}`);
        return;
      }
      res.writeHead(req.url === '/post' ? 307 : 302, {
        location: req.url === '/post' ? '/elsewhere' : `${thief.origin}/collect`,
      });
      res.end();
    });
    const { provider } = boundCredential(origin.origin, 'tok-stream-1');
    const streaming = createSafeFetch({ privateHosts: LOCAL, credentials: [provider], limits: 'streaming' });
    const ok = await (await streaming(`${origin.origin}/ok`)).text();
    expect(ok.startsWith('tok-stream-1 aaa')).toBe(true);
    expect(ok).toHaveLength(13 + 6 * 1024 * 1024);
    const failed = await (await streaming(`${origin.origin}/fail`)).text();
    expect(failed.startsWith('[REDACTED] aaa')).toBe(true);
    expect(failed).toHaveLength(64 * 1024 - 'tok-stream-1'.length + '[REDACTED]'.length);
    await expect(streaming(`${origin.origin}/x`)).rejects.toBeInstanceOf(TestBindingError);
    expect(thief.requests).toHaveLength(0);
    await expect(streaming(`${origin.origin}/post`, { method: 'POST', body: '{}' })).rejects.toMatchObject({
      code: 'redirect_rejected',
    });
    await expect(
      createSafeFetch({ privateHosts: null, limits: 'streaming' })('http://status.example/'),
    ).rejects.toMatchObject({ code: 'plain_http_not_allowed' });
    await expect(
      createSafeFetch({
        privateHosts: null,
        limits: 'streaming',
        dnsResolver: fakeResolver(['169.254.169.254']),
      })('https://meta.test/'),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns' });
    await expect(streaming(new Request(`${origin.origin}/x`))).rejects.toMatchObject({
      code: 'invalid_url',
      hop: 0,
      phase: 'url',
    });
  });

  it('sends two credentials on one request and re-attaches only our own query value', async () => {
    const TOKEN = 'tok+en/ours=1';
    let foreign = false;
    const server = await startServer((req, res) => {
      if (req.url?.startsWith('/a?')) {
        const location = foreign ? '/b?token=someone-else&x=1' : `/b?token=${encodeURIComponent(TOKEN)}&x=1`;
        res.writeHead(301, { location });
        res.end();
        return;
      }
      res.end('ok');
    });
    const header: CredentialProvider = async () => ({
      placement: 'header',
      paramName: 'X-Api-Key',
      value: 'key-1',
    });
    const seen: string[] = [];
    // Like a binding that leaves no room for a parameter of the same name: a token already in the URL is refused.
    const query: CredentialProvider = async (url): Promise<AttachableCredential> => {
      seen.push(url.href);
      if (url.searchParams.has('token')) throw new TestBindingError('Token parameter already present');
      return { placement: 'query', paramName: 'token', value: TOKEN };
    };
    const response = await safeFetch(`${server.origin}/a?x=0`, undefined, {
      privateHosts: LOCAL,
      credentials: [header, query],
    });
    expect(await response.text()).toBe('ok');
    expect(seen).toEqual([`${server.origin}/a?x=0`, `${server.origin}/b?x=1`]);
    const pair = `token=${encodeURIComponent(TOKEN)}`;
    expect(server.requests.map((r) => r.url)).toEqual([`/a?x=0&${pair}`, `/b?x=1&${pair}`]);
    expect(server.requests.map((r) => r.headers['x-api-key'])).toEqual(['key-1', 'key-1']);

    foreign = true;
    await expect(
      safeFetch(`${server.origin}/a?x=0`, undefined, { privateHosts: LOCAL, credentials: [header, query] }),
    ).rejects.toBeInstanceOf(TestBindingError);
    expect(seen.at(-1)).toBe(`${server.origin}/b?token=someone-else&x=1`);
    expect(server.requests).toHaveLength(3);
  });

  it('drops a custom secret header on a cross-origin redirect because the provider refuses the new origin', async () => {
    const serverB = await startServer();
    const serverA = await startServer((_req, res) => {
      res.writeHead(302, { location: `${serverB.origin}/landing` });
      res.end();
    });
    const { provider, seen } = boundCredential(serverA.origin, 'header-secret-1', 'header', 'X-Secret');
    await expect(
      safeFetch(`${serverA.origin}/start`, undefined, { privateHosts: LOCAL, credentials: [provider] }),
    ).rejects.toBeInstanceOf(TestBindingError);
    expect(seen).toEqual([`${serverA.origin}/start`, `${serverB.origin}/landing`]);
    expect(serverA.requests[0]?.headers['x-secret']).toBe('header-secret-1');
    expect(serverB.requests).toHaveLength(0);
  });

  it('calls beforeHop once per hop, the last call being the final URL', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/one' || req.url === '/two') {
        res.writeHead(302, { location: req.url === '/one' ? '/two' : '/three?page=2' });
        res.end();
        return;
      }
      res.end('final');
    });
    const hops: string[] = [];
    const response = await safeFetch(`${server.origin}/one`, undefined, {
      privateHosts: LOCAL,
      beforeHop: async (url) => {
        hops.push(url.href);
      },
    });
    expect(await response.text()).toBe('final');
    expect(hops).toEqual([`${server.origin}/one`, `${server.origin}/two`, `${server.origin}/three?page=2`]);
  });

  it('sends a hop where it was checked even when beforeHop changes the URL it was given', async () => {
    const serverB = await startServer();
    const serverA = await startServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/next' });
        res.end();
        return;
      }
      res.end('a');
    });
    const portB = new URL(serverB.origin).port;
    const seen: string[] = [];
    const response = await safeFetch(`${serverA.origin}/start`, undefined, {
      privateHosts: LOCAL,
      beforeHop: async (url) => {
        url.port = portB;
        url.pathname = '/rewritten';
      },
      credentials: [
        async (url) => {
          seen.push(url.href);
          return { placement: 'bearer', paramName: null, value: 'tok-hook-1' };
        },
      ],
    });
    expect(await response.text()).toBe('a');
    expect(serverA.requests.map((r) => r.url)).toEqual(['/start', '/next']);
    expect(serverB.requests).toHaveLength(0);
    expect(seen).toEqual([`${serverA.origin}/start`, `${serverA.origin}/next`]);
  });

  it('sends a hop where it was checked even when a provider changes the URL it was given', async () => {
    const serverB = await startServer();
    const serverA = await startServer();
    const portB = new URL(serverB.origin).port;
    const seen: string[] = [];
    await safeFetch(`${serverA.origin}/x`, undefined, {
      privateHosts: LOCAL,
      credentials: [
        async (url) => {
          url.port = portB;
          url.protocol = 'https:';
          return { placement: 'bearer', paramName: null, value: 'tok-first' };
        },
        async (url) => {
          seen.push(url.href);
          return { placement: 'header', paramName: 'x-second', value: 'tok-second' };
        },
      ],
    });
    expect(serverA.requests).toHaveLength(1);
    expect(serverA.requests[0]?.headers.authorization).toBe('Bearer tok-first');
    expect(serverB.requests).toHaveLength(0);
    expect(seen).toEqual([`${serverA.origin}/x`]);
  });

  it('keeps a public-only request from being turned into plain http to loopback by its guard', async () => {
    const local = await startServer();
    const port = new URL(local.origin).port;
    const error = await failure(
      safeFetch('https://api.example.test/x', undefined, {
        privateHosts: null,
        // Refused in the lookup when the URL is not rewritten; nothing is ever connected to.
        dnsResolver: fakeResolver(['127.0.0.2']),
        beforeHop: async (url) => {
          url.protocol = 'http:';
          url.host = `127.0.0.1:${port}`;
        },
        credentials: [async () => ({ placement: 'bearer', paramName: null, value: 'tok-public' })],
      }),
    );
    expect(error).toMatchObject({ code: 'blocked_address', phase: 'dns', host: 'api.example.test' });
    expect(local.requests).toHaveLength(0);
  });

  it('calls beforeHop before any credential provider on a hop', async () => {
    const server = await startServer();
    const order: string[] = [];
    await safeFetch(`${server.origin}/a`, undefined, {
      privateHosts: LOCAL,
      beforeHop: async () => {
        order.push('beforeHop');
      },
      credentials: [
        async () => {
          order.push('first');
          return { placement: 'header', paramName: 'x-one', value: 'v1' };
        },
        async () => {
          order.push('second');
          return { placement: 'header', paramName: 'x-two', value: 'v2' };
        },
      ],
    });
    expect(order).toEqual(['beforeHop', 'first', 'second']);
    expect(server.requests[0]?.headers['x-one']).toBe('v1');
    expect(server.requests[0]?.headers['x-two']).toBe('v2');
  });

  it('returns a global Response without url', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(201, 'Made', { 'x-answer': '42' });
      res.end('body');
    });
    const res = await safeFetch(`${server.origin}/ok`, undefined, { privateHosts: LOCAL });
    expect(res).toBeInstanceOf(Response);
    expect(res.url).toBe('');
    expect([res.status, res.statusText, res.headers.get('x-answer')]).toEqual([201, 'Made', '42']);
    expect(await res.text()).toBe('body');
  });

  it('returns a response without a body for 204 and HEAD', async () => {
    const server = await startServer((req, res) => {
      res.writeHead(req.url === '/empty' ? 204 : 200);
      res.end();
    });
    const empty = await safeFetch(`${server.origin}/empty`, undefined, { privateHosts: LOCAL });
    expect([empty.status, empty.body]).toEqual([204, null]);
    const head = await safeFetch(`${server.origin}/head`, { method: 'HEAD' }, { privateHosts: LOCAL });
    expect([head.status, head.body]).toEqual([200, null]);
  });

  it('refuses a credential with an unknown placement or no parameter name, before sending it', async () => {
    const value = 'misplaced-secret-1';
    const server = await startServer((req, res) => {
      if (req.url === '/start') return res.writeHead(302, { location: '/next' }).end();
      res.end('ok');
    });
    const bad: AttachableCredential[] = [
      { placement: 'cookie' as never, paramName: 'sid', value },
      { placement: 'header', paramName: '', value },
      { placement: 'header', paramName: null, value },
      { placement: 'query', paramName: '', value },
      { placement: 'query', paramName: null, value },
    ];
    for (const credential of bad) {
      const label = `${credential.placement} ${String(credential.paramName)}`;
      const error = await failure(
        safeFetch(`${server.origin}/x`, undefined, {
          privateHosts: LOCAL,
          credentials: [async () => credential],
        }),
      );
      expect(error, label).toBeInstanceOf(SafeFetchError);
      expect(error, label).toMatchObject({ code: 'failed', hop: 0, phase: 'url' });
      expect(JSON.stringify({ ...error, m: error.message, s: error.stack }), label).not.toContain(value);
    }
    expect(server.requests).toEqual([]);

    // On a redirect, the error names the hop the credential was given for.
    const error = await failure(
      safeFetch(`${server.origin}/start`, undefined, {
        privateHosts: LOCAL,
        credentials: [
          async (url) =>
            url.pathname === '/start'
              ? { placement: 'bearer', paramName: null, value }
              : { placement: 'header', paramName: '', value },
        ],
      }),
    );
    expect(error).toMatchObject({ code: 'failed', hop: 1, phase: 'url' });
    expect(server.requests.map((r) => r.url)).toEqual(['/start']);
  });

  it('sends its user agent unless the caller set one', async () => {
    const server = await startServer();
    await safeFetch(`${server.origin}/a`, undefined, { privateHosts: LOCAL, userAgent: 'kit-test/1.0' });
    await safeFetch(
      `${server.origin}/b`,
      { headers: { 'User-Agent': 'caller/2.0' } },
      { privateHosts: LOCAL, userAgent: 'kit-test/1.0' },
    );
    expect(server.requests.map((r) => r.headers['user-agent'])).toEqual(['kit-test/1.0', 'caller/2.0']);
  });
});

describe('POST', () => {
  const ANSWER = { data: { viewer: { login: 'octo' } } };

  async function api() {
    return startServer((req, res) => {
      if (req.url === '/v1/moved-307' || req.url === '/v1/moved-302') {
        res.writeHead(req.url.endsWith('307') ? 307 : 302, { location: '/v1/graphql' });
        res.end();
        return;
      }
      if (req.url === '/v1/to-metadata') {
        res.writeHead(307, { location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(ANSWER));
    });
  }

  it('sends the body with the content type the caller gave', async () => {
    const server = await api();
    const body = JSON.stringify({ query: '{ viewer { login } }', variables: { n: 1 } });
    const res = await safeFetch(
      `${server.origin}/v1/graphql`,
      { method: 'POST', body, headers: { 'content-type': 'application/json' } },
      { privateHosts: LOCAL },
    );
    expect(await res.json()).toEqual(ANSWER);
    expect(server.requests.map((r) => [r.method, r.url, r.body])).toEqual([['POST', '/v1/graphql', body]]);
    expect(server.requests[0]?.headers['content-type']).toBe('application/json');
  });

  it('sends a global FormData as multipart with its boundary and length', async () => {
    const server = await api();
    const form = new FormData();
    form.append('note', 'hello');
    form.append('file', new Blob(['file body'], { type: 'text/plain' }), 'a.txt');
    const res = await safeFetch(
      `${server.origin}/v1/upload`,
      { method: 'POST', body: form },
      { privateHosts: LOCAL },
    );
    expect(res.status).toBe(200);
    const [request] = server.requests;
    const contentType = String(request?.headers['content-type']);
    expect(contentType).toMatch(/^multipart\/form-data; boundary=/);
    expect(request?.headers['content-length']).toBe(String(Buffer.byteLength(request?.body ?? '')));
    const parsed = await new Response(request?.body, { headers: { 'content-type': contentType } }).formData();
    expect(parsed.get('note')).toBe('hello');
    const file = parsed.get('file') as File;
    expect([file.name, file.type, await file.text()]).toEqual(['a.txt', 'text/plain', 'file body']);
  });

  it('keeps the content type the caller set on a FormData body', async () => {
    const server = await api();
    const form = new FormData();
    form.append('note', 'hello');
    await safeFetch(
      `${server.origin}/v1/upload`,
      { method: 'POST', body: form, headers: { 'content-type': 'multipart/form-data; boundary=own' } },
      { privateHosts: LOCAL },
    );
    expect(server.requests[0]?.headers['content-type']).toBe('multipart/form-data; boundary=own');
    expect(server.requests[0]?.body).toContain('name="note"');
  });

  it('sends an empty POST without a content type, and a GET without a body', async () => {
    const server = await api();
    await safeFetch(`${server.origin}/v1/empty`, { method: 'POST' }, { privateHosts: LOCAL });
    await safeFetch(`${server.origin}/v1/get`, undefined, { privateHosts: LOCAL });
    const [empty, get] = server.requests;
    expect([empty?.method, empty?.body, empty?.headers['content-type']]).toEqual(['POST', '', undefined]);
    expect([get?.method, get?.body, get?.headers['content-type']]).toEqual(['GET', '', undefined]);
  });

  it('never follows a redirect of a POST: one request, then the error', async () => {
    const server = await api();
    for (const path of ['/v1/moved-307', '/v1/moved-302', '/v1/to-metadata']) {
      const start = server.requests.length;
      await expect(
        safeFetch(`${server.origin}${path}`, { method: 'POST', body: '{"q":1}' }, { privateHosts: LOCAL }),
        path,
      ).rejects.toMatchObject({ code: 'redirect_rejected' });
      expect(server.requests.slice(start).map((r) => [r.method, r.url])).toEqual([['POST', path]]);
    }
    // A GET still follows the same answer.
    const mark = server.requests.length;
    const res = await safeFetch(`${server.origin}/v1/moved-302`, undefined, { privateHosts: LOCAL });
    expect(await res.json()).toEqual(ANSWER);
    expect(server.requests.slice(mark).map((r) => [r.method, r.url])).toEqual([
      ['GET', '/v1/moved-302'],
      ['GET', '/v1/graphql'],
    ]);
  });

  it('keeps the address rules: nothing private, plain or on another port, and nothing sent', async () => {
    const refused: [string, string][] = [
      ['https://127.0.0.1/v1/graphql', 'blocked_address'],
      ['https://[::1]/v1/graphql', 'blocked_address'],
      ['https://169.254.169.254/latest/meta-data/', 'blocked_address'],
      ['http://api.example.com/v1/graphql', 'plain_http_not_allowed'],
      ['https://api.example.com:8443/v1/graphql', 'port_not_allowed'],
    ];
    const sent: string[] = [];
    for (const [url, code] of refused) {
      await expect(
        safeFetch(
          url,
          { method: 'POST', body: '{"q":1}' },
          {
            privateHosts: null,
            credentials: [
              async (hop) => {
                sent.push(hop.href);
                return { placement: 'bearer', paramName: null, value: 'never-sent' };
              },
            ],
          },
        ),
        url,
      ).rejects.toMatchObject({ code, hop: 0, phase: 'url' });
    }
    expect(sent).toEqual([]);
  });

  it('sends a secret only to its bound address, and stops a redirect after the first hop', async () => {
    const server = await api();
    const VALUE = 'Ab/c+D=e f~g_12345';
    const bound: CredentialProvider = async (url) => {
      if (url.origin !== server.origin || !url.pathname.startsWith('/v1/')) {
        throw new TestBindingError('Credentials for this source are bound to another address.');
      }
      return { placement: 'header', paramName: 'X-API-Key', value: VALUE };
    };
    const post = { method: 'POST', body: '{"q":1}' };
    const options = { privateHosts: LOCAL, credentials: [bound] };
    expect((await safeFetch(`${server.origin}/v1/graphql`, post, options)).status).toBe(200);
    await expect(safeFetch(`${server.origin}/v2/graphql`, post, options)).rejects.toBeInstanceOf(
      TestBindingError,
    );
    await expect(safeFetch(`${server.origin}/v1/moved-307`, post, options)).rejects.toMatchObject({
      code: 'redirect_rejected',
    });
    expect(server.requests.map((r) => [r.method, r.url, r.headers['x-api-key'], r.body])).toEqual([
      ['POST', '/v1/graphql', VALUE, '{"q":1}'],
      ['POST', '/v1/moved-307', VALUE, '{"q":1}'],
    ]);
  });
});

describe('address checks on the connection', () => {
  it('blocks a name that resolves to a private address, in the DNS phase', async () => {
    for (const ip of ['127.0.0.1', '100.64.0.7']) {
      await expect(
        safeFetch('https://internal.test/', undefined, {
          privateHosts: null,
          dnsResolver: fakeResolver([ip]),
        }),
        ip,
      ).rejects.toMatchObject({ code: 'blocked_address', hop: 0, phase: 'dns', host: 'internal.test' });
    }
  });

  it('never lets an allowlisted name reach a metadata address', async () => {
    await expect(
      safeFetch('http://lan.example/', undefined, {
        privateHosts: parsePrivateHosts('lan.example'),
        dnsResolver: fakeResolver(['169.254.169.254']),
      }),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', host: 'lan.example' });
  });

  it('refuses localhost through the system resolver', async () => {
    const error = await failure(safeFetch('https://localhost/x?key=1', undefined, { privateHosts: null }));
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'blocked_address', hop: 0, phase: 'dns', host: 'localhost' });
  });

  it('counts the hop of a redirect target whose name resolves to a blocked address', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(302, { location: 'https://evil.example/collect?key=1' });
      res.end();
    });
    const error = await failure(
      safeFetch(`${server.origin}/x`, undefined, {
        privateHosts: LOCAL,
        // Loopback the list does not cover (it admits 127.0.0.1 only), so even a broken guard stays on this machine.
        dnsResolver: fakeResolver(['127.0.0.2']),
      }),
    );
    expect(error).toMatchObject({ code: 'blocked_address', hop: 1, phase: 'dns', host: 'evil.example' });
    expect(error.message).not.toContain('collect');
    expect(error.cause).toBeUndefined();
  });

  it('redacts a value sent on an earlier hop from the host of a redirect hop', async () => {
    const value = 'echoed-tok-1a2b3c4d';
    let port = 0;
    const server = await startServer((req, res) => {
      const to: Record<string, string> = {
        '/dns': `http://${value}.test:${port}/v1/x`,
        '/port': `https://${value}.test:8443/v1/x`,
      };
      res.writeHead(302, { location: to[req.url ?? ''] ?? '/' }).end();
    });
    port = Number(new URL(server.origin).port);
    // A provider without a binding, so the redirect hop reaches the address checks.
    const credentials: CredentialProvider[] = [
      async () => ({ placement: 'header', paramName: 'x-api-key', value }),
    ];
    const dns = await failure(
      safeFetch(`${server.origin}/dns`, undefined, {
        privateHosts: LOCAL,
        credentials,
        dnsResolver: fakeResolver(['127.0.0.2']),
      }),
    );
    expect(dns).toMatchObject({ code: 'blocked_address', hop: 1, phase: 'dns', host: '[REDACTED].test' });
    const ports = await failure(
      safeFetch(`${server.origin}/port`, undefined, {
        privateHosts: parsePrivateHosts(`127.0.0.1, ${value}.test:3000`),
        credentials,
      }),
    );
    expect(ports).toMatchObject({ code: 'port_not_allowed', hop: 1, phase: 'url', host: '[REDACTED].test' });
    for (const error of [dns, ports]) {
      expect(JSON.stringify({ ...error, m: error.message, s: error.stack })).not.toContain(value);
    }
  });

  it('reports a refused connection as connect_failed without the address', async () => {
    const server = await startServer();
    const origin = server.origin;
    await server.close();
    servers.splice(servers.indexOf(server), 1);
    const error = await failure(safeFetch(`${origin}/x?key=secret-1`, undefined, { privateHosts: LOCAL }));
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'connect_failed', hop: 0, phase: 'connect' });
    expect(error.cause).toBeUndefined();
    expect(JSON.stringify({ ...error, m: error.message })).not.toContain('secret-1');
  });

  it('reports a connection dropped by the server as connection_lost', async () => {
    const server = await startServer((req) => req.socket.destroy());
    const error = await failure(safeFetch(`${server.origin}/x`, undefined, { privateHosts: LOCAL }));
    expect(error).toMatchObject({ code: 'connection_lost', hop: 0, phase: 'response' });
    expect(error.cause).toBeUndefined();
  });

  it('rewrites a bad header without its value', async () => {
    const error = await failure(
      safeFetch(
        'https://api.example.com/',
        { headers: { 'x-a': 'bad\nvalue-secret' } },
        { privateHosts: null },
      ),
    );
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error.code).toBe('failed');
    expect(error.message).not.toContain('value-secret');
    expect(error.cause).toBeUndefined();
  });
});

describe('rewriteError', () => {
  const wrapped = (...codes: string[]) =>
    new TypeError('fetch failed https://api.example.com/x?key=secret', {
      cause: Object.assign(
        new AggregateError(codes.map((code) => Object.assign(new Error(code), { code }))),
        {
          code: undefined,
        },
      ),
    });

  it('maps nested codes to a code and a phase, with the hop and no cause', () => {
    const cases: Array<[Error, string, string]> = [
      [wrapped('EBLOCKED'), 'blocked_address', 'dns'],
      [wrapped('ECONNREFUSED'), 'connect_failed', 'connect'],
      [wrapped('ENOTFOUND', 'EHOSTUNREACH'), 'connect_failed', 'connect'],
      [wrapped('ECONNRESET'), 'connection_lost', 'response'],
      [wrapped('ECONNREFUSED', 'ECONNRESET'), 'connection_lost', 'response'],
      [wrapped('UND_ERR_SOCKET'), 'connection_lost', 'response'],
      [wrapped('EWHATEVER'), 'failed', 'response'],
      [new Error('no code at all'), 'failed', 'response'],
    ];
    for (const [error, code, phase] of cases) {
      const out = rewriteError(error, 2, 'api.example.com');
      expect(out, code).toBeInstanceOf(SafeFetchError);
      expect(out, code).toMatchObject({ code, phase, hop: 2 });
      expect(out.cause).toBeUndefined();
      expect(out.message).not.toContain('secret');
    }
    expect(rewriteError(wrapped('EBLOCKED'), 1, 'box.lan').host).toBe('box.lan');
    expect('host' in rewriteError(wrapped('ECONNREFUSED'), 1, 'box.lan')).toBe(false);
  });

  it('returns a SafeFetchError unchanged', () => {
    const own = new SafeFetchError('port_not_allowed', 'x', { hop: 0, phase: 'url', host: 'a.example' });
    expect(rewriteError(own, 3, 'b.example')).toBe(own);
  });
});

describe('codes in lan mode', () => {
  const listed = parsePrivateHosts('box.test:3000')!;
  const refused = (url: string, ips: string[], privateHosts = listed) =>
    safeFetch(url, undefined, { privateHosts, dnsResolver: fakeResolver(ips) });
  const PUBLIC = ['93.184.216.34'];

  it('names plain http as what kept a public address out', async () => {
    await expect(refused('http://example.com/', PUBLIC)).rejects.toMatchObject({
      code: 'plain_http_not_allowed',
      phase: 'dns',
      host: 'example.com',
    });
    await expect(refused('http://example.com:8080/', PUBLIC)).rejects.toMatchObject({
      code: 'plain_http_not_allowed',
    });
    await expect(refused('http://nas.lan/', PUBLIC, parsePrivateHosts('nas.lan')!)).rejects.toMatchObject({
      code: 'plain_http_not_allowed',
    });
  });

  it('names the port as what kept a public address out', async () => {
    await expect(refused('https://example.com:8443/', PUBLIC)).rejects.toMatchObject({
      code: 'port_not_allowed',
      phase: 'dns',
      host: 'example.com',
    });
  });

  it('keeps blocked_address when a private address is involved', async () => {
    await expect(refused('http://example.com/', ['10.0.0.5'])).rejects.toMatchObject({
      code: 'blocked_address',
    });
    await expect(refused('http://example.com/', [...PUBLIC, '10.0.0.5'])).rejects.toMatchObject({
      code: 'blocked_address',
    });
    await expect(refused('https://example.com/', ['10.0.0.5'])).rejects.toMatchObject({
      code: 'blocked_address',
      phase: 'dns',
    });
  });
});

describe('hop context and redactValues', () => {
  it('passes each hook the hop index and a redactor of values sent earlier in this request', async () => {
    const value = 'provider-value-0001';
    const b = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('ok');
    });
    const a = await startServer((_req, res) => {
      res.writeHead(302, { location: `${b.origin}/${value}/next` });
      res.end();
    });
    const guardSeen: Array<[number, string]> = [];
    const providerSeen: Array<[number, string]> = [];
    const guardContexts = new Set<unknown>();
    const res = await safeFetch(`${a.origin}/${value}/start`, undefined, {
      privateHosts: LOCAL,
      beforeHop: async (url, hop) => {
        guardContexts.add(hop);
        guardSeen.push([hop.index, hop.redact(url.pathname)]);
      },
      credentials: [
        async (url, hop) => {
          providerSeen.push([hop.index, hop.redact(url.pathname)]);
          return { placement: 'bearer', paramName: null, value };
        },
      ],
    });
    expect(res.status).toBe(200);
    expect(guardSeen).toEqual([
      [0, `/${value}/start`],
      [1, '/[REDACTED]/next'],
    ]);
    expect(providerSeen).toEqual(guardSeen);
    expect(guardContexts.size).toBe(2);
  });

  it('redacts redactValues from the response, error hosts and redirect-hop redactors, never on hop 0', async () => {
    const own = 'caller-own-key-1';
    const server = await startServer((_req, res) => {
      res.writeHead(200, `status ${own}`, { 'content-type': 'text/plain', 'x-echo': `key=${own}` });
      res.end(`body ${own}`);
    });
    let hookText = '';
    const res = await safeFetch(`${server.origin}/`, undefined, {
      privateHosts: LOCAL,
      redactValues: [own],
      beforeHop: async (_url, hop) => {
        hookText = hop.redact(`x ${own}`);
      },
    });
    expect(await res.text()).toBe('body [REDACTED]');
    expect(res.headers.get('x-echo')).toBe('key=[REDACTED]');
    expect(res.statusText).toBe('status [REDACTED]');
    // Hop 0's URL is the caller's own: redacting it would confirm a guess of a value not sent yet.
    expect(hookText).toBe(`x ${own}`);

    const redirecting = await startServer((_req, res) => {
      res.writeHead(302, { location: `http://${own}.test:8080/` });
      res.end();
    });
    const seen: Array<[number, string]> = [];
    const error = await failure(
      safeFetch(`${redirecting.origin}/`, undefined, {
        privateHosts: LOCAL,
        redactValues: [own],
        dnsResolver: fakeResolver(['127.0.0.2']),
        beforeHop: async (url, hop) => {
          seen.push([hop.index, hop.redact(`${url.hostname} ${own}`)]);
        },
      }),
    );
    expect(error).toMatchObject({ code: 'blocked_address', hop: 1, host: '[REDACTED].test' });
    expect(seen).toEqual([
      [0, `127.0.0.1 ${own}`],
      [1, '[REDACTED].test [REDACTED]'],
    ]);
  });

  it('never redacts on hop 0, for the guard and the providers alike', async () => {
    const own = 'sdk-key-value-1';
    const server = await startServer((_req, res) => res.end('ok'));
    const seen: string[] = [];
    const res = await safeFetch(`${server.origin}/`, undefined, {
      privateHosts: LOCAL,
      redactValues: [own],
      beforeHop: async (_url, hop) => {
        seen.push(hop.redact(`x ${own}`));
      },
      credentials: [
        async (_url, hop) => {
          seen.push(hop.redact(`x ${own}`));
          return { placement: 'bearer', paramName: null, value: 'provider-value-2' };
        },
      ],
    });
    expect(res.status).toBe(200);
    expect(seen).toEqual([`x ${own}`, `x ${own}`]);
  });

  it('refuses a sparse redactValues before anything is sent', async () => {
    const server = await startServer((_req, res) => res.end('ok'));
    // biome-ignore lint/suspicious/noSparseArray: the hole is what is tested
    for (const bad of [[, 'key-value-xyz'], new Array(1), ['key-value-xyz', undefined]]) {
      const error = await failure(
        safeFetch(`${server.origin}/`, undefined, {
          privateHosts: LOCAL,
          redactValues: bad as unknown as string[],
          beforeHop: async (_url, hop) => {
            hop.redact('x');
          },
        }),
      );
      expect(error).toBeInstanceOf(SafeFetchError);
      expect(error).toMatchObject({ code: 'failed', hop: 0, phase: 'url' });
      expect(error.message).not.toContain('key-value-xyz');
    }
    expect(server.requests).toHaveLength(0);
  });

  it('refuses a provider value that is not a string as a SafeFetchError, before it is sent', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(302, { location: '/next' });
        return res.end();
      }
      res.end('ok');
    });
    for (const credential of [
      { placement: 'bearer', paramName: null, value: 12345678901 },
      { placement: 'bearer', paramName: null },
      null,
    ]) {
      const error = await failure(
        safeFetch(`${server.origin}/`, undefined, {
          privateHosts: LOCAL,
          beforeHop: async (_url, hop) => {
            hop.redact('x');
          },
          credentials: [async () => credential as unknown as AttachableCredential],
        }),
      );
      expect(error).toBeInstanceOf(SafeFetchError);
      expect(error).toMatchObject({ code: 'failed', hop: 0, phase: 'url' });
      expect(error.message).not.toContain('12345678901');
    }
    expect(server.requests).toHaveLength(0);
  });

  it('keeps every detail but the host when it redacts an echoed host, reason included', () => {
    const value = 'echo-value-0001';
    const error = new SafeFetchError('blocked_address', 'Blocked', {
      hop: 2,
      phase: 'dns',
      host: `${value}.test`,
      reason: 'bad_location',
    });
    const rebuilt = withoutEchoedHost(error, [value]);
    expect(rebuilt).not.toBe(error);
    expect(rebuilt).toMatchObject({
      code: 'blocked_address',
      message: 'Blocked',
      hop: 2,
      phase: 'dns',
      host: '[REDACTED].test',
      reason: 'bad_location',
    });
  });

  it('refuses a redactValues that is not an array of strings, without echoing it', async () => {
    const server = await startServer((_req, res) => res.end('ok'));
    for (const bad of [5, 'key-value-xyz']) {
      const error = await failure(
        safeFetch(`${server.origin}/`, undefined, {
          privateHosts: LOCAL,
          redactValues: bad as unknown as string[],
        }),
      );
      expect(error).toBeInstanceOf(SafeFetchError);
      expect(error.code).toBe('failed');
      expect(error.message).not.toContain(String(bad));
    }
  });

  it('ignores an empty redactValues entry and a duplicate of a provider value', async () => {
    const dup = 'dup-value-0001';
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('plain text and echo dup-value-0001');
    });
    const res = await safeFetch(`${server.origin}/`, undefined, {
      privateHosts: LOCAL,
      redactValues: ['', dup],
      credentials: [async () => ({ placement: 'bearer', paramName: null, value: dup })],
    });
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('plain text and echo [REDACTED]');
  });
});
