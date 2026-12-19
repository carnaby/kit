import { randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { deflateSync, gzipSync } from 'node:zlib';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  type CredentialProvider,
  createSafeFetch,
  parsePrivateHosts,
  SafeFetchError,
  type SecretPlacement,
  safeFetch,
} from '../src/index.ts';
import { startServer as start, type TestServer } from './helpers.ts';

/** Servers on 127.0.0.1 are reached through an address entry: mode `lan` for `http://127.0.0.1:<port>`. */
const LOCAL = parsePrivateHosts('127.0.0.1')!;
const R = '[REDACTED]';

const servers: TestServer[] = [];

async function startServer(...args: Parameters<typeof start>): Promise<TestServer> {
  const server = await start(...args);
  servers.push(server);
  return server;
}

/** Every rejection nobody handled while this file ran: a stream or a timer that failed on its own. */
const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown) => unhandled.push(reason);

beforeAll(() => {
  process.on('unhandledRejection', onUnhandled);
});

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(servers.splice(0).map((s) => s.close()));
  // Give a late rejection a chance to surface before it is checked.
  await new Promise((done) => setTimeout(done, 20));
  expect(unhandled.splice(0)).toEqual([]);
});

afterAll(() => {
  process.off('unhandledRejection', onUnhandled);
});

/** A provider for one origin, like a vault binding: any other origin is refused. */
function boundCredential(
  origin: string,
  value: string,
  placement: SecretPlacement = 'bearer',
  paramName: string | null = null,
): CredentialProvider {
  return async (url) => {
    if (url.origin !== origin) throw new Error('Credential is bound to another address');
    return { placement, paramName, value };
  };
}

async function failure(pending: Promise<unknown>): Promise<SafeFetchError> {
  try {
    await pending;
  } catch (error) {
    return error as SafeFetchError;
  }
  throw new Error('expected the request to fail');
}

/** Everything an error carries that a log could print. */
const printed = (error: Error): string =>
  JSON.stringify({ ...error, m: error.message, s: error.stack, c: String(error.cause) });

/**
 * A server whose `/slow-body` sends the headers and a first chunk, then nothing until the test ends; `sent`
 * resolves once that chunk has gone out.
 */
async function slowBodyServer(): Promise<{ server: TestServer; sent: () => Promise<void> }> {
  let markSent: () => void = () => undefined;
  let sent = new Promise<void>((done) => {
    markSent = done;
  });
  const server = await startServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.write('first chunk ', () => markSent());
  });
  return {
    server,
    sent: async () => {
      await sent;
      sent = new Promise<void>((done) => {
        markSent = done;
      });
    },
  };
}

/**
 * Error bodies above 64 kB with the token echoed across the cut, and the checks that it is redacted there: echoes
 * before the cut shrink the text when redacted, which must not pull the straddling one into the result.
 */
async function expectStraddlingEchoRedacted(limits: 'strict' | 'streaming'): Promise<void> {
  const token = 'straddle-secret-token-0123456789';
  const at = 64 * 1024 - 6;
  const echoes = `${token} `.repeat(500);
  const bs = String.fromCharCode(92);
  const hex = (c: string) => c.charCodeAt(0).toString(16).padStart(2, '0');
  /** The widest spellings in the bound: every character as a JSON escape (6 bytes), and as a percent escape whose "%" is a JSON escape (8 bytes). */
  const wide: Record<string, string> = {
    '/escaped': [...token].map((c) => `${bs}u00${hex(c)}`).join(''),
    '/escaped-percent': [...token].map((c) => `${bs}u0025${hex(c)}`).join(''),
  };
  const bodies: Record<string, string> = {
    '/plain': `${'a'.repeat(at)}${token}${'b'.repeat(70 * 1024 - at - token.length)}`,
    '/shifted': `${echoes}${'a'.repeat(at - echoes.length)}${token}${'b'.repeat(70 * 1024 - at - token.length)}`,
  };
  for (const [path, wire] of Object.entries(wide))
    bodies[path] = `${'a'.repeat(at)}${wire}${'b'.repeat(6 * 1024)}`;
  // An echo cut off at the end of what is read (64 kB plus 16 bytes per byte of the value), after echoes that
  // shrink when redacted: it must not move into the first 64 kB of the result.
  const readEnd = 64 * 1024 + 16 * token.length - 6;
  bodies['/read-end'] = `${echoes}${'a'.repeat(readEnd - echoes.length)}${token}${'b'.repeat(8 * 1024)}`;
  const server = await startServer((req, res) => {
    res.writeHead(500, { 'content-type': 'text/plain' });
    res.end(bodies[req.url ?? ''] ?? '');
  });
  const guarded = createSafeFetch({
    privateHosts: LOCAL,
    limits,
    credentials: [boundCredential(server.origin, token)],
  });
  for (const path of Object.keys(bodies)) {
    const res = await guarded(`${server.origin}${path}`);
    expect(res.status, path).toBe(500);
    const text = await res.text();
    expect(Buffer.byteLength(text), path).toBeLessThanOrEqual(64 * 1024);
    const spelled = wide[path] ?? token;
    for (let n = 4; n < spelled.length; n += 1) {
      expect(text.endsWith(spelled.slice(0, n)), `${path} ${n}`).toBe(false);
    }
    expect(text, path).not.toContain(spelled.slice(0, -1));
    expect(text.startsWith(['/shifted', '/read-end'].includes(path) ? `${R} ` : 'aaa'), path).toBe(true);
  }
}

/**
 * A server whose every answer is a 500 with its headers sent at once and a body that trickles one byte every 20 ms
 * until the connection closes; `x-kept` is a header that must survive.
 */
async function tricklingErrorServer(): Promise<TestServer> {
  return startServer((_req, res) => {
    res.writeHead(500, { 'content-type': 'text/plain', 'x-kept': 'yes' });
    res.flushHeaders();
    const timer = setInterval(() => res.write('.'), 20);
    res.on('close', () => clearInterval(timer));
  });
}

describe('limits, errors and echo redaction', () => {
  it('caps strict responses at 5 MB even when the caller asks for more', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(Buffer.alloc(6 * 1024 * 1024, 97));
    });
    const error = await failure(
      safeFetch(`${server.origin}/big`, undefined, { privateHosts: LOCAL, maxBytes: 10 * 1024 * 1024 }),
    );
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'too_large', hop: 0, phase: 'response' });
    expect(error.cause).toBeUndefined();
  });

  it('keeps the caps when an option is NaN, infinite, negative or huge, and rewrites option errors', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/late') {
        setTimeout(() => {
          res.writeHead(200);
          res.end('late');
        }, 50);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(Buffer.alloc(6 * 1024 * 1024, 97));
    });
    for (const maxBytes of [Number.NaN, Number.POSITIVE_INFINITY]) {
      await expect(
        safeFetch(`${server.origin}/big`, undefined, { privateHosts: LOCAL, maxBytes }),
        String(maxBytes),
      ).rejects.toMatchObject({ code: 'too_large' });
    }
    const negative = await failure(
      safeFetch(`${server.origin}/late`, undefined, { privateHosts: LOCAL, timeoutMs: -5 }),
    );
    expect(negative).toBeInstanceOf(SafeFetchError);
    expect(negative.code).toBe('timeout');
    // A timer above 2^31-1 ms would fire after 1 ms in Node; the clamp keeps it a long timeout.
    const huge = await safeFetch(`${server.origin}/late`, undefined, {
      privateHosts: LOCAL,
      limits: 'streaming',
      timeoutMs: 1e12,
    });
    expect(await huge.text()).toBe('late');
    const nan = await safeFetch(`${server.origin}/late`, undefined, {
      privateHosts: LOCAL,
      timeoutMs: Number.NaN,
    });
    expect(await nan.text()).toBe('late');
    const badHeader = await failure(
      safeFetch(`${server.origin}/late`, { headers: { 'x-bad': 'secret\nvalue' } }, { privateHosts: LOCAL }),
    );
    expect(badHeader).toBeInstanceOf(SafeFetchError);
    expect(badHeader.code).toBe('failed');
    expect(badHeader.message).not.toContain('secret');
    expect(badHeader.cause).toBeUndefined();
  });

  it('caps maxRedirects at 3 and limits at 5 MB / 10 s even when asked for more', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/big') {
        res.writeHead(200, { 'content-type': 'text/plain', 'content-length': String(6 * 1024 * 1024) });
        res.end(Buffer.alloc(6 * 1024 * 1024, 97));
        return;
      }
      if (req.url === '/ok') {
        res.end('ok');
        return;
      }
      res.writeHead(302, { location: `/r${Number(req.url?.slice(2) ?? 0) + 1}` });
      res.end();
    });
    const redirects = await failure(
      safeFetch(`${server.origin}/r0`, undefined, { privateHosts: LOCAL, maxRedirects: 10 }),
    );
    expect(redirects).toMatchObject({ code: 'too_many_redirects', hop: 3, phase: 'response' });
    expect(server.requests.map((r) => r.url)).toEqual(['/r0', '/r1', '/r2', '/r3']);

    // A declared length above the cap is refused before the body is read.
    await expect(
      safeFetch(`${server.origin}/big`, undefined, { privateHosts: LOCAL, maxBytes: 64 * 1024 * 1024 }),
    ).rejects.toMatchObject({ code: 'too_large', phase: 'response' });

    const timeout = vi.spyOn(AbortSignal, 'timeout');
    await (
      await safeFetch(`${server.origin}/ok`, undefined, { privateHosts: LOCAL, timeoutMs: 60_000 })
    ).text();
    await (await safeFetch(`${server.origin}/ok`, undefined, { privateHosts: LOCAL })).text();
    await (
      await safeFetch(`${server.origin}/ok`, undefined, { privateHosts: LOCAL, timeoutMs: 2_500 })
    ).text();
    expect(timeout.mock.calls.map(([ms]) => ms)).toEqual([10_000, 10_000, 2_500]);
    // Streaming has no timeout of its own; one the caller asks for is kept.
    timeout.mockClear();
    await (
      await safeFetch(`${server.origin}/ok`, undefined, { privateHosts: LOCAL, limits: 'streaming' })
    ).text();
    await (
      await safeFetch(`${server.origin}/ok`, undefined, {
        privateHosts: LOCAL,
        limits: 'streaming',
        timeoutMs: 60_000,
      })
    ).text();
    expect(timeout.mock.calls.map(([ms]) => ms)).toEqual([60_000]);
  });

  it('caps a chunked strict response without content-length while reading it', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write(Buffer.alloc(1024, 97));
      res.end(Buffer.alloc(1024, 98));
    });
    await expect(
      safeFetch(`${server.origin}/chunked`, undefined, { privateHosts: LOCAL, maxBytes: 1500 }),
    ).rejects.toMatchObject({ code: 'too_large' });
    const fits = await safeFetch(`${server.origin}/chunked`, undefined, {
      privateHosts: LOCAL,
      maxBytes: 4096,
    });
    expect((await fits.text()).length).toBe(2048);
  });

  it('returns a strict binary body byte for byte', async () => {
    const binary = randomBytes(4096);
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(binary);
    });
    const response = await safeFetch(`${server.origin}/bin`, undefined, {
      privateHosts: LOCAL,
      credentials: [boundCredential(server.origin, 'unrelated-token-value')],
    });
    expect(Buffer.from(await response.arrayBuffer()).equals(binary)).toBe(true);
  });

  it('times out with a message that names neither URL nor secret', async () => {
    const server = await startServer(() => undefined);
    const error = await failure(
      safeFetch(`${server.origin}/slow?q=1`, undefined, {
        privateHosts: LOCAL,
        credentials: [boundCredential(server.origin, 'tok-timeout-1', 'query', 'key')],
        timeoutMs: 100,
      }),
    );
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'timeout', hop: 0, phase: 'connect' });
    expect(error.message).toBe('Request timed out');
    expect(error.cause).toBeUndefined();
    expect(printed(error)).not.toContain('tok-timeout-1');
    expect(printed(error)).not.toContain('/slow');
  });

  it('reports a caller abort as aborted without a cause', async () => {
    const server = await startServer(() => undefined);
    const controller = new AbortController();
    const pending = failure(
      safeFetch(`${server.origin}/slow`, { signal: controller.signal }, { privateHosts: LOCAL }),
    );
    setTimeout(() => controller.abort(), 50);
    const error = await pending;
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'aborted', hop: 0, phase: 'connect' });
    expect(error.message).toBe('Request aborted');
    expect(error.cause).toBeUndefined();
  });

  it('reports a caller AbortSignal.timeout as timeout', async () => {
    const server = await startServer((_req, res) => {
      setTimeout(() => res.end('late'), 300);
    });
    const error = await failure(
      safeFetch(`${server.origin}/slow`, { signal: AbortSignal.timeout(50) }, { privateHosts: LOCAL }),
    );
    expect(error).toMatchObject({ code: 'timeout', message: 'Request timed out' });
  });

  it('reports an expired caller timeout and a combined caller signal by their reason', async () => {
    const server = await startServer(() => undefined);
    const expired = AbortSignal.timeout(0);
    await new Promise((done) => setTimeout(done, 20));
    const before = await failure(
      safeFetch(`${server.origin}/x`, { signal: expired }, { privateHosts: LOCAL }),
    );
    expect(before.code).toBe('timeout');
    const controller = new AbortController();
    const combined = AbortSignal.any([AbortSignal.timeout(50), controller.signal]);
    const late = await failure(
      safeFetch(`${server.origin}/slow`, { signal: combined }, { privateHosts: LOCAL }),
    );
    expect(late.code).toBe('timeout');
    const other = new AbortController();
    const quick = AbortSignal.any([AbortSignal.timeout(5000), other.signal]);
    const pending = failure(safeFetch(`${server.origin}/slow`, { signal: quick }, { privateHosts: LOCAL }));
    other.abort();
    expect((await pending).code).toBe('aborted');
  });

  it('reports a caller abort as aborted whatever reason it carries, and an aborted signal before the start', async () => {
    const server = await startServer(() => undefined);
    const controller = new AbortController();
    const pending = failure(
      safeFetch(`${server.origin}/slow`, { signal: controller.signal }, { privateHosts: LOCAL }),
    );
    setTimeout(() => controller.abort(new Error('reason with secret-reason-1')), 50);
    const error = await pending;
    expect(error).toMatchObject({ code: 'aborted', hop: 0 });
    expect(printed(error)).not.toContain('secret-reason-1');
    const before = await failure(
      safeFetch(`${server.origin}/slow`, { signal: AbortSignal.abort() }, { privateHosts: LOCAL }),
    );
    expect(before).toMatchObject({ code: 'aborted', hop: 0 });
  });

  it.each(['strict', 'streaming'] as const)(
    'maps a caller abort during the body to aborted (%s)',
    async (limits) => {
      const { server, sent } = await slowBodyServer();
      const ac = new AbortController();
      const options = { privateHosts: LOCAL, limits };
      let error: SafeFetchError;
      if (limits === 'strict') {
        const pending = failure(safeFetch(`${server.origin}/slow-body`, { signal: ac.signal }, options));
        await sent();
        // The chunk is out; give the client a moment to take the headers, so the abort hits the body.
        await new Promise((done) => setTimeout(done, 100));
        ac.abort();
        error = await pending;
      } else {
        const res = await safeFetch(`${server.origin}/slow-body`, { signal: ac.signal }, options);
        const reader = res.body!.getReader();
        expect(new TextDecoder().decode((await reader.read()).value)).toBe('first chunk ');
        const next = failure(reader.read());
        ac.abort();
        error = await next;
      }
      expect(error).toBeInstanceOf(SafeFetchError);
      expect(error).toMatchObject({ code: 'aborted', hop: 0, phase: 'response' });
      expect(error.cause).toBeUndefined();
    },
  );

  it.each(['strict', 'streaming'] as const)(
    'maps our timeout during the body to timeout (%s)',
    async (limits) => {
      const { server } = await slowBodyServer();
      const options = { privateHosts: LOCAL, limits, timeoutMs: 150 };
      let error: SafeFetchError;
      if (limits === 'strict') {
        error = await failure(safeFetch(`${server.origin}/slow-body`, undefined, options));
      } else {
        const res = await safeFetch(`${server.origin}/slow-body`, undefined, options);
        error = await failure(res.text());
      }
      expect(error).toBeInstanceOf(SafeFetchError);
      expect(error).toMatchObject({ code: 'timeout', hop: 0, phase: 'response' });
      expect(error.cause).toBeUndefined();
    },
  );

  it('leaves no unhandled rejection when a streamed body is aborted before anyone reads it', async () => {
    const { server } = await slowBodyServer();
    const ac = new AbortController();
    const res = await safeFetch(
      `${server.origin}/slow-body`,
      { signal: ac.signal },
      { privateHosts: LOCAL, limits: 'streaming' },
    );
    ac.abort();
    await new Promise((done) => setTimeout(done, 50));
    // Read late: the error is still ours.
    await expect(res.text()).rejects.toMatchObject({ code: 'aborted', phase: 'response' });
  });

  it('maps a connection lost while streaming a body to connection_lost', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.write('part ', () => res.socket?.destroy());
    });
    const res = await safeFetch(`${server.origin}/cut`, undefined, {
      privateHosts: LOCAL,
      limits: 'streaming',
    });
    const error = await failure(res.text());
    expect(error).toBeInstanceOf(SafeFetchError);
    expect(error).toMatchObject({ code: 'connection_lost', hop: 0, phase: 'response' });
    expect(error.cause).toBeUndefined();
  });

  it('keeps a Location carrying our secret out of the error', async () => {
    const TOKEN = 'loc-secret-Value-123';
    const queryToken = (origin: string) => boundCredential(origin, TOKEN, 'query', 'token');
    let port = 0;
    const server = await startServer((req, res) => {
      const locations: Record<string, string> = {
        '/query': `http://127.0.0.1:${port}/x?token=${TOKEN}`,
        '/path': `http://127.0.0.1:${port}/${TOKEN}/x`,
        '/elsewhere': `http://127.0.0.2:${port}/${TOKEN}?token=${TOKEN}`,
        '/bad': `http://[${TOKEN}/x`,
      };
      res.writeHead(302, { location: locations[req.url?.split('?')[0] ?? ''] ?? '/query' });
      res.end();
    });
    port = Number(new URL(server.origin).port);
    const credentials = [queryToken(server.origin)];
    const cases: Array<[string, RequestInit | undefined, string]> = [
      ['/query', { method: 'POST', body: '{}' }, 'redirect_rejected'],
      ['/path', { method: 'POST', body: '{}' }, 'redirect_rejected'],
      ['/elsewhere', undefined, 'blocked_address'],
      ['/bad', undefined, 'redirect_rejected'],
      ['/path', undefined, 'too_many_redirects'],
    ];
    for (const [path, init, code] of cases) {
      const err = await failure(
        safeFetch(`${server.origin}${path}`, init, { privateHosts: LOCAL, credentials }),
      );
      expect(err, path).toBeInstanceOf(SafeFetchError);
      expect(err.code, path).toBe(code);
      expect(printed(err), path).not.toContain(TOKEN);
    }
  });

  it('redacts an echoed secret in JSON fields, text and headers (raw, URL-encoded, escaped, base64)', async () => {
    const value = 'Echo/Tok+en=42';
    const basic = Buffer.from(`user:${value}`).toString('base64');
    const server = await startServer((req, res) => {
      if (req.url === '/json') {
        res.writeHead(200, { 'content-type': 'application/json', 'x-echo': value });
        res.end(JSON.stringify({ raw: value, url: encodeURIComponent(value), keep: 'ok' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`raw=${value} escaped=${value.replace('/', '\\/')} basic=${basic}`);
    });
    const credentials = [boundCredential(server.origin, value)];
    const json = await safeFetch(`${server.origin}/json`, undefined, { privateHosts: LOCAL, credentials });
    expect(await json.json()).toEqual({ raw: R, url: R, keep: 'ok' });
    expect(json.headers.get('x-echo')).toBe(R);
    const text = await (
      await safeFetch(`${server.origin}/text`, undefined, { privateHosts: LOCAL, credentials })
    ).text();
    for (const form of [value, encodeURIComponent(value), basic]) {
      expect(text).not.toContain(form);
    }
    expect(text).toContain(R);
  });

  it('redacts a digits-only value echoed as a JSON number too long for a double', async () => {
    const value = '12345678901234567890';
    const server = await startServer((req, res) => {
      res.writeHead(req.url === '/fail' ? 500 : 200, { 'content-type': 'application/json' });
      res.end(`{"echo":${value},"keep":1}`);
    });
    const credentials = [boundCredential(server.origin, value)];
    for (const [limits, path] of [
      ['strict', '/ok'],
      ['streaming', '/fail'],
    ] as const) {
      const res = await safeFetch(`${server.origin}${path}`, undefined, {
        privateHosts: LOCAL,
        credentials,
        limits,
      });
      const text = await res.text();
      // A double keeps 17 significant digits: the parsed number must not leak them.
      expect(text, limits).not.toContain(value.slice(0, 12));
      expect(JSON.parse(text), limits).toEqual({ echo: R, keep: 1 });
    }
  });

  it('bounds the read of a trickling error body in streaming mode when the caller set no timeout', async () => {
    const realTimeout = AbortSignal.timeout.bind(AbortSignal);
    // The 10 s bound runs in 200 ms here; any other timeout stays as asked.
    const timeout = vi
      .spyOn(AbortSignal, 'timeout')
      .mockImplementation((ms) => realTimeout(ms === 10_000 ? 200 : ms));
    const server = await tricklingErrorServer();
    const options = { privateHosts: LOCAL, limits: 'streaming' } as const;
    // The response keeps its status; the body that did not arrive in time is dropped whole.
    const bounded = await safeFetch(`${server.origin}/slow`, undefined, options);
    expect(bounded.status).toBe(500);
    expect(await bounded.text()).toBe('');
    expect(timeout.mock.calls.map(([ms]) => ms)).toEqual([10_000]);

    // A timeout the caller set is the only one.
    timeout.mockClear();
    const own = await safeFetch(`${server.origin}/slow`, undefined, { ...options, timeoutMs: 300 });
    expect(own.status).toBe(500);
    expect(await own.text()).toBe('');
    expect(timeout.mock.calls.map(([ms]) => ms)).toEqual([300]);
  });

  it('redacts a value sent on an earlier hop of the same request', async () => {
    const value = 'first-hop-token-1';
    let port = 0;
    const second = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain', 'x-echo': value });
      res.end(`echo ${value}`);
    });
    const first = await startServer((_req, res) => {
      res.writeHead(302, { location: `http://127.0.0.1:${port}/next` });
      res.end();
    });
    port = Number(new URL(second.origin).port);
    // Sent only to the first origin; the second one echoes it anyway.
    const provider: CredentialProvider = async (url) =>
      url.origin === first.origin
        ? { placement: 'bearer', paramName: null, value }
        : { placement: 'header', paramName: 'x-other', value: 'other-value' };
    const res = await safeFetch(`${first.origin}/start`, undefined, {
      privateHosts: LOCAL,
      credentials: [provider],
    });
    expect(res.headers.get('x-echo')).toBe(R);
    expect(await res.text()).toBe(`echo ${R}`);
  });

  it('redacts an echoed secret in the status text', async () => {
    const value = 'Status/Echo+tok=7';
    const server = await startServer((_req, res) => {
      res.writeHead(401, `bad token ${value}`, { 'content-type': 'text/plain' });
      res.end('denied');
    });
    const credentials = [boundCredential(server.origin, value)];
    for (const limits of ['strict', 'streaming'] as const) {
      const response = await safeFetch(`${server.origin}/x`, undefined, {
        privateHosts: LOCAL,
        credentials,
        limits,
      });
      expect(response.status, limits).toBe(401);
      expect(response.statusText, limits).toBe(`bad token ${R}`);
      expect(await response.text(), limits).toBe('denied');
    }
  });

  it('returns a strict JSON body byte for byte when nothing was echoed', async () => {
    const raw = '{ "id": 12345678901234567890123, "price": 1.50,\n  "keep": "ok" }';
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(raw);
    });
    const credentials = [boundCredential(server.origin, 'unrelated-token-value')];
    const response = await safeFetch(`${server.origin}/x`, undefined, { privateHosts: LOCAL, credentials });
    expect(await response.text()).toBe(raw);
  });

  it('replaces the whole text of a response that echoes a value with a backslash, also broken JSON', async () => {
    const value = 'ab"cd\\ef-token-123';
    const escaped = JSON.stringify(value).slice(1, -1);
    const server = await startServer((req, res) => {
      if (req.url === '/broken-json') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(`{"echo":"${escaped}","truncated`);
        return;
      }
      res.writeHead(400, { 'content-type': 'text/plain' });
      res.end(`invalid key "${escaped}" (escaped) or ${value} (raw)`);
    });
    const credentials = [boundCredential(server.origin, value, 'header', 'x-key')];
    const broken = await (
      await safeFetch(`${server.origin}/broken-json`, undefined, { privateHosts: LOCAL, credentials })
    ).text();
    expect(broken).toBe(R);
    const text = await (
      await safeFetch(`${server.origin}/text`, undefined, { privateHosts: LOCAL, credentials })
    ).text();
    expect(text).toBe(R);
    const streamed = await (
      await safeFetch(`${server.origin}/text`, undefined, {
        privateHosts: LOCAL,
        credentials,
        limits: 'streaming',
      })
    ).text();
    expect(streamed).toBe(R);
  });

  it('returns a global Response without url and with redacted headers in streaming 2xx', async () => {
    const value = 'q+uery/secret=99';
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'x-echo': `key=${value}`, 'x-plain': 'ok' });
      res.end('data: hello\n\n');
    });
    const credentials = [boundCredential(server.origin, value, 'query', 'api_key')];
    for (const limits of ['streaming', 'strict'] as const) {
      const response = await safeFetch(`${server.origin}/v1/stream?x=1`, undefined, {
        privateHosts: LOCAL,
        credentials,
        limits,
      });
      expect(response, limits).toBeInstanceOf(Response);
      expect(response.url, limits).toBe('');
      expect(response.headers.get('x-echo'), limits).toBe(`key=${R}`);
      expect(response.headers.get('x-plain'), limits).toBe('ok');
      expect(await response.text(), limits).toBe('data: hello\n\n');
    }
    expect(server.requests.map((r) => r.url)).toEqual([
      `/v1/stream?x=1&api_key=${encodeURIComponent(value)}`,
      `/v1/stream?x=1&api_key=${encodeURIComponent(value)}`,
    ]);
  });

  it('drops content-length, content-encoding and transfer-encoding from the response', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/gzip') {
        // A decoded body must not keep the encoding of the one on the wire.
        const body = gzipSync('plain text');
        res.writeHead(200, {
          'content-type': 'text/plain',
          'content-encoding': 'gzip',
          'content-length': body.length,
        });
        res.end(body);
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain', 'content-length': '5' });
      res.end('hello');
    });
    for (const limits of ['strict', 'streaming'] as const) {
      for (const path of ['/gzip', '/plain']) {
        const response = await safeFetch(`${server.origin}${path}`, undefined, {
          privateHosts: LOCAL,
          limits,
        });
        expect(response.headers.get('content-encoding'), `${limits} ${path}`).toBeNull();
        expect(response.headers.get('transfer-encoding'), `${limits} ${path}`).toBeNull();
        expect(response.headers.get('content-length'), `${limits} ${path}`).toBeNull();
        expect(response.headers.get('content-type'), `${limits} ${path}`).toBe('text/plain');
        expect(await response.text(), `${limits} ${path}`).toBe(path === '/gzip' ? 'plain text' : 'hello');
      }
    }
  });

  it('keeps every Set-Cookie header separate', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, {
        'content-type': 'text/plain',
        'set-cookie': ['a=1; Path=/', 'b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT'],
      });
      res.end('ok');
    });
    for (const limits of ['streaming', 'strict'] as const) {
      const response = await safeFetch(`${server.origin}/c`, undefined, { privateHosts: LOCAL, limits });
      expect(response.headers.getSetCookie(), limits).toEqual([
        'a=1; Path=/',
        'b=2; Expires=Wed, 21 Oct 2026 07:28:00 GMT',
      ]);
      await response.text();
    }
  });

  it('streams 2xx bodies untouched in streaming mode but still redacts error bodies', async () => {
    const binary = randomBytes(2048);
    const value = 'stream-secret-77';
    const server = await startServer((req, res) => {
      if (req.url === '/ok') {
        res.writeHead(200, { 'content-type': 'audio/mpeg' });
        res.end(binary);
        return;
      }
      if (req.url === '/echo') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end(`ok ${value}`);
        return;
      }
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end(`boom ${value}`);
    });
    const guardedFetch = createSafeFetch({
      privateHosts: LOCAL,
      credentials: [boundCredential(server.origin, value)],
      limits: 'streaming',
    });
    const ok = await guardedFetch(`${server.origin}/ok`);
    expect(Buffer.from(await ok.arrayBuffer()).equals(binary)).toBe(true);
    // A streamed 2xx body is not redacted: the caller asked for the stream as it is.
    expect(await (await guardedFetch(`${server.origin}/echo`)).text()).toBe(`ok ${value}`);
    const failed = await guardedFetch(`${server.origin}/fail`, { method: 'GET' });
    expect(failed.status).toBe(500);
    expect(await failed.text()).toBe(`boom ${R}`);
  });

  it('lets a streamed 2xx body be read with a BYOB reader, like a fetch body', async () => {
    const binary = randomBytes(3000);
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.write(binary.subarray(0, 1000), () => res.end(binary.subarray(1000)));
    });
    const res = await safeFetch(`${server.origin}/bin`, undefined, {
      privateHosts: LOCAL,
      limits: 'streaming',
    });
    const reader = res.body!.getReader({ mode: 'byob' });
    const parts: Buffer[] = [];
    for (;;) {
      const { done, value } = await reader.read(new Uint8Array(512));
      if (done) break;
      parts.push(Buffer.from(value));
    }
    expect(Buffer.concat(parts).equals(binary)).toBe(true);
  });

  it('fails closed on a limits value it does not know: the strict caps apply', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(Buffer.alloc(6 * 1024 * 1024, 97));
    });
    for (const limits of ['STRICT', 'Streaming', 'none', ''] as never[]) {
      await expect(
        safeFetch(`${server.origin}/big`, undefined, { privateHosts: LOCAL, limits }),
        String(limits),
      ).rejects.toMatchObject({ code: 'too_large' });
    }
  });

  it('redacts an echo that straddles the 64 kB cut of a streamed error body', async () => {
    await expectStraddlingEchoRedacted('streaming');
  });

  it('streams a 2xx body above 5 MB in streaming mode without maxBytes and cuts a large error body to 64 kB', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/big') {
        res.writeHead(200, { 'content-type': 'application/octet-stream' });
        res.end(Buffer.alloc(6 * 1024 * 1024, 1));
        return;
      }
      res.writeHead(502, { 'content-type': 'text/plain', 'content-length': String(200 * 1024) });
      res.end(Buffer.alloc(200 * 1024, 97));
    });
    const streaming = createSafeFetch({ privateHosts: LOCAL, limits: 'streaming' });
    expect((await (await streaming(`${server.origin}/big`)).arrayBuffer()).byteLength).toBe(6 * 1024 * 1024);
    expect((await (await streaming(`${server.origin}/err`)).text()).length).toBe(64 * 1024);
  });
});

describe('error bodies', () => {
  it('keeps the status of a large strict error body and cuts it to 64 kB', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain', 'content-length': String(6 * 1024 * 1024) });
      res.end(Buffer.alloc(6 * 1024 * 1024, 97));
    });
    const res = await safeFetch(`${server.origin}/big`, undefined, { privateHosts: LOCAL });
    expect(res.status).toBe(500);
    expect((await res.arrayBuffer()).byteLength).toBe(64 * 1024);
  });

  it('keeps the status of a strict error body that is slower than the request limit', async () => {
    const server = await tricklingErrorServer();
    const res = await safeFetch(`${server.origin}/slow`, undefined, { privateHosts: LOCAL, timeoutMs: 200 });
    expect(res.status).toBe(500);
    expect(res.headers.get('x-kept')).toBe('yes');
    expect(await res.text()).toBe('');
  });

  it('does the same for a caller AbortSignal.timeout', async () => {
    const server = await tricklingErrorServer();
    const res = await safeFetch(
      `${server.origin}/slow`,
      { signal: AbortSignal.timeout(200) },
      { privateHosts: LOCAL },
    );
    expect(res.status).toBe(500);
    expect(res.headers.get('x-kept')).toBe('yes');
    expect(await res.text()).toBe('');
  });

  it('keeps a lower maxBytes for an error body', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end(Buffer.alloc(10 * 1024, 97));
    });
    const res = await safeFetch(`${server.origin}/err`, undefined, { privateHosts: LOCAL, maxBytes: 1024 });
    expect(res.status).toBe(500);
    const length = (await res.arrayBuffer()).byteLength;
    expect(length).toBeGreaterThan(0);
    expect(length).toBeLessThanOrEqual(1024);
  });

  it('still reports a caller abort while an error body is read', async () => {
    for (const limits of ['strict', 'streaming'] as const) {
      const controller = new AbortController();
      const server = await startServer((_req, res) => {
        res.writeHead(500, { 'content-type': 'text/plain' });
        res.write('first chunk ', () => setTimeout(() => controller.abort(), 50));
      });
      const error = await failure(
        safeFetch(`${server.origin}/slow`, { signal: controller.signal }, { privateHosts: LOCAL, limits }),
      );
      expect(error, limits).toBeInstanceOf(SafeFetchError);
      expect(error, limits).toMatchObject({ code: 'aborted', hop: 0, phase: 'response' });
    }
  });

  it('returns an empty error body when the connection drops while reading it', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain', 'x-kept': 'yes' });
      res.write('part of the body ', () => res.socket?.destroy());
    });
    for (const limits of ['strict', 'streaming'] as const) {
      const res = await safeFetch(`${server.origin}/cut`, undefined, { privateHosts: LOCAL, limits });
      expect(res.status, limits).toBe(500);
      expect(res.headers.get('x-kept'), limits).toBe('yes');
      expect(await res.text(), limits).toBe('');
    }
  });

  it('returns an empty error body when it fails to decode', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain', 'content-encoding': 'gzip', 'x-kept': 'yes' });
      res.end('this is not gzip at all');
    });
    for (const limits of ['strict', 'streaming'] as const) {
      const res = await safeFetch(`${server.origin}/bad-gzip`, undefined, { privateHosts: LOCAL, limits });
      expect(res.status, limits).toBe(500);
      expect(res.headers.get('x-kept'), limits).toBe('yes');
      expect(await res.text(), limits).toBe('');
    }
  });

  it('never returns an error body above a maxBytes lower than the redaction marker', async () => {
    const long = 'tiny-limit-token-0001';
    const short = 'k1234';
    const bodies: Record<string, string> = {
      '/whole': long,
      '/short': short,
      '/json': `{"a":"${short}"}`,
    };
    const server = await startServer((req, res) => {
      res.writeHead(500, { 'content-type': req.url === '/json' ? 'application/json' : 'text/plain' });
      res.end(bodies[req.url ?? ''] ?? '');
    });
    for (const [path, value] of [
      ['/whole', long],
      ['/short', short],
      ['/json', short],
    ] as const) {
      const res = await safeFetch(`${server.origin}${path}`, undefined, {
        privateHosts: LOCAL,
        maxBytes: 5,
        credentials: [boundCredential(server.origin, value)],
      });
      expect(res.status, path).toBe(500);
      const text = await res.text();
      expect(Buffer.byteLength(text), path).toBeLessThanOrEqual(5);
      expect(text, path).not.toContain(value);
    }
  });

  it('redacts an echo at the cut of a strict error body', async () => {
    await expectStraddlingEchoRedacted('strict');
  });

  it('treats a 3xx without Location as an error body', async () => {
    const token = 'multiple-choices-token-42';
    const server = await startServer((_req, res) => {
      res.writeHead(300, { 'content-type': 'text/plain' });
      res.end(`${token} ${'a'.repeat(70 * 1024)}`);
    });
    const credentials = [boundCredential(server.origin, token)];
    for (const limits of ['strict', 'streaming'] as const) {
      const res = await safeFetch(`${server.origin}/choices`, undefined, {
        privateHosts: LOCAL,
        credentials,
        limits,
      });
      expect(res.status, limits).toBe(300);
      const text = await res.text();
      expect(Buffer.byteLength(text), limits).toBeLessThanOrEqual(64 * 1024);
      expect(text.startsWith(`${R} aaa`), limits).toBe(true);
      expect(text, limits).not.toContain(token);
    }
  });
});

describe('small documents', () => {
  it('holds a response to the byte limit the caller sets', async () => {
    const server = await startServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      if (req.url === '/large') return res.end(JSON.stringify({ pad: 'x'.repeat(20_000) }));
      res.end(JSON.stringify({ ok: true }));
    });
    const options = { privateHosts: LOCAL, maxBytes: 16 * 1024 };
    expect(await (await safeFetch(`${server.origin}/ok`, undefined, options)).json()).toEqual({ ok: true });
    await expect(safeFetch(`${server.origin}/large`, undefined, options)).rejects.toMatchObject({
      code: 'too_large',
    });
    // Without it, the default applies.
    const large = await safeFetch(`${server.origin}/large`, undefined, { privateHosts: LOCAL });
    expect(((await large.json()) as { pad: string }).pad).toHaveLength(20_000);
  });
});

describe('fetching from a listed address for real', () => {
  // One policy object for the whole block: agents are kept per policy object.
  const local = parsePrivateHosts('127.0.0.1')!;
  let server: ReturnType<typeof createServer>;
  let port = 0;
  let base = '';

  beforeAll(async () => {
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const redirect = (to: string) => {
        res.writeHead(302, { location: to });
        res.end();
      };
      if (req.url === '/data') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('[{"a":1}]');
      } else if (req.url === '/feed') {
        res.writeHead(200, { 'content-type': 'application/rss+xml' });
        res.end('<rss/>');
      } else if (req.url === '/to-data') redirect('/data');
      else if (req.url === '/to-other') redirect(`http://127.0.0.2:${port}/data`);
      else if (req.url === '/to-metadata') redirect('http://169.254.169.254/latest/meta-data/');
      else {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    port = (server.address() as AddressInfo).port;
    base = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  });

  it('loads JSON and text over http:// from a listed address, following redirects on it', async () => {
    expect(await (await safeFetch(`${base}/data`, undefined, { privateHosts: local })).json()).toEqual([
      { a: 1 },
    ]);
    expect(await (await safeFetch(`${base}/to-data`, undefined, { privateHosts: local })).json()).toEqual([
      { a: 1 },
    ]);
    expect(await (await safeFetch(`${base}/feed`, undefined, { privateHosts: local })).text()).toBe('<rss/>');
  });

  it('stops a redirect to an address the list does not cover', async () => {
    await expect(safeFetch(`${base}/to-other`, undefined, { privateHosts: local })).rejects.toMatchObject({
      code: 'blocked_address',
      hop: 1,
      phase: 'url',
      host: '127.0.0.2',
    });
    await expect(safeFetch(`${base}/to-metadata`, undefined, { privateHosts: local })).rejects.toMatchObject({
      code: 'blocked_address',
      hop: 1,
      phase: 'url',
      host: '169.254.169.254',
    });
  });

  it('posts to a listed address and never follows its redirects, wherever they point', async () => {
    const post = { method: 'POST', body: '{"q":1}', headers: { 'content-type': 'application/json' } };
    expect(await (await safeFetch(`${base}/data`, post, { privateHosts: local })).json()).toEqual([{ a: 1 }]);
    for (const path of ['/to-data', '/to-other', '/to-metadata']) {
      await expect(safeFetch(`${base}${path}`, post, { privateHosts: local }), path).rejects.toMatchObject({
        code: 'redirect_rejected',
        hop: 0,
      });
    }
    await expect(safeFetch(`${base}/data`, post, { privateHosts: null })).rejects.toMatchObject({
      code: 'plain_http_not_allowed',
    });
  });

  it('checks the addresses of a name inside the socket lookup of the lan agent', async () => {
    await expect(
      safeFetch(`http://localhost:${port}/data`, undefined, { privateHosts: parsePrivateHosts('10.0.0.1')! }),
    ).rejects.toMatchObject({ code: 'blocked_address', phase: 'dns', host: 'localhost' });
    const loopback = parsePrivateHosts('127.0.0.1, ::1')!;
    const res = await safeFetch(`http://localhost:${port}/data`, undefined, { privateHosts: loopback });
    expect(await res.json()).toEqual([{ a: 1 }]);
  });

  it('stays strict for every caller that does not pass the list', async () => {
    await expect(safeFetch(`${base}/data`, undefined, { privateHosts: null })).rejects.toMatchObject({
      code: 'plain_http_not_allowed',
    });
    await expect(
      safeFetch(`${base}/feed`, undefined, { privateHosts: null, limits: 'streaming' }),
    ).rejects.toMatchObject({ code: 'plain_http_not_allowed' });
  });
});

describe('echo redaction of JSON bodies', () => {
  const NUMERIC = '12345678901';
  const TOKEN = 'sk_live_ab/c+d=Zz09';

  /** A JSON array just under 5 MB of `unit`, with `echo` as its last element. */
  function fiveMb(unit: string, echo: string): string {
    const count = Math.floor((5 * 1024 * 1024 - 200) / (unit.length + 1));
    return `[${`${unit},`.repeat(count)}${echo}]`;
  }

  /** Answers `bodies[path]` with the status and content type from `?status=` and `?type=` (200, JSON). */
  async function bodyServer(bodies: Record<string, string>): Promise<TestServer> {
    return startServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://x');
      res.writeHead(Number(url.searchParams.get('status') ?? 200), {
        'content-type': url.searchParams.get('type') ?? 'application/json',
      });
      res.end(bodies[url.pathname] ?? '');
    });
  }

  async function fetchText(
    url: string,
    value: string,
    limits: 'strict' | 'streaming' = 'strict',
  ): Promise<string> {
    const res = await safeFetch(url, undefined, {
      privateHosts: LOCAL,
      credentials: [boundCredential(new URL(url).origin, value)],
      limits,
    });
    return res.text();
  }

  it('redacts an echo at the end of a 5 MB JSON body and keeps the rest byte for byte', async () => {
    // The cost of these shapes is measured on the redactor itself, in redact.test.ts.
    const bodies: Record<string, string> = {
      '/numbers': fiveMb('1234', `"${NUMERIC}"`),
      '/arrays': fiveMb('[]', `"${NUMERIC}"`),
      '/percent': fiveMb('"a%2Fb_0123456"', `"${NUMERIC}"`),
      '/objects': fiveMb('{"a":1}', `"${NUMERIC}"`),
    };
    const server = await bodyServer(bodies);
    for (const [path, body] of Object.entries(bodies)) {
      const text = await fetchText(`${server.origin}${path}`, NUMERIC);
      expect(text === body.replace(`"${NUMERIC}"]`, `"${R}"]`), path).toBe(true);
    }
  }, 30_000);

  it('falls back to plain-text redaction when an echo survives the JSON pass', async () => {
    const structured = '{"client_id":"abc","secret":"xyz123456"}';
    const bodies: Record<string, string> = {
      // The value is itself JSON, echoed as structure; a value across two tokens; a value equal to a literal.
      '/structure': `{"received":${structured},"keep":1}`,
      '/tokens': '[1234,5678]',
      '/literal': '{"ok":true}',
    };
    const values: Record<string, string> = {
      '/structure': structured,
      '/tokens': '1234,5678',
      '/literal': 'true',
    };
    const server = await bodyServer(bodies);
    for (const type of ['text/plain', 'application/json']) {
      for (const path of Object.keys(bodies)) {
        const label = `${path} ${type}`;
        const text = await fetchText(
          `${server.origin}${path}?type=${encodeURIComponent(type)}`,
          values[path] ?? '',
        );
        expect(text, label).toContain(R);
        expect(text, label).not.toContain(path === '/literal' ? 'true' : path === '/tokens' ? '5678' : 'xyz');
      }
    }
  });

  it('catches an echo across tokens whose parts the server escaped, in every mode', async () => {
    // The structure is literal, the contents of the tokens are escaped: no spelling of the whole value is literal.
    const cases: { value: string; body: string; secret: string }[] = [
      // PHP json_encode escapes "/".
      {
        value: '{"name":"a/b","secret":"xyz123456"}',
        body: '{"received":{"name":"a\\/b","secret":"xyz123456"},"keep":1}',
        secret: 'xyz123456',
      },
      { value: 'user-1234","pass/5678', body: '["user-1234","pass%2F5678"]', secret: '5678' },
      { value: 'user 1234","pass 5678', body: '["user+1234","pass+5678"]', secret: '5678' },
      { value: 'Q-1234","P/5678', body: '["q-1234","p\\u002f5678"]', secret: '5678' },
      // Only a value with a double quote can leave a string token; the quote is what crosses into the structure.
      { value: 'pass/5678"', body: '["pass\\/5678"]', secret: '5678' },
      // Without a quote, a value spans tokens only as it is, with "+" read as a space and in any case.
      { value: '1e 9,2e 9', body: '[1e+9,2e+9]', secret: '2e+9' },
      { value: ' 1e 9', body: '{"a": 1E+9}', secret: '1E+9' },
    ];
    const server = await startServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://x');
      res.writeHead(Number(url.searchParams.get('status') ?? 200), {
        'content-type': url.searchParams.get('type') ?? 'application/json',
      });
      res.end(cases[Number(url.pathname.slice(1))]?.body ?? '');
    });
    for (const [index, { value, secret }] of cases.entries()) {
      for (const [limits, query] of [
        ['strict', '?type=text/plain'],
        ['strict', ''],
        ['strict', '?status=400'],
        ['streaming', '?status=500&type=text/plain'],
      ] as const) {
        const label = `${value} ${limits}${query}`;
        const text = await fetchText(`${server.origin}/${index}${query}`, value, limits);
        expect(text, label).not.toContain(secret);
      }
    }
  });

  it('keeps what the JSON pass redacted when an echo of another value spans tokens', async () => {
    const server = await bodyServer({
      '/two': '{"n":1.2345678901e10,"m":-1.23456789e9,"list":[1234,5678],"keep":"ok"}',
      '/marker': '{"n":1.2345678901e10,"keep":"ok"}',
    });
    const send = async (path: string, values: string[]) => {
      const origin = server.origin;
      const res = await safeFetch(`${origin}${path}?type=text/plain`, undefined, {
        privateHosts: LOCAL,
        credentials: values.map((v, i) => boundCredential(origin, v, 'header', `x-key-${i}`)),
      });
      return res.text();
    };
    const two = await send('/two', ['12345678901', '-1234567890', '1234,5678']);
    for (const spelling of ['1.2345678901e10', '-1.23456789e9', '5678']) expect(two).not.toContain(spelling);
    expect(two).toContain('"keep":"ok"');
    // A value that the redaction marker itself spells must not let the rest go out unredacted.
    expect(await send('/marker', ['12345678901', 'REDACTED'])).not.toContain('1.2345678901e10');
  });

  it('redacts a number echoed a million levels deep and keeps the body valid JSON', async () => {
    const depth = 1_000_000;
    const server = await bodyServer({ '/deep': `${'['.repeat(depth)}${NUMERIC}${']'.repeat(depth)}` });
    const text = await fetchText(`${server.origin}/deep`, NUMERIC);
    expect(text === `${'['.repeat(depth)}"${R}"${']'.repeat(depth)}`).toBe(true);
  }, 30_000);

  it('redacts an echo inside JSON that a JSON string carries, in strict and error bodies', async () => {
    const authorization = JSON.stringify({ authorization: `Bearer ${TOKEN}` });
    const bodies: Record<string, string> = {
      // PHP json_encode of a structure that holds json_encode output: "/" escaped on both levels.
      '/php': JSON.stringify([{ id: 1, request: authorization.replace('/', '\\/') }]).replaceAll('/', '\\/'),
      // .NET, Gson and Go escape "+", "=" and friends as \u00XX.
      '/unicode': JSON.stringify([
        { id: 1, request: authorization.replace('+', '\\u002b').replace('=', '\\u003d') },
      ]),
    };
    const server = await bodyServer(bodies);
    for (const path of Object.keys(bodies)) {
      for (const [limits, query] of [
        ['strict', ''],
        ['strict', '?status=400'],
        ['streaming', '?status=500'],
      ] as const) {
        const label = `${path}${query} ${limits}`;
        const text = await fetchText(`${server.origin}${path}${query}`, TOKEN, limits);
        expect(text, label).not.toContain('sk_live');
        expect(JSON.parse(text), label).toEqual([
          { id: 1, request: JSON.stringify({ authorization: `Bearer ${R}` }) },
        ]);
      }
    }
  });

  it('redacts a digits-only value echoed as a JSON number in another spelling', async () => {
    const server = await bodyServer({ '/n': '{"a":1.2345678901e10,"b":1234567890.1E+1,"keep":7}' });
    expect(JSON.parse(await fetchText(`${server.origin}/n`, NUMERIC))).toEqual({ a: R, b: R, keep: 7 });
  });

  it('keeps a JSON body valid JSON whatever its content type says', async () => {
    const long = '12345678901234567890';
    const basic = Buffer.from(`user:${TOKEN}`).toString('base64');
    const server = await bodyServer({
      '/number': `{"n":${long},"keep":"ok"}`,
      '/basic': `{"auth":"Basic ${basic}","keep":"ok"}`,
    });
    for (const type of ['application/JSON', 'Application/Problem+Json', 'text/plain']) {
      const query = `?type=${encodeURIComponent(type)}`;
      expect(JSON.parse(await fetchText(`${server.origin}/number${query}`, long)), type).toEqual({
        n: R,
        keep: 'ok',
      });
      expect(JSON.parse(await fetchText(`${server.origin}/basic${query}`, TOKEN)), type).toEqual({
        auth: R,
        keep: 'ok',
      });
    }
  });

  it('rewrites only the tokens that carry an echo and keeps the rest byte for byte', async () => {
    const body = (echo: string, key: string) =>
      `{ "echo": ${echo}, "id": 12345678901234567890123, "price": 1.50,\n  "dup": 1, "dup": 2, ${key}: [] }`;
    const server = await bodyServer({ '/x': body(JSON.stringify(`token ${TOKEN}`), `"${TOKEN}"`) });
    expect(await fetchText(`${server.origin}/x`, TOKEN)).toBe(body(`"token ${R}"`, `"${R}"`));
  });
});

describe('a cap on streamed bodies', () => {
  const TOO_LARGE = expect.objectContaining({
    name: 'SafeFetchError',
    code: 'too_large',
    phase: 'response',
    hop: 0,
  });
  const streamed = (url: string, maxBytes: number | undefined, init?: RequestInit) =>
    safeFetch(url, init, { privateHosts: LOCAL, limits: 'streaming', maxBytes });

  /** A 2xx body written in `chunks`, without content-length. */
  async function chunkedServer(chunks: Buffer[]): Promise<TestServer> {
    return startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const next = (i: number): void => {
        if (i >= chunks.length) {
          res.end();
          return;
        }
        res.write(chunks[i], () => next(i + 1));
      };
      next(0);
    });
  }

  it('fails a streamed body over maxBytes with too_large while it is read', async () => {
    const server = await chunkedServer([Buffer.alloc(1024, 1), Buffer.alloc(1024, 2), Buffer.alloc(1024, 3)]);
    const res = await streamed(`${server.origin}/x`, 2048);
    expect(res.status).toBe(200);
    await expect(res.arrayBuffer()).rejects.toEqual(TOO_LARGE);
  });

  it('returns a streamed body of exactly maxBytes', async () => {
    const exact = await chunkedServer([Buffer.alloc(1024, 1), Buffer.alloc(1024, 2)]);
    expect((await (await streamed(`${exact.origin}/x`, 2048)).arrayBuffer()).byteLength).toBe(2048);
    const over = await chunkedServer([Buffer.alloc(1024, 1), Buffer.alloc(1025, 2)]);
    await expect((await streamed(`${over.origin}/x`, 2048)).arrayBuffer()).rejects.toEqual(TOO_LARGE);
  });

  it('never hands out a byte past maxBytes', async () => {
    const server = await chunkedServer(Array.from({ length: 5 }, (_, i) => Buffer.alloc(600, i)));
    const reader = (await streamed(`${server.origin}/x`, 1000)).body!.getReader();
    let delivered = 0;
    let error: unknown;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        delivered += value.byteLength;
      }
    } catch (caught) {
      error = caught;
    }
    expect(error).toEqual(TOO_LARGE);
    expect(delivered).toBeLessThanOrEqual(1000);
  });

  it('counts decoded bytes of a compressed streamed body', async () => {
    const decoded = Buffer.alloc(1024 * 1024, 0);
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-encoding': 'gzip' });
      res.end(gzipSync(decoded));
    });
    await expect((await streamed(`${server.origin}/x`, 64 * 1024)).arrayBuffer()).rejects.toEqual(TOO_LARGE);
    const whole = await (await streamed(`${server.origin}/x`, 2 * 1024 * 1024)).arrayBuffer();
    expect(whole.byteLength).toBe(decoded.length);
  });

  it('fails before returning when content-length is over maxBytes', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': '4096' });
      res.end(Buffer.alloc(4096, 1));
    });
    await expect(streamed(`${server.origin}/x`, 1024)).rejects.toEqual(TOO_LARGE);
  });

  it('closes the connection of an endless streamed body at maxBytes', async () => {
    let closed!: () => void;
    const socketClosed = new Promise<void>((done) => {
      closed = done;
    });
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const timer = setInterval(() => res.write(Buffer.alloc(16 * 1024, 1)), 10);
      res.on('close', () => {
        clearInterval(timer);
        closed();
      });
    });
    await expect((await streamed(`${server.origin}/x`, 64 * 1024)).arrayBuffer()).rejects.toEqual(TOO_LARGE);
    let timeout: NodeJS.Timeout | undefined;
    const stillOpen = new Promise<string>((done) => {
      timeout = setTimeout(() => done('still open'), 2_000);
    });
    expect(await Promise.race([socketClosed.then(() => 'closed'), stillOpen])).toBe('closed');
    clearTimeout(timeout);
  });

  it('applies maxBytes to a BYOB reader', async () => {
    const server = await chunkedServer(Array.from({ length: 5 }, (_, i) => Buffer.alloc(600, i)));
    const reader = (await streamed(`${server.origin}/x`, 1000)).body!.getReader({ mode: 'byob' });
    let delivered = 0;
    let error: unknown;
    try {
      for (;;) {
        const { done, value } = await reader.read(new Uint8Array(256));
        if (done) break;
        delivered += value.byteLength;
      }
    } catch (caught) {
      error = caught;
    }
    expect(error).toEqual(TOO_LARGE);
    expect(delivered).toBeLessThanOrEqual(1000);
  });

  it('reports the hop of a redirected request that goes over maxBytes', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/start') {
        res.writeHead(302, { location: '/body' });
        res.end();
        return;
      }
      if (req.url === '/to-declared') {
        res.writeHead(302, { location: '/declared' });
        res.end();
        return;
      }
      if (req.url === '/declared') {
        res.writeHead(200, { 'content-length': '4096' });
        res.end(Buffer.alloc(4096, 1));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.write(Buffer.alloc(1024, 1), () => res.end(Buffer.alloc(1024, 2)));
    });
    const HOP_1 = expect.objectContaining({ code: 'too_large', phase: 'response', hop: 1 });
    await expect((await streamed(`${server.origin}/start`, 1500)).arrayBuffer()).rejects.toEqual(HOP_1);
    await expect(streamed(`${server.origin}/to-declared`, 1500)).rejects.toEqual(HOP_1);
  });

  it('closes the connection when the caller cancels a streamed body', async () => {
    let closed!: () => void;
    const socketClosed = new Promise<void>((done) => {
      closed = done;
    });
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const timer = setInterval(() => res.write(Buffer.alloc(16 * 1024, 1)), 10);
      res.on('close', () => {
        clearInterval(timer);
        closed();
      });
    });
    const reader = (await streamed(`${server.origin}/x`, undefined)).body!.getReader();
    expect((await reader.read()).done).toBe(false);
    await reader.cancel();
    let timeout: NodeJS.Timeout | undefined;
    const stillOpen = new Promise<string>((done) => {
      timeout = setTimeout(() => done('still open'), 2_000);
    });
    expect(await Promise.race([socketClosed.then(() => 'closed'), stillOpen])).toBe('closed');
    clearTimeout(timeout);
  });

  it('cuts a streamed error body to maxBytes when lower than 64 kB', async () => {
    const server = await startServer((_req, res) => {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end(Buffer.alloc(10 * 1024, 97));
    });
    const res = await streamed(`${server.origin}/err`, 1024);
    expect(res.status).toBe(500);
    const length = (await res.arrayBuffer()).byteLength;
    expect(length).toBeGreaterThan(0);
    expect(length).toBeLessThanOrEqual(1024);
  });

  it('treats maxBytes 0 as no body allowed', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/none') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'content-type': 'text/plain', 'content-length': '4096' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(req.url === '/empty' ? '' : 'x');
    });
    expect((await (await streamed(`${server.origin}/empty`, 0)).arrayBuffer()).byteLength).toBe(0);
    await expect((await streamed(`${server.origin}/one`, 0)).arrayBuffer()).rejects.toEqual(TOO_LARGE);
    expect((await streamed(`${server.origin}/none`, 0)).body).toBeNull();
    expect((await streamed(`${server.origin}/one`, 0, { method: 'HEAD' })).body).toBeNull();
  });

  it('refuses a maxBytes in streaming that is not a finite number, before any connection', async () => {
    const server = await startServer();
    const INVALID = expect.objectContaining({ name: 'SafeFetchError', code: 'failed', phase: 'url', hop: 0 });
    for (const maxBytes of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      '1000',
      null,
      1000n,
      true,
      {},
    ]) {
      await expect(streamed(`${server.origin}/x`, maxBytes as number), String(maxBytes)).rejects.toEqual(
        INVALID,
      );
    }
    expect(server.requests).toHaveLength(0);
  });

  it('keeps no cap for a missing maxBytes and no ceiling on a set one', async () => {
    const big = 6 * 1024 * 1024;
    const server = await startServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(Buffer.alloc(big, 1));
    });
    for (const maxBytes of [undefined, 8 * 1024 * 1024]) {
      const length = (await (await streamed(`${server.origin}/x`, maxBytes)).arrayBuffer()).byteLength;
      expect(length, String(maxBytes)).toBe(big);
    }
  });
});

describe('content encodings', () => {
  const REFUSED = expect.objectContaining({
    name: 'SafeFetchError',
    code: 'unsupported_encoding',
    phase: 'response',
    hop: 0,
  });

  /** A response of 32 MB of zeros, deflated to about 32 kB, under the given content-encoding header. */
  async function deflateServer(): Promise<TestServer> {
    const deflated = deflateSync(Buffer.alloc(32 * 1024 * 1024));
    return startServer((req, res) => {
      const coding = {
        '/deflate': 'deflate',
        '/upper': 'DEFLATE',
        '/stacked': 'deflate, gzip',
        '/last': 'gzip, deflate',
      }[req.url ?? ''];
      if (req.url === '/redirect') {
        res.writeHead(302, { location: '/plain', 'content-encoding': 'deflate' });
        res.end(deflateSync('moved'));
        return;
      }
      if (req.url === '/to-deflate') {
        res.writeHead(302, { location: '/deflate' });
        res.end();
        return;
      }
      if (req.url === '/two-lines') {
        // Node sends an array as two header lines; deflate is applied last, so fetch would inflate first.
        res.setHeader('content-encoding', ['gzip', 'deflate']);
        res.writeHead(200);
        res.end(deflateSync(gzipSync('x')));
        return;
      }
      if (req.url === '/no-content') {
        res.writeHead(204, { 'content-encoding': 'deflate' });
        res.end();
        return;
      }
      if (req.url === '/plain' || !coding) {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('plain');
        return;
      }
      const body =
        coding === 'deflate, gzip'
          ? gzipSync(deflated)
          : coding === 'gzip, deflate'
            ? deflateSync(gzipSync('x'))
            : deflated;
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-encoding': coding });
      res.end(req.method === 'HEAD' ? undefined : body);
    });
  }

  it('refuses a deflate response before decoding it, in both modes and any spelling', async () => {
    const server = await deflateServer();
    for (const path of ['/deflate', '/upper', '/stacked', '/last', '/two-lines']) {
      await expect(
        safeFetch(`${server.origin}${path}`, undefined, { privateHosts: LOCAL }),
        path,
      ).rejects.toEqual(REFUSED);
      const streaming = safeFetch(`${server.origin}${path}`, undefined, {
        privateHosts: LOCAL,
        limits: 'streaming',
        maxBytes: 1024,
      });
      await expect(streaming, path).rejects.toEqual(REFUSED);
    }
  });

  it('refuses a deflate body on a redirect too, and a deflate response after one with its hop', async () => {
    const server = await deflateServer();
    await expect(
      safeFetch(`${server.origin}/to-deflate`, undefined, { privateHosts: LOCAL }),
    ).rejects.toEqual(expect.objectContaining({ code: 'unsupported_encoding', phase: 'response', hop: 1 }));
    await expect(safeFetch(`${server.origin}/redirect`, undefined, { privateHosts: LOCAL })).rejects.toEqual(
      REFUSED,
    );
  });

  it('lets a HEAD request through whatever encoding the response names', async () => {
    const server = await deflateServer();
    const res = await safeFetch(`${server.origin}/deflate`, { method: 'HEAD' }, { privateHosts: LOCAL });
    expect(res.status).toBe(200);
    expect(res.body).toBeNull();
    const none = await safeFetch(`${server.origin}/no-content`, undefined, { privateHosts: LOCAL });
    expect(none.status).toBe(204);
  });

  it('sends only identity with a Range request, as fetch does', async () => {
    const server = await startServer();
    await safeFetch(`${server.origin}/x`, { headers: { range: 'bytes=0-9' } }, { privateHosts: LOCAL });
    expect(server.requests[0]?.headers['accept-encoding']).toBe('identity');
  });

  it('keeps the response timing of the request', async () => {
    const server = await startServer();
    performance.clearResourceTimings();
    await (await safeFetch(`${server.origin}/timed`, undefined, { privateHosts: LOCAL })).text();
    await new Promise((done) => setTimeout(done, 20));
    const entry = performance.getEntriesByType('resource').find((e) => e.name.endsWith('/timed'));
    expect(entry).toBeDefined();
    expect((entry as unknown as { responseStart: number }).responseStart).toBeGreaterThan(0);
  });

  it('does not offer deflate unless the caller asks for it', async () => {
    const server = await startServer();
    await safeFetch(`${server.origin}/x`, undefined, { privateHosts: LOCAL });
    const offered = String(server.requests[0]?.headers['accept-encoding'] ?? '');
    expect(offered).toContain('gzip');
    expect(offered).not.toContain('deflate');
    await safeFetch(
      `${server.origin}/x`,
      { headers: { 'accept-encoding': 'identity' } },
      { privateHosts: LOCAL },
    );
    expect(server.requests[1]?.headers['accept-encoding']).toBe('identity');
  });
});
