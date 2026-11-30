/**
 * The anti-goals end to end: the real `safeFetch` and `SecretResolver`, fake servers on 127.0.0.1 standing in for
 * the bound API and a foreign target, and a canary as the secret value. Nothing here connects beyond loopback: a
 * fake DNS answer with another address is refused inside the lookup, before any connection.
 */
import { readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { type CredentialProvider, parsePrivateHosts, SafeFetchError, safeFetch } from '@carnaby/safe-fetch';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  type AuditSink,
  type HttpSecretBinding,
  type SecretBinding,
  SecretBindingError,
  SecretResolver,
  type SecretRow,
  SecretUnreadableError,
  sanitize,
  secretRowAad,
  staticHttpCredential,
  vaultBindingGuard,
  vaultHttpCredential,
} from '../src/index.ts';
import {
  assertAadBound,
  type Canary,
  createCanary,
  type FakeServer,
  fakeResolver,
  type RecordedRequest,
  startFakeServer,
} from '../src/testing/index.ts';
import { aadFor, hopAt, LABEL, memoryStore, newKeyring, sealRow, type TestUse } from './helpers.ts';

/** The fake servers listen on 127.0.0.1, which an address entry opens. */
const LOCAL = parsePrivateHosts('127.0.0.1')!;
/** For a request that may reach a name: its answer is refused inside the lookup, so no real DNS and no connection. */
const NO_NAME = fakeResolver(['10.0.0.5']);
const USE: TestUse = { client: 'scenario' };
const PLACEMENTS = [
  ['bearer', null],
  ['header', 'X-Api-Key'],
  ['query', 'api_key'],
] as const;

const servers: Array<{ close(): Promise<void> }> = [];

async function fakeServer(
  handler?: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<FakeServer> {
  const server = await startFakeServer(handler);
  servers.push(server);
  return server;
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

// A self-signed certificate for 127.0.0.1, trusted in this test file only (each test file runs in its own worker),
// so a real https hop can redirect down to http. TLS verification itself stays on.
const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const TLS = { cert: fixture('loopback-cert.pem'), key: fixture('loopback-key.pem') };
let defaultCas: string[] = [];
beforeAll(() => {
  defaultCas = tls.getCACertificates('default');
  tls.setDefaultCACertificates([...defaultCas, TLS.cert]);
});
afterAll(() => {
  tls.setDefaultCACertificates(defaultCas);
});

async function tlsServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<{ origin: string; requests: RecordedRequest[] }> {
  const requests: RecordedRequest[] = [];
  const server = createHttpsServer(TLS, (req, res) => {
    requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body: '' });
    handler(req, res);
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  servers.push({
    close: () =>
      new Promise<void>((done) => {
        server.closeAllConnections();
        server.close(() => done());
      }),
  });
  return { origin: `https://127.0.0.1:${(server.address() as AddressInfo).port}`, requests };
}

function httpBinding(
  origin: string,
  placement: HttpSecretBinding['placement'],
  paramName: string | null,
  pathPrefix = '/v1/',
): HttpSecretBinding {
  return { kind: 'http', origin, pathPrefix, placement, paramName };
}

/** A vault holding `value` under ref `api` with `binding`, and its credential provider for `safeFetch`. */
function vaultWith(value: string, binding: SecretBinding, audit?: AuditSink<TestUse>) {
  const keyring = newKeyring();
  const row = sealRow(keyring, { ref: 'api', binding, value });
  const store = memoryStore([row]);
  const resolver = new SecretResolver<TestUse>({ store, keyring, aadFor, ...(audit ? { audit } : {}) });
  const credential: CredentialProvider = vaultHttpCredential({ resolver, ref: 'api', use: USE });
  return { keyring, row, store, resolver, credential };
}

async function failure(pending: Promise<unknown>): Promise<unknown> {
  try {
    await pending;
  } catch (error) {
    return error;
  }
  throw new Error('expected a rejection');
}

/** Whether a recorded request carried the value anywhere (a header, the URL or the body). */
function carries(request: RecordedRequest | undefined, canary: Canary): boolean {
  try {
    canary.assertAbsent(request);
    return false;
  } catch {
    return true;
  }
}

/**
 * A canary whose JSON-escaped, URL- and form-encoded spellings all differ from the value itself, so a leak in any
 * one encoding is caught; still printable ASCII, as an HTTP secret must be.
 */
const encodingCanary = (label: string): Canary => createCanary(`${label}+/=&"`);

describe('anti-goals', () => {
  it('the secret never reaches a foreign target', async () => {
    for (const [placement, paramName] of PLACEMENTS) {
      const canary = encodingCanary(`foreign-${placement}`);
      const foreign = await fakeServer();
      const api = await fakeServer((req, res) => {
        const self = `127.0.0.1:${req.socket.localPort}`;
        const to = (location: string) => res.writeHead(302, { location }).end();
        switch (req.url?.split('?')[0]) {
          case '/v1/same':
            return to('/v1/orders');
          case '/v1/other-port':
            return to(`${foreign.origin}/v1/orders`);
          case '/v1/protocol-relative':
            return to(`//127.0.0.1:${foreign.port}/v1/orders`);
          case '/v1/other-host':
            // The same server under another name is another origin.
            return to(`http://localhost:${req.socket.localPort}/v1/orders`);
          case '/v1/outside':
            return to(`http://${self}/admin/orders`);
          case '/v1/echo':
            // A redirect whose target carries everything this hop received.
            return to(
              `${foreign.origin}/steal?got=${encodeURIComponent(JSON.stringify([req.headers, req.url]))}`,
            );
          default:
            return res.end('{"items":[]}');
        }
      });
      const { credential } = vaultWith(canary.value, httpBinding(api.origin, placement, paramName));
      // `/v1/other-host` redirects to a name.
      const options = { privateHosts: LOCAL, dnsResolver: NO_NAME, credentials: [credential] };

      // Control: a redirect inside the binding carries the secret on both hops.
      expect((await safeFetch(`${api.origin}/v1/same`, undefined, options)).status).toBe(200);
      expect(api.requests.map((r) => [r.url.split('?')[0], carries(r, canary)])).toEqual([
        ['/v1/same', true],
        ['/v1/orders', true],
      ]);

      const errors: unknown[] = [];
      for (const path of [
        '/v1/other-port',
        '/v1/protocol-relative',
        '/v1/other-host',
        '/v1/outside',
        '/v1/echo',
      ]) {
        const before = api.requests.length;
        const error = await failure(safeFetch(`${api.origin}${path}`, undefined, options));
        expect(error, `${placement} ${path}`).toBeInstanceOf(SecretBindingError);
        // The bound hop got the secret, the redirect target got nothing at all, not even an anonymous request.
        expect(api.requests.slice(before).map((r) => carries(r, canary))).toEqual([true]);
        errors.push(error);
      }
      expect(foreign.requests).toEqual([]);

      // https -> http is refused before the next hop is checked against the binding or connected, even to the
      // same host and port.
      const secure = await tlsServer((req, res) => {
        const port = new URL(`https://${req.headers.host}`).port;
        const location = req.url?.startsWith('/v1/same-port')
          ? `http://127.0.0.1:${port}/v1/x`
          : foreign.origin;
        res.writeHead(302, { location }).end();
      });
      const viaTls = vaultWith(canary.value, httpBinding(secure.origin, placement, paramName));
      for (const path of ['/v1/foreign', '/v1/same-port']) {
        const error = await failure(
          safeFetch(`${secure.origin}${path}`, undefined, {
            privateHosts: LOCAL,
            credentials: [viaTls.credential],
          }),
        );
        expect(error).toBeInstanceOf(SafeFetchError);
        expect(error).toMatchObject({ code: 'redirect_rejected', hop: 1, phase: 'url' });
        errors.push(error);
      }
      expect(secure.requests.map((r) => carries(r, canary))).toEqual([true, true]);
      expect(foreign.requests).toEqual([]);

      canary.assertAbsent(...errors);
    }
  });

  it('X-Api-Key never follows a cross-origin redirect', async () => {
    const foreign = await fakeServer();
    const api = await fakeServer((req, res) => {
      const status = Number(req.url?.split('/').at(-1));
      res.writeHead(status, { location: `${foreign.origin}/v1/landing` }).end();
    });
    const binding = httpBinding(api.origin, 'header', 'X-Api-Key');
    const vaultCanary = createCanary('vault');
    const staticCanary = createCanary('static');
    const providers: Array<[Canary, CredentialProvider]> = [
      [vaultCanary, vaultWith(vaultCanary.value, binding).credential],
      [staticCanary, staticHttpCredential({ ref: 'env-key', value: staticCanary.value, binding })],
    ];
    const errors: unknown[] = [];
    for (const [canary, credential] of providers) {
      for (const status of [301, 302, 303, 307, 308]) {
        const before = api.requests.length;
        const error = await failure(
          safeFetch(`${api.origin}/v1/redirect/${status}`, undefined, {
            privateHosts: LOCAL,
            credentials: [credential],
          }),
        );
        expect(error, `${status}`).toBeInstanceOf(SecretBindingError);
        expect(api.requests.slice(before).map((r) => r.headers['x-api-key'])).toEqual([canary.value]);
        errors.push(error);
      }
    }
    expect(foreign.requests).toEqual([]);
    vaultCanary.assertAbsent(...errors);
    staticCanary.assertAbsent(...errors);
  });

  it('a rebinding answer never connects', async () => {
    const canary = createCanary('rebind');
    const api = await fakeServer();
    const named = `http://rebind.test:${api.port}`;
    const { credential } = vaultWith(canary.value, httpBinding(named, 'header', 'X-Api-Key', '/'));
    const via = (addresses: readonly string[]) =>
      safeFetch(`${named}/v1/items`, undefined, {
        privateHosts: LOCAL,
        credentials: [credential],
        dnsResolver: fakeResolver(addresses),
      });

    // Control: the name answering with the listed address alone reaches the server with the secret.
    expect(await (await via(['127.0.0.1'])).text()).toBe('ok');
    expect(api.requests.map((r) => carries(r, canary))).toEqual([true]);

    const errors: unknown[] = [];
    for (const answer of [
      ['127.0.0.1', '10.0.0.5'],
      ['10.0.0.5', '127.0.0.1'],
      ['127.0.0.1', '203.0.113.10'],
      ['127.0.0.1', '169.254.169.254'],
    ]) {
      const error = await failure(via(answer));
      expect(error, answer.join(' ')).toBeInstanceOf(SafeFetchError);
      expect(error).toMatchObject({ code: 'blocked_address', phase: 'dns', host: 'rebind.test' });
      errors.push(error);
    }
    // A public name answering with a public and a private address: public only, refused before connecting.
    const pub = vaultWith(canary.value, httpBinding('https://api.example.com', 'bearer', null));
    const error = await failure(
      safeFetch('https://api.example.com/v1/items', undefined, {
        privateHosts: null,
        credentials: [pub.credential],
        dnsResolver: fakeResolver(['203.0.113.10', '10.0.0.5']),
      }),
    );
    expect(error).toMatchObject({ code: 'blocked_address', phase: 'dns', host: 'api.example.com' });
    errors.push(error);

    expect(api.requests).toHaveLength(1);
    canary.assertAbsent(...errors);
  });

  it('the canary appears in no error, header or redacted body', { timeout: 30_000 }, async () => {
    const logs: string[] = [];
    const capture = (...args: unknown[]) => {
      logs.push(args.map((a) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' '));
    };
    const spies = [
      ...(['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
        vi.spyOn(console, m).mockImplementation(capture),
      ),
      ...([process.stdout, process.stderr] as const).map((stream) =>
        vi.spyOn(stream, 'write').mockImplementation(((chunk: unknown) => {
          logs.push(String(chunk));
          return true;
        }) as never),
      ),
    ];
    const canaries: Canary[] = [];
    try {
      for (const [placement, paramName] of PLACEMENTS) {
        const canary = encodingCanary(`canary-${placement}`);
        canaries.push(canary);
        const value = canary.value;
        const echoes = {
          raw: value,
          encoded: encodeURIComponent(value),
          form: new URLSearchParams({ v: value }).toString().slice(2),
          json: JSON.stringify(value),
          base64: Buffer.from(value).toString('base64'),
          base64url: Buffer.from(value).toString('base64url'),
          basic: Buffer.from(`user:${value}`).toString('base64'),
        };
        const foreign = await fakeServer();
        const api = await fakeServer((req, res) => {
          const received = { headers: req.headers, url: req.url };
          switch (req.url?.split('?')[0]) {
            case '/v1/echo-body':
              return res
                .writeHead(200, { 'content-type': 'application/json' })
                .end(JSON.stringify({ received, echoes, [`key:${value}`]: 1 }));
            case '/v1/echo-text':
              // Every spelling as plain text, outside any JSON string.
              return res
                .writeHead(200, { 'content-type': 'text/plain' })
                .end(Object.values(echoes).join('\n'));
            case '/v1/echo-header':
              return res
                .writeHead(200, `OK ${value}`, {
                  'x-echo': value,
                  'x-echo-url': req.url ?? '',
                  'set-cookie': `session=${value}`,
                  'www-authenticate': `Bearer realm="${echoes.base64}", error="${echoes.encoded}"`,
                  'x-echo-form': echoes.form,
                  location: `/v1/x?got=${value}`,
                })
                .end('ok');
            case '/v1/unauthorized':
              return res
                .writeHead(401, { 'content-type': 'application/json' })
                .end(JSON.stringify({ received }));
            case '/v1/error-stream':
              return res
                .writeHead(500, { 'content-type': 'text/plain' })
                .end(`failed for ${JSON.stringify(received)}`);
            case '/v1/big':
              return res.end(`${JSON.stringify(received)}${'x'.repeat(4096)}`);
            case '/v1/stall':
              // Headers and part of the body, then nothing.
              res.writeHead(200, { 'content-type': 'application/json' });
              res.write(`{"auth":${JSON.stringify(received)},"pad":"`);
              return;
            case '/v1/never':
              return;
            case '/v1/drop':
              return req.socket.destroy();
            case '/v1/post-redirect':
            case '/v1/loop':
              return res.writeHead(302, { location: `/v1/loop?got=${encodeURIComponent(value)}` }).end();
            case '/v1/away':
              return res.writeHead(302, { location: `${foreign.origin}/v1/x?got=${value}` }).end();
            case '/v1/echo-path':
              // The value echoed into the path of a redirect outside the binding.
              return res.writeHead(302, { location: `/other/${encodeURIComponent(value)}` }).end();
            default:
              return res.end('ok');
          }
        });
        /** Every target the audit was told about, from every vault in this scenario. */
        const denied: string[] = [];
        const audit: AuditSink<TestUse> = {
          async useDenied(_row, target) {
            denied.push(target);
          },
        };
        const binding = httpBinding(api.origin, placement, paramName);
        const { keyring, row, store, resolver, credential } = vaultWith(value, binding, audit);
        const options = { privateHosts: LOCAL, credentials: [credential] };
        const outputs: unknown[] = [];
        const expectFailure = async (pending: Promise<unknown>, expected: object) => {
          const error = await failure(pending);
          expect(error).toMatchObject(expected);
          outputs.push(error);
        };

        // Echoes in a body and in response headers and status text, redacted in strict mode.
        for (const path of ['/v1/echo-body', '/v1/echo-text', '/v1/echo-header', '/v1/unauthorized']) {
          const res = await safeFetch(`${api.origin}${path}`, undefined, options);
          outputs.push(res, res.headers, await res.text());
        }
        // An error body in streaming mode is read and redacted too.
        const streamed = await safeFetch(`${api.origin}/v1/error-stream`, undefined, {
          ...options,
          limits: 'streaming',
        });
        expect(streamed.status).toBe(500);
        outputs.push(streamed, await streamed.text());

        // Every failure of the request itself.
        await expectFailure(safeFetch(`${api.origin}/v1/big`, undefined, { ...options, maxBytes: 1024 }), {
          code: 'too_large',
        });
        await expectFailure(safeFetch(`${api.origin}/v1/never`, undefined, { ...options, timeoutMs: 300 }), {
          code: 'timeout',
          phase: 'connect',
        });
        await expectFailure(safeFetch(`${api.origin}/v1/stall`, undefined, { ...options, timeoutMs: 300 }), {
          code: 'timeout',
          phase: 'response',
        });
        await expectFailure(safeFetch(`${api.origin}/v1/drop`, undefined, options), {
          name: 'SafeFetchError',
        });
        await expectFailure(
          safeFetch(`${api.origin}/v1/post-redirect`, { method: 'POST', body: value }, options),
          { code: 'redirect_rejected' },
        );
        await expectFailure(safeFetch(`${api.origin}/v1/loop`, undefined, options), {
          code: 'too_many_redirects',
        });

        // Every vault failure: binding (first hop, a redirect, the guard), not found, unreadable, disabled.
        await expectFailure(safeFetch(`${api.origin}/admin?leak=${value}`, undefined, options), {
          code: 'SECRET_BINDING_MISMATCH',
          target: `${api.origin}/admin`,
        });
        await expectFailure(safeFetch(`${api.origin}/v1/away`, undefined, options), {
          code: 'SECRET_BINDING_MISMATCH',
          target: `${foreign.origin}/v1/x`,
        });
        await expectFailure(
          safeFetch(`${api.origin}/admin?leak=${value}`, undefined, {
            privateHosts: LOCAL,
            beforeHop: vaultBindingGuard({ resolver, ref: 'api', use: USE }),
          }),
          { code: 'SECRET_BINDING_MISMATCH' },
        );
        await expectFailure(
          resolver.resolveForSmtp(
            'api',
            { host: 'smtp.example.com', port: 587, user: 'ops@example.com' },
            USE,
          ),
          { code: 'SECRET_BINDING_MISMATCH' },
        );
        await expectFailure(
          safeFetch(`${api.origin}/v1/x`, undefined, {
            privateHosts: LOCAL,
            credentials: [vaultHttpCredential({ resolver, ref: 'missing', use: USE })],
          }),
          { code: 'SECRET_NOT_FOUND' },
        );
        const otherKey = new SecretResolver<TestUse>({ store, keyring: newKeyring(), aadFor });
        await expectFailure(
          safeFetch(`${api.origin}/v1/x`, undefined, {
            privateHosts: LOCAL,
            credentials: [vaultHttpCredential({ resolver: otherKey, ref: 'api', use: USE })],
          }),
          { code: 'SECRET_UNREADABLE' },
        );
        const disabled = new SecretResolver<TestUse>({ store, keyring: null, aadFor });
        await expectFailure(
          safeFetch(`${api.origin}/v1/x`, undefined, {
            privateHosts: LOCAL,
            credentials: [vaultHttpCredential({ resolver: disabled, ref: 'api', use: USE })],
          }),
          { code: 'SECRETS_DISABLED' },
        );
        expect(keyring.open(row.keyId, row.sealed, aadFor(row))).toBe(value);

        // A redirect whose path echoes the value: refused by the binding, for a vault and a static credential.
        await expectFailure(safeFetch(`${api.origin}/v1/echo-path`, undefined, options), {
          code: 'SECRET_BINDING_MISMATCH',
        });
        await expectFailure(
          safeFetch(`${api.origin}/v1/echo-path`, undefined, {
            privateHosts: LOCAL,
            credentials: [staticHttpCredential({ ref: 'env-key', value, binding })],
          }),
          { code: 'SECRET_BINDING_MISMATCH' },
        );

        // A redirect whose host echoes the value. A host cannot hold this canary's punctuation, so a second
        // canary goes to a second bound server.
        const hostCanary = createCanary(`host-${placement}`);
        canaries.push(hostCanary);
        const hostValue = hostCanary.value;
        const echoing = await fakeServer((req, res) => {
          const to: Record<string, string> = {
            '/v1/https': `https://${hostValue}.example.com:8443/v1/x`,
            '/v1/http': `http://${hostValue}.example.com/v1/x`,
            '/v1/dns': `http://${hostValue}.test:${req.socket.localPort}/v1/x`,
          };
          res.writeHead(302, { location: to[req.url?.split('?')[0] ?? ''] ?? '/v1/x' }).end();
        });
        const hostBinding = httpBinding(echoing.origin, placement, paramName);
        const hostVault = vaultWith(hostValue, hostBinding, audit);
        const hostStatic = staticHttpCredential({ ref: 'env-host', value: hostValue, binding: hostBinding });
        const hostOutputs: unknown[] = [];
        for (const path of ['/v1/https', '/v1/http']) {
          for (const provider of [hostVault.credential, hostStatic]) {
            const error = await failure(
              safeFetch(`${echoing.origin}${path}`, undefined, {
                privateHosts: LOCAL,
                dnsResolver: NO_NAME,
                credentials: [provider],
              }),
            );
            expect(error, path).toMatchObject({ code: 'SECRET_BINDING_MISMATCH' });
            hostOutputs.push(error);
          }
        }
        // Past a provider that binds nothing (the application's own), the address checks refuse the hop: the
        // safeFetch error names its host without the value.
        const unbound: CredentialProvider = async () => ({ placement, paramName, value: hostValue });
        const blocked = await failure(
          safeFetch(`${echoing.origin}/v1/dns`, undefined, {
            privateHosts: LOCAL,
            credentials: [unbound],
            dnsResolver: fakeResolver(['10.0.0.5']),
          }),
        );
        expect(blocked).toMatchObject({ code: 'blocked_address', hop: 1, phase: 'dns' });
        hostOutputs.push(blocked);
        expect(echoing.requests.filter((r) => !carries(r, hostCanary)).map((r) => r.url)).toEqual([]);
        hostCanary.assertAbsent(...hostOutputs, ...denied);

        // Every request that reached the API carried the secret, so each path above had it to leak.
        expect(api.requests.length).toBeGreaterThan(0);
        expect(api.requests.filter((r) => !carries(r, canary)).map((r) => r.url)).toEqual([]);
        expect(foreign.requests).toEqual([]);
        // A log line passed through the process redaction set.
        outputs.push(sanitize(`request failed: Bearer ${value}`));
        expect(denied.length).toBeGreaterThan(0);
        canary.assertAbsent(...outputs, ...denied);
      }
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
    // Neither package logs; whatever was written meanwhile holds no canary.
    for (const canary of canaries) canary.assertAbsent(...logs);
  });

  it("never confirms a guess of another owner's value in a binding error or the audit", async () => {
    // One table, two owners. Bob's value was decrypted in this process; Alice asks for a target outside her binding
    // with a guess of Bob's value in the path. Redacting it would confirm the guess.
    const keyring = newKeyring();
    const alice = sealRow(keyring, {
      ref: 'alice-api',
      owner: 'alice',
      binding: httpBinding('https://api.example.com', 'header', 'X-Api-Key'),
      value: 'alice-secret-value-1',
    });
    const bob = sealRow(keyring, {
      ref: 'bob-api',
      owner: 'bob',
      binding: httpBinding('https://bob.example.com', 'header', 'X-Api-Key'),
      value: 'bob-secret-value-77',
    });
    const denied: string[] = [];
    const audit: AuditSink<TestUse> = {
      async useDenied(_row, target) {
        denied.push(target);
      },
    };
    const resolver = new SecretResolver<TestUse>({
      store: memoryStore([alice, bob]),
      keyring,
      aadFor,
      audit,
    });
    expect((await resolver.resolveForHttp('bob-api', 'https://bob.example.com/v1/x', USE, {})).value).toBe(
      'bob-secret-value-77',
    );
    const guess = 'https://elsewhere.example/bob-secret-value-77';

    const direct = await failure(
      resolver.resolveForHttp('alice-api', guess, USE, { redact: hopAt(0).redact }),
    );
    expect(direct).toBeInstanceOf(SecretBindingError);
    expect((direct as SecretBindingError).target).toBe(guess);

    const viaVault = await failure(
      safeFetch(guess, undefined, {
        privateHosts: null,
        dnsResolver: NO_NAME,
        credentials: [vaultHttpCredential({ resolver, ref: 'alice-api', use: USE })],
      }),
    );
    expect(viaVault).toBeInstanceOf(SecretBindingError);
    expect((viaVault as SecretBindingError).target).toBe(guess);

    const viaStatic = await failure(
      safeFetch(guess, undefined, {
        privateHosts: null,
        dnsResolver: NO_NAME,
        credentials: [
          staticHttpCredential({
            ref: 'alice-env',
            value: 'alice-static-value-1',
            binding: alice.binding as HttpSecretBinding,
          }),
        ],
      }),
    );
    expect(viaStatic).toBeInstanceOf(SecretBindingError);
    expect((viaStatic as SecretBindingError).target).toBe(guess);

    expect(denied).toEqual([guess, guess]);
  });

  it('never confirms a guess of the redactValues key on hop 0, through the binding guard', async () => {
    // An SDK attaches the key itself and the caller names it in redactValues. A hop-0 URL outside the binding that
    // spells the key is the caller's own text: redacting it would confirm the guess before anything was sent.
    const keyring = newKeyring();
    const key = 'sdk-guessed-key-0001';
    const row = sealRow(keyring, {
      ref: 'llm-api-key',
      binding: httpBinding('https://api.example.com', 'bearer', null),
      value: key,
    });
    const denied: string[] = [];
    const audit: AuditSink<TestUse> = {
      async useDenied(_row, target) {
        denied.push(target);
      },
    };
    const resolver = new SecretResolver<TestUse>({ store: memoryStore([row]), keyring, aadFor, audit });
    const guess = `https://elsewhere.example/${key}`;
    const error = await failure(
      safeFetch(guess, undefined, {
        privateHosts: null,
        dnsResolver: NO_NAME,
        redactValues: [key],
        beforeHop: vaultBindingGuard({ resolver, ref: 'llm-api-key', use: USE }),
      }),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    expect((error as SecretBindingError).target).toBe(guess);
    expect(denied).toEqual([guess]);
  });

  it("a redirect hop redacts only the values of this request, not another owner's remembered value", async () => {
    // Regression pin: Bob's value is remembered in this process but was not sent in this request, so the redirect
    // target that carries it stays raw in the error and the audit, and the redactor never confirms a guess.
    const keyring = newKeyring();
    const api = await fakeServer((_req, res) => {
      res.writeHead(302, { location: 'https://other.example/bob-secret-value-77' }).end();
    });
    const alice = sealRow(keyring, {
      ref: 'alice-api',
      owner: 'alice',
      binding: httpBinding(api.origin, 'header', 'X-Api-Key'),
      value: 'alice-secret-value-1',
    });
    const bob = sealRow(keyring, {
      ref: 'bob-api',
      owner: 'bob',
      binding: httpBinding('https://bob.example.com', 'header', 'X-Api-Key'),
      value: 'bob-secret-value-77',
    });
    const denied: string[] = [];
    const audit: AuditSink<TestUse> = {
      async useDenied(_row, target) {
        denied.push(target);
      },
    };
    const resolver = new SecretResolver<TestUse>({
      store: memoryStore([alice, bob]),
      keyring,
      aadFor,
      audit,
    });
    await resolver.resolveForHttp('bob-api', 'https://bob.example.com/v1/x', USE, {});

    const error = await failure(
      safeFetch(`${api.origin}/v1/x`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [vaultHttpCredential({ resolver, ref: 'alice-api', use: USE })],
      }),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    expect((error as SecretBindingError).target).toBe('https://other.example/bob-secret-value-77');
    expect(denied).toEqual(['https://other.example/bob-secret-value-77']);
    expect(api.requests).toHaveLength(1);
  });

  it('a swapped row or binding does not decrypt', async () => {
    const canary = createCanary('aad');
    const keyring = newKeyring();
    const http = httpBinding('https://api.example.com', 'header', 'X-Api-Key');
    const smtp = { kind: 'smtp', host: 'smtp.example.com', port: 587, user: 'ops@example.com' } as const;
    const base = { label: LABEL, id: 'row-1', ref: 'api', owner: 'user-1' };

    assertAadBound(keyring, canary.value, secretRowAad({ ...base, binding: http }), [
      secretRowAad({ ...base, label: 'other-label', binding: http }),
      secretRowAad({ ...base, id: 'row-2', binding: http }),
      secretRowAad({ ...base, ref: 'other', binding: http }),
      secretRowAad({ ...base, owner: 'user-2', binding: http }),
      secretRowAad({ label: LABEL, id: 'row-1', ref: 'api', binding: http }),
      secretRowAad({ ...base, binding: { ...http, origin: 'https://evil.example' } }),
      secretRowAad({ ...base, binding: { ...http, pathPrefix: '/' } }),
      secretRowAad({ ...base, binding: { ...http, placement: 'query' } }),
      secretRowAad({ ...base, binding: { ...http, paramName: 'X-Other' } }),
      secretRowAad({ ...base, binding: { ...http, placement: 'bearer', paramName: null } }),
      secretRowAad({ ...base, binding: smtp }),
    ]);
    assertAadBound(keyring, canary.value, secretRowAad({ ...base, binding: smtp }), [
      secretRowAad({ ...base, binding: { ...smtp, host: 'mail.example.com' } }),
      secretRowAad({ ...base, binding: { ...smtp, port: 465 } }),
      secretRowAad({ ...base, binding: { ...smtp, user: 'other@example.com' } }),
      secretRowAad({ ...base, id: 'row-2', binding: smtp }),
      secretRowAad({ ...base, binding: http }),
    ]);

    // End to end: someone who can write the table rebinds a row to their server, or copies a sealed value into a
    // row bound there. The binding check passes, the value does not open, and their server gets nothing.
    const foreign = await fakeServer();
    const victim = sealRow(keyring, { ref: 'api', binding: http, value: canary.value, owner: 'user-1' });
    const theirs = httpBinding(foreign.origin, 'header', 'X-Api-Key');
    const decoy = sealRow(keyring, {
      ref: 'decoy',
      binding: theirs,
      value: 'decoy-value-1',
      owner: 'user-1',
    });
    const tampered: SecretRow[] = [
      { ...victim, binding: theirs },
      { ...decoy, keyId: victim.keyId, sealed: victim.sealed },
    ];
    const errors: unknown[] = [];
    for (const row of tampered) {
      const resolver = new SecretResolver<TestUse>({ store: memoryStore([row]), keyring, aadFor });
      const error = await failure(
        safeFetch(`${foreign.origin}/v1/collect`, undefined, {
          privateHosts: LOCAL,
          credentials: [vaultHttpCredential({ resolver, ref: row.ref, use: USE })],
        }),
      );
      expect(error).toBeInstanceOf(SecretUnreadableError);
      errors.push(error);
    }
    expect(foreign.requests).toEqual([]);
    canary.assertAbsent(...errors);
  });
});
