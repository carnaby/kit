import {
  type CredentialProvider,
  createSafeFetch,
  type HopContext,
  parsePrivateHosts,
  safeFetch,
} from '@carnaby/safe-fetch';
import { afterEach, describe, expect, expectTypeOf, it } from 'vitest';
import {
  getResolvedSecretValues,
  type HttpSecretBinding,
  type ResolveOptions,
  rememberSecretValue,
  SECRET_ERROR_CODES,
  SecretBindingError,
  type SecretErrorCode,
  SecretNotFoundError,
  SecretResolver,
  SecretsDisabledError,
  staticHttpCredential,
  vaultBindingGuard,
  vaultHttpCredential,
  vaultSdkCredential,
} from '../src/index.ts';
import { fakeResolver } from '../src/testing/index.ts';
import {
  aadFor,
  hopAt,
  memoryAudit,
  memoryStore,
  newKeyring,
  sealRow,
  startServer as start,
  type TestServer,
  type TestUse,
} from './helpers.ts';

/** Servers on 127.0.0.1 are reached through an address entry. */
const LOCAL = parsePrivateHosts('127.0.0.1')!;
/** For a request that may reach a name: its answer is refused inside the lookup, so no real DNS and no connection. */
const NO_NAME = fakeResolver(['10.0.0.5']);

const MONITOR: HttpSecretBinding = {
  kind: 'http',
  origin: 'https://status.example',
  pathPrefix: '/',
  placement: 'header',
  paramName: 'X-Monitor-Token',
};

const servers: TestServer[] = [];

async function startServer(...args: Parameters<typeof start>): Promise<TestServer> {
  const server = await start(...args);
  servers.push(server);
  return server;
}

afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

async function rejection(pending: Promise<unknown>): Promise<unknown> {
  try {
    await pending;
  } catch (error) {
    return error;
  }
  throw new Error('expected a rejection');
}

describe('vault credential providers', () => {
  it('resolves through the vault on every call with the ref, the hop URL and the use', async () => {
    const calls: Array<[string, string, TestUse, ResolveOptions | undefined]> = [];
    const use: TestUse = { client: 'monitor' };
    const vault = vaultHttpCredential<TestUse>({
      resolver: {
        resolveForHttp: async (ref, url, u, options) => {
          calls.push([ref, url, u, options]);
          return { placement: 'header', paramName: 'X-Monitor-Token', value: 'vault-tok' };
        },
      },
      ref: 'monitor-token',
      use,
    });
    const first = hopAt(0, (text) => `first:${text}`);
    const second = hopAt(1, (text) => `second:${text}`);
    expect((await vault(new URL('https://status.example/summary.json'), first)).value).toBe('vault-tok');
    expect((await vault(new URL('https://status.example/summary.json?page=2'), second)).value).toBe(
      'vault-tok',
    );
    expect(calls.map(([ref, url, u]) => [ref, url, u])).toEqual([
      ['monitor-token', 'https://status.example/summary.json', use],
      ['monitor-token', 'https://status.example/summary.json?page=2', use],
    ]);
    expect(calls[0]?.[2]).toBe(use);
    // Each call redacts with the redactor of its own hop.
    expect(calls.map(([, , , options]) => options?.redact?.('t'))).toEqual(['first:t', 'second:t']);
  });

  it('redacts nothing when called without a hop (a JavaScript caller)', async () => {
    const options: Array<ResolveOptions | undefined> = [];
    const resolver = {
      resolveForHttp: async (_ref: string, _url: string, _use: unknown, o?: ResolveOptions) => {
        options.push(o);
        return { placement: 'bearer' as const, paramName: null, value: 'vault-tok' };
      },
      checkHttpUse: async (_ref: string, _url: string, _use: unknown, o?: ResolveOptions) => {
        options.push(o);
      },
    };
    const vault = vaultHttpCredential({ resolver, ref: 'monitor-token', use: {} }) as (
      url: URL,
    ) => Promise<unknown>;
    const guard = vaultBindingGuard({ resolver, ref: 'monitor-token', use: {} }) as (
      url: URL,
    ) => Promise<void>;
    await vault(new URL('https://status.example/x'));
    await guard(new URL('https://status.example/x'));
    expect(options.map((o) => o?.redact)).toEqual([undefined, undefined]);

    rememberSecretValue('remembered-value-9');
    const provider = staticHttpCredential({
      ref: 'legacy-token',
      value: 'static-value-0009',
      binding: MONITOR,
    }) as (url: URL) => Promise<unknown>;
    const error = await rejection(provider(new URL('https://other.example/remembered-value-9')));
    expect((error as SecretBindingError).target).toBe('https://other.example/remembered-value-9');
  });

  it('lets a missing, denied or disabled secret through as the same error', async () => {
    const missingError = new SecretNotFoundError('missing-token');
    const missing = vaultHttpCredential({
      resolver: {
        resolveForHttp: async () => {
          throw missingError;
        },
      },
      ref: 'missing-token',
      use: {},
    });
    expect(await rejection(missing(new URL('https://f.example/'), hopAt(0)))).toBe(missingError);

    const deniedError = new SecretBindingError('monitor-token', 'https://x.example/', 'y');
    const denied = vaultHttpCredential({
      resolver: {
        resolveForHttp: async () => {
          throw deniedError;
        },
      },
      ref: 'monitor-token',
      use: {},
    });
    expect(await rejection(denied(new URL('https://status.example/'), hopAt(0)))).toBe(deniedError);

    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'monitor-token', binding: MONITOR, value: 'provider-value-01' });
    const disabled = vaultHttpCredential<TestUse>({
      resolver: new SecretResolver({ store: memoryStore([row]), keyring: null, aadFor }),
      ref: 'monitor-token',
      use: { client: 'monitor' },
    });
    await expect(disabled(new URL('https://status.example/x'), hopAt(0))).rejects.toBeInstanceOf(
      SecretsDisabledError,
    );
  });

  it('guards hops through checkHttpUse', async () => {
    const calls: string[] = [];
    const use: TestUse = { client: 'llm' };
    const guard = vaultBindingGuard<TestUse>({
      resolver: {
        checkHttpUse: async (ref, url, u, options) => {
          calls.push(`${ref} ${url} ${u.client} ${options?.redact?.('t')}`);
        },
      },
      ref: 'llm-api-key',
      use,
    });
    await guard(
      new URL('https://api.example.com/v1/chat/completions'),
      hopAt(0, (text) => `hop:${text}`),
    );
    expect(calls).toEqual(['llm-api-key https://api.example.com/v1/chat/completions llm hop:t']);
  });

  it('sends a value from outside the vault without remembering it with rememberValues: false', async () => {
    const provider = staticHttpCredential({
      ref: 'legacy-token',
      value: 'static-not-remembered-1',
      binding: MONITOR,
      rememberValues: false,
    });
    const sent = await provider(new URL('https://status.example/summary.json'), hopAt(0));
    expect(sent?.value).toBe('static-not-remembered-1');
    expect(getResolvedSecretValues()).not.toContain('static-not-remembered-1');

    // Any value but false remembers, as in the resolver (a JavaScript caller).
    const loose = staticHttpCredential({
      ref: 'legacy-token',
      value: 'static-remembered-null-1',
      binding: MONITOR,
      rememberValues: null as unknown as boolean,
    });
    await loose(new URL('https://status.example/summary.json'), hopAt(0));
    expect(getResolvedSecretValues()).toContain('static-remembered-null-1');

    // Explicit true remembers, and the choice is read once, when the provider is created.
    const settings = {
      ref: 'legacy-token',
      value: 'static-remembered-true-1',
      binding: MONITOR,
      rememberValues: true,
    };
    const explicit = staticHttpCredential(settings);
    settings.rememberValues = false;
    await explicit(new URL('https://status.example/summary.json'), hopAt(0));
    expect(getResolvedSecretValues()).toContain('static-remembered-true-1');
  });

  it('sends a value from outside the vault only inside its binding and remembers it', async () => {
    const provider = staticHttpCredential({
      ref: 'legacy-token',
      value: 'static-value-0001',
      binding: MONITOR,
    });
    expect(await provider(new URL('https://status.example/summary.json'), hopAt(0))).toEqual({
      placement: 'header',
      paramName: 'X-Monitor-Token',
      value: 'static-value-0001',
    });
    expect(getResolvedSecretValues()).toContain('static-value-0001');

    const error = await rejection(provider(new URL('https://other.example/summary.json?token=1'), hopAt(0)));
    expect(error).toBeInstanceOf(SecretBindingError);
    const e = error as SecretBindingError;
    expect(e.ref).toBe('legacy-token');
    expect(e.target).toBe('https://other.example/summary.json');
    expect(e.allowed).toBe('http · https://status.example/ · header X-Monitor-Token');
    expect(`${e.message}\n${e.stack}\n${JSON.stringify(e)}`).not.toContain('static-value-0001');
    expect(e.message).not.toContain('token=1');
  });

  it('remembers a static value only once it matched a binding', async () => {
    const provider = staticHttpCredential({
      ref: 'legacy-token',
      value: 'never-sent-value-1',
      binding: MONITOR,
    });
    await expect(provider(new URL('https://other.example/'), hopAt(0))).rejects.toBeInstanceOf(
      SecretBindingError,
    );
    expect(getResolvedSecretValues()).not.toContain('never-sent-value-1');
  });

  it('stops a redirect to another target end to end', async () => {
    const b = await startServer((_req, res) => res.end('b'));
    const a = await startServer((_req, res) => {
      res.writeHead(302, { location: `${b.origin}/collect` }).end();
    });
    const keyring = newKeyring();
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: a.origin,
      pathPrefix: '/',
      placement: 'bearer',
      paramName: null,
    };
    const row = sealRow(keyring, { ref: 'api-token', binding, value: 'e2e-secret-value-1' });
    const store = memoryStore([row]);
    const audit = memoryAudit();
    const resolver = new SecretResolver({ store, keyring, aadFor, audit });
    const use: TestUse = { client: 'http-step' };

    const error = await rejection(
      safeFetch(`${a.origin}/start`, undefined, {
        privateHosts: LOCAL,
        credentials: [vaultHttpCredential({ resolver, ref: 'api-token', use })],
      }),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    expect((error as SecretBindingError).target).toBe(`${b.origin}/collect`);
    expect(a.requests).toHaveLength(1);
    expect(a.requests[0]?.headers.authorization).toBe('Bearer e2e-secret-value-1');
    expect(b.requests).toEqual([]);
    expect(audit.denied).toEqual([{ row, target: `${b.origin}/collect`, use }]);
    expect(store.uses).toEqual([{ row, use }]);
  });

  it('attaches the secret again on a redirect that stays inside the binding', async () => {
    const server = await startServer((req, res) => {
      if (req.url === '/v1/start') {
        res.writeHead(302, { location: '/v1/next' }).end();
      } else {
        res.end('done');
      }
    });
    const keyring = newKeyring();
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: server.origin,
      pathPrefix: '/v1/',
      placement: 'header',
      paramName: 'X-Api-Key',
    };
    const store = memoryStore([sealRow(keyring, { ref: 'api-token', binding, value: 'e2e-secret-value-2' })]);
    const resolver = new SecretResolver({ store, keyring, aadFor });
    const response = await safeFetch(`${server.origin}/v1/start`, undefined, {
      privateHosts: LOCAL,
      credentials: [vaultHttpCredential({ resolver, ref: 'api-token', use: { client: 'http-step' } })],
    });
    expect(await response.text()).toBe('done');
    expect(server.requests.map((r) => [r.url, r.headers['x-api-key']])).toEqual([
      ['/v1/start', 'e2e-secret-value-2'],
      ['/v1/next', 'e2e-secret-value-2'],
    ]);
    expect(store.uses).toHaveLength(2);
  });

  it('stops a redirect to another target with the binding guard before anything is sent there', async () => {
    const b = await startServer((_req, res) => res.end('b'));
    const a = await startServer((_req, res) => {
      res.writeHead(307, { location: `${b.origin}/v1/chat` }).end();
    });
    const keyring = newKeyring();
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: a.origin,
      pathPrefix: '/',
      placement: 'bearer',
      paramName: null,
    };
    const row = sealRow(keyring, { ref: 'llm-api-key', binding, value: 'e2e-secret-value-3' });
    const store = memoryStore([row]);
    const audit = memoryAudit();
    const resolver = new SecretResolver({ store, keyring, aadFor, audit });
    const use: TestUse = { client: 'llm' };

    const error = await rejection(
      safeFetch(`${a.origin}/v1/chat`, undefined, {
        privateHosts: LOCAL,
        beforeHop: vaultBindingGuard({ resolver, ref: 'llm-api-key', use }),
      }),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    expect(a.requests).toHaveLength(1);
    expect(b.requests).toEqual([]);
    expect(audit.denied).toEqual([{ row, target: `${b.origin}/v1/chat`, use }]);
    expect(store.uses).toEqual([{ row, use }]);
  });

  it('redacts a value echoed from an earlier hop into a refused redirect target', async () => {
    const a = await startServer((req, res) => {
      // The redirect echoes, in its path, whatever credential this hop received.
      const sent = req.headers['x-api-key'] ?? req.headers.authorization?.replace('Bearer ', '') ?? 'none';
      res.writeHead(302, { location: `https://other.example/${sent}` }).end();
    });
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: a.origin,
      pathPrefix: '/v1/',
      placement: 'header',
      paramName: 'X-Api-Key',
    };
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'api-token', binding, value: 'echoed-vault-value-1' });
    const audit = memoryAudit();
    const resolver = new SecretResolver({ store: memoryStore([row]), keyring, aadFor, audit });
    const use: TestUse = { client: 'http-step' };

    const viaVault = await rejection(
      safeFetch(`${a.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [vaultHttpCredential({ resolver, ref: 'api-token', use })],
      }),
    );
    expect(viaVault).toBeInstanceOf(SecretBindingError);
    expect((viaVault as SecretBindingError).target).toBe('https://other.example/[REDACTED]');
    expect(audit.denied).toEqual([{ row, target: 'https://other.example/[REDACTED]', use }]);

    const viaStatic = await rejection(
      safeFetch(`${a.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [staticHttpCredential({ ref: 'env-key', value: 'echoed-static-value-1', binding })],
      }),
    );
    expect(viaStatic).toBeInstanceOf(SecretBindingError);
    expect((viaStatic as SecretBindingError).target).toBe('https://other.example/[REDACTED]');

    // An SDK attaches the key itself; the caller names it in redactValues. The guard never decrypts it, so only
    // this request knows the value.
    const guarded = sealRow(keyring, { ref: 'llm-api-key', binding, value: 'echoed-sdk-key-0001' });
    const sdkStore = memoryStore([guarded]);
    const sdkAudit = memoryAudit();
    const sdkResolver = new SecretResolver({ store: sdkStore, keyring, aadFor, audit: sdkAudit });
    const viaGuard = await rejection(
      safeFetch(
        `${a.origin}/v1/start`,
        { headers: { 'X-Api-Key': 'echoed-sdk-key-0001' } },
        {
          privateHosts: LOCAL,
          dnsResolver: NO_NAME,
          redactValues: ['echoed-sdk-key-0001'],
          beforeHop: vaultBindingGuard({ resolver: sdkResolver, ref: 'llm-api-key', use }),
        },
      ),
    );
    expect(viaGuard).toBeInstanceOf(SecretBindingError);
    expect((viaGuard as SecretBindingError).target).toBe('https://other.example/[REDACTED]');
    expect(sdkAudit.denied).toEqual([{ row: guarded, target: 'https://other.example/[REDACTED]', use }]);
    expect(a.requests.map((r) => r.url)).toEqual(['/v1/start', '/v1/start', '/v1/start']);
  });

  it('redacts the refused target in the error even through a wrapper that drops the hop redactor', async () => {
    const a = await startServer((req, res) => {
      const sent = req.headers['x-api-key'] ?? 'none';
      res.writeHead(302, { location: `https://other.example/${sent}` }).end();
    });
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: a.origin,
      pathPrefix: '/v1/',
      placement: 'header',
      paramName: 'X-Api-Key',
    };
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'api-token', binding, value: 'wrapped-vault-value-1' });
    const sdkRow = sealRow(keyring, { ref: 'llm-api-key', binding, value: 'wrapped-sdk-key-0001' });
    const resolver = new SecretResolver({ store: memoryStore([row, sdkRow]), keyring, aadFor });
    const use: TestUse = { client: 'http-step' };
    // A wrapper that compiles (it passes options) but drops the redactor the helper gave it.
    const dropping = {
      resolveForHttp: (ref: string, url: string, u: TestUse) => resolver.resolveForHttp(ref, url, u, {}),
      checkHttpUse: (ref: string, url: string, u: TestUse) => resolver.checkHttpUse(ref, url, u, {}),
    };

    const viaVault = await rejection(
      safeFetch(`${a.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [vaultHttpCredential({ resolver: dropping, ref: 'api-token', use })],
      }),
    );
    expect(viaVault).toBeInstanceOf(SecretBindingError);
    const vaultError = viaVault as SecretBindingError;
    expect(vaultError.ref).toBe('api-token');
    expect(vaultError.target).toBe('https://other.example/[REDACTED]');
    expect(vaultError.allowed).toBe(`http · ${a.origin}/v1/ · header X-Api-Key`);
    // The refusal the wrapper let through names the raw target: it must not survive as the cause.
    expect(vaultError.cause).toBeUndefined();
    expect(`${vaultError.message}\n${vaultError.stack}\n${JSON.stringify(vaultError)}`).not.toContain(
      'wrapped-vault-value-1',
    );

    const viaGuard = await rejection(
      safeFetch(
        `${a.origin}/v1/start`,
        { headers: { 'X-Api-Key': 'wrapped-sdk-key-0001' } },
        {
          privateHosts: LOCAL,
          dnsResolver: NO_NAME,
          redactValues: ['wrapped-sdk-key-0001'],
          beforeHop: vaultBindingGuard({ resolver: dropping, ref: 'llm-api-key', use }),
        },
      ),
    );
    expect(viaGuard).toBeInstanceOf(SecretBindingError);
    const guardError = viaGuard as SecretBindingError;
    expect(guardError.target).toBe('https://other.example/[REDACTED]');
    expect(guardError.cause).toBeUndefined();
    expect(`${guardError.message}\n${guardError.stack}\n${JSON.stringify(guardError)}`).not.toContain(
      'wrapped-sdk-key-0001',
    );
  });

  it('redacts a refusal that a non-async resolver throws synchronously', async () => {
    const refuse = (_ref: string, url: string): never => {
      throw new SecretBindingError('api-token', url, 'elsewhere');
    };
    const resolver = { resolveForHttp: refuse, checkHttpUse: refuse };
    const echoed = new URL('https://other.example/sync-sent-value-1');
    const hop = hopAt(1, (text) => text.replaceAll('sync-sent-value-1', '[REDACTED]'));

    const vault = vaultHttpCredential({ resolver, ref: 'api-token', use: {} });
    const vaultError = await rejection(Promise.resolve().then(() => vault(echoed, hop)));
    expect((vaultError as SecretBindingError).target).toBe('https://other.example/[REDACTED]');

    const guard = vaultBindingGuard({ resolver, ref: 'api-token', use: {} });
    const guardError = await rejection(Promise.resolve().then(() => guard(echoed, hop)));
    expect((guardError as SecretBindingError).target).toBe('https://other.example/[REDACTED]');
  });

  it('still redacts per request with the process set turned off, and keeps every value out of it', async () => {
    const a = await startServer((req, res) => {
      if (req.url === '/v1/echo') {
        res.writeHead(200, { 'content-type': 'text/plain' }).end(`you sent ${req.headers['x-api-key']}`);
        return;
      }
      res.writeHead(302, { location: `https://other.example/${req.headers['x-api-key'] ?? 'none'}` }).end();
    });
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: a.origin,
      pathPrefix: '/v1/',
      placement: 'header',
      paramName: 'X-Api-Key',
    };
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'api-token', binding, value: 'forgotten-vault-value-1' });
    const sdkRow = sealRow(keyring, { ref: 'llm-api-key', binding, value: 'forgotten-sdk-key-0001' });
    const audit = memoryAudit();
    const resolver = new SecretResolver({
      store: memoryStore([row, sdkRow]),
      keyring,
      aadFor,
      audit,
      rememberValues: false,
    });
    const use: TestUse = { client: 'http-step' };

    const viaVault = await rejection(
      safeFetch(`${a.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [vaultHttpCredential({ resolver, ref: 'api-token', use })],
      }),
    );
    expect((viaVault as SecretBindingError).target).toBe('https://other.example/[REDACTED]');
    expect(audit.denied).toEqual([{ row, target: 'https://other.example/[REDACTED]', use }]);

    const viaStatic = await rejection(
      safeFetch(`${a.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        dnsResolver: NO_NAME,
        credentials: [
          staticHttpCredential({
            ref: 'env-key',
            value: 'forgotten-static-value-1',
            binding,
            rememberValues: false,
          }),
        ],
      }),
    );
    expect((viaStatic as SecretBindingError).target).toBe('https://other.example/[REDACTED]');

    const sdk = await vaultSdkCredential({ resolver, ref: 'llm-api-key', use, url: `${a.origin}/v1/` });
    const guarded = createSafeFetch({
      privateHosts: LOCAL,
      beforeHop: sdk.beforeHop,
      redactValues: sdk.redactValues,
      dnsResolver: NO_NAME,
    });
    const echoed = await guarded(`${a.origin}/v1/echo`, { headers: { 'X-Api-Key': sdk.value } });
    expect(await echoed.text()).toBe('you sent [REDACTED]');

    expect(getResolvedSecretValues()).not.toContain('forgotten-vault-value-1');
    expect(getResolvedSecretValues()).not.toContain('forgotten-static-value-1');
    expect(getResolvedSecretValues()).not.toContain('forgotten-sdk-key-0001');
  });

  it('redacts a value of another provider of the same request', async () => {
    // Provider A (the application's own, outside the vault) matches on both hops; B only on hop 0. Hop 1's path
    // echoes A's value, which only this request knows.
    const server = await startServer((req, res) => {
      if (req.url === '/v1/start') {
        res.writeHead(302, { location: `/v2/${req.headers['x-a-key']}` }).end();
      } else {
        res.end('done');
      }
    });
    const providerA: CredentialProvider = async () => ({
      placement: 'header',
      paramName: 'X-A-Key',
      value: 'provider-a-value-1',
    });
    const providerB = staticHttpCredential({
      ref: 'b-key',
      value: 'provider-b-value-1',
      binding: {
        kind: 'http',
        origin: server.origin,
        pathPrefix: '/v1/',
        placement: 'header',
        paramName: 'X-B-Key',
      },
    });
    const error = await rejection(
      safeFetch(`${server.origin}/v1/start`, undefined, {
        privateHosts: LOCAL,
        credentials: [providerA, providerB],
      }),
    );
    expect(error).toBeInstanceOf(SecretBindingError);
    expect((error as SecretBindingError).target).toBe(`${server.origin}/v2/[REDACTED]`);
    expect(server.requests.map((r) => r.url)).toEqual(['/v1/start']);
  });
});

/** A hop context whose `redact` is a method that needs its `this`, as a class-based context would. */
class MaskingHop implements HopContext {
  readonly index = 1;
  readonly #value: string;
  constructor(value: string) {
    this.#value = value;
  }
  redact(text: string): string {
    return text.replaceAll(this.#value, '[MASKED]');
  }
}

describe('hop redactor binding', () => {
  it('calls the hop redactor as a method of its context, in every helper', async () => {
    const value = 'masked-value-0001';
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'api-token', binding: MONITOR, value: 'stored-value-0001' });
    const resolver = new SecretResolver({ store: memoryStore([row]), keyring, aadFor });
    const use: TestUse = { client: 'http-step' };
    const url = new URL(`https://other.example/${value}`);
    const helpers = [
      vaultHttpCredential({ resolver, ref: 'api-token', use }),
      vaultBindingGuard({ resolver, ref: 'api-token', use }),
      staticHttpCredential({ ref: 'env-key', value: 'static-value-0001', binding: MONITOR }),
    ];
    for (const helper of helpers) {
      const error = await rejection(helper(url, new MaskingHop(value)));
      expect(error).toBeInstanceOf(SecretBindingError);
      expect((error as SecretBindingError).target).toBe('https://other.example/[MASKED]');
    }
  });
});

describe('vaultSdkCredential', () => {
  it('refuses an address outside the binding and returns nothing', async () => {
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'llm-api-key', binding: MONITOR, value: 'sdk-refused-key-1' });
    const store = memoryStore([row]);
    const audit = memoryAudit();
    const resolver = new SecretResolver({ store, keyring, aadFor, audit });
    const use: TestUse = { client: 'llm' };
    const url = 'https://other.example/sdk-refused-key-1';
    const error = await rejection(vaultSdkCredential({ resolver, ref: 'llm-api-key', use, url }));
    expect(error).toBeInstanceOf(SecretBindingError);
    // The address is the caller's own: nothing is redacted from it.
    expect((error as SecretBindingError).target).toBe(url);
    expect(audit.denied).toEqual([{ row, target: url, use }]);
    expect(store.uses).toEqual([]);
  });

  it('resolves the key once and pairs it with the binding guard and its redaction, end to end', async () => {
    const key = 'sdk-attached-key-0001';
    const server = await startServer((req, res) => {
      if (req.url === '/v1/echo') {
        res.writeHead(200, { 'content-type': 'text/plain' }).end(`you sent ${req.headers['x-api-key']}`);
      } else {
        res.writeHead(302, { location: `https://other.example/${req.headers['x-api-key']}` }).end();
      }
    });
    const binding: HttpSecretBinding = {
      kind: 'http',
      origin: server.origin,
      pathPrefix: '/v1/',
      placement: 'header',
      paramName: 'X-Api-Key',
    };
    const keyring = newKeyring();
    const row = sealRow(keyring, { ref: 'llm-api-key', binding, value: key });
    const store = memoryStore([row]);
    const audit = memoryAudit();
    const resolver = new SecretResolver({ store, keyring, aadFor, audit });
    const use: TestUse = { client: 'llm' };

    const sdk = await vaultSdkCredential({ resolver, ref: 'llm-api-key', use, url: `${server.origin}/v1/` });
    expect(sdk.value).toBe(key);
    expect(sdk.redactValues).toEqual([key]);
    expect(store.uses).toEqual([{ row, use }]);

    const guarded = createSafeFetch({
      privateHosts: LOCAL,
      beforeHop: sdk.beforeHop,
      redactValues: sdk.redactValues,
      dnsResolver: NO_NAME,
    });
    // The SDK attaches the key itself, here as a header.
    const init = { headers: { 'X-Api-Key': sdk.value } };
    const echoed = await guarded(`${server.origin}/v1/echo`, init);
    expect(await echoed.text()).toBe('you sent [REDACTED]');

    const error = await rejection(guarded(`${server.origin}/v1/away`, init));
    expect(error).toBeInstanceOf(SecretBindingError);
    expect((error as SecretBindingError).target).toBe('https://other.example/[REDACTED]');
    expect(audit.denied).toEqual([{ row, target: 'https://other.example/[REDACTED]', use }]);
    expect(server.requests.map((r) => r.url)).toEqual(['/v1/echo', '/v1/away']);
  });
});

describe('secret error codes', () => {
  it('derives SecretErrorCode from SECRET_ERROR_CODES', () => {
    expectTypeOf<SecretErrorCode>().toEqualTypeOf<(typeof SECRET_ERROR_CODES)[number]>();
    const code: SecretErrorCode = 'SECRET_NOT_FOUND';
    expect(SECRET_ERROR_CODES).toContain(code);
  });
});
