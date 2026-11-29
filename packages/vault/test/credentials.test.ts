import { parsePrivateHosts, safeFetch } from '@carnaby/safe-fetch';
import { afterEach, describe, expect, it } from 'vitest';
import {
  getResolvedSecretValues,
  type HttpSecretBinding,
  SecretBindingError,
  SecretNotFoundError,
  SecretResolver,
  SecretsDisabledError,
  staticHttpCredential,
  vaultBindingGuard,
  vaultHttpCredential,
} from '../src/index.ts';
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
    const calls: Array<[string, string, TestUse]> = [];
    const use: TestUse = { client: 'monitor' };
    const vault = vaultHttpCredential<TestUse>({
      resolver: {
        resolveForHttp: async (ref, url, u) => {
          calls.push([ref, url, u]);
          return { placement: 'header', paramName: 'X-Monitor-Token', value: 'vault-tok' };
        },
      },
      ref: 'monitor-token',
      use,
    });
    expect((await vault(new URL('https://status.example/summary.json'), hopAt(0))).value).toBe('vault-tok');
    expect((await vault(new URL('https://status.example/summary.json?page=2'), hopAt(0))).value).toBe(
      'vault-tok',
    );
    expect(calls).toEqual([
      ['monitor-token', 'https://status.example/summary.json', use],
      ['monitor-token', 'https://status.example/summary.json?page=2', use],
    ]);
    expect(calls[0]?.[2]).toBe(use);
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
        checkHttpUse: async (ref, url, u) => {
          calls.push(`${ref} ${url} ${u.client}`);
        },
      },
      ref: 'llm-api-key',
      use,
    });
    await guard(new URL('https://api.example.com/v1/chat/completions'), hopAt(0));
    expect(calls).toEqual(['llm-api-key https://api.example.com/v1/chat/completions llm']);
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
});
