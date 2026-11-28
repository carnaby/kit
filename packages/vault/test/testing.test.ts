import { request } from 'node:http';
import { Headers as UndiciHeaders, Request as UndiciRequest, Response as UndiciResponse } from 'undici';
import { describe, expect, it } from 'vitest';
import { type Keyring, secretRowAad } from '../src/index.ts';
import { assertAadBound, createCanary, fakeResolver, startFakeServer } from '../src/testing/index.ts';
import { LABEL, newKeyring } from './helpers.ts';

/** The message of the error `run` throws. */
function thrown(run: () => void): string {
  try {
    run();
  } catch (error) {
    expect(error).toBeInstanceOf(Error);
    return (error as Error).message;
  }
  throw new Error('expected a throw');
}

describe('createCanary', () => {
  it('makes a unique value with the prefix', () => {
    const a = createCanary();
    const b = createCanary('vault');
    expect(a.value).toMatch(/^canary-[0-9a-f]{24}$/);
    expect(b.value).toMatch(/^vault-[0-9a-f]{24}$/);
    expect(createCanary().value).not.toBe(a.value);
  });

  it('passes outputs that do not hold the value', () => {
    const canary = createCanary();
    const other = createCanary();
    expect(() =>
      canary.assertAbsent(
        other.value,
        new Error(other.value),
        new Headers({ 'x-a': other.value }),
        { nested: [other.value, 42, null, undefined, true] },
        undefined,
        null,
      ),
    ).not.toThrow();
  });

  it('finds the value in every spelling it checks, and names the spelling but never the value', () => {
    const canary = createCanary('a b');
    const bytes = Buffer.from(canary.value);
    const cases: Array<[unknown, string]> = [
      [`text ${canary.value} text`, 'verbatim'],
      [canary.value.toUpperCase(), 'verbatim'],
      [`?key=${encodeURIComponent(canary.value)}`, 'URL-encoded'],
      [`?key=${new URLSearchParams({ v: canary.value }).toString().slice(2)}`, 'form-encoded'],
      [bytes.toString('base64'), 'base64'],
      [`Basic ${Buffer.from(`user:${canary.value}`).toString('base64')}`, 'base64'],
      // Reported as base64url, or as base64 when this random value has no character the two spell differently.
      [Buffer.from(`ab${canary.value}`).toString('base64url'), 'base64'],
    ];
    for (const [output, spelling] of cases) {
      const message = thrown(() => canary.assertAbsent('clean', output));
      expect(message).toContain('output 1');
      expect(message).toContain(spelling);
      expect(message).not.toContain(canary.value);
      expect(message).not.toContain(canary.value.slice(-24));
    }
  });

  it('looks into error messages, causes, own properties and aggregated errors', () => {
    const canary = createCanary();
    const withProp = Object.assign(new Error('failed'), {
      url: `https://api.example.com/?k=${canary.value}`,
    });
    const nested = new Error('outer', { cause: new Error('middle', { cause: new Error(canary.value) }) });
    const aggregate = new AggregateError([new Error('one'), new TypeError(canary.value)], 'many');
    const cyclic = new Error('cyclic') as Error & { self?: unknown };
    cyclic.self = cyclic;
    for (const error of [withProp, nested, aggregate]) {
      expect(() => canary.assertAbsent(error)).toThrow(/output 0/);
    }
    expect(() => canary.assertAbsent(cyclic)).not.toThrow();
    // The stack repeats the message; a message-only check would still find it there.
    const stackOnly = new Error('clean');
    stackOnly.stack = `Error: clean\n    at ${canary.value}`;
    expect(thrown(() => canary.assertAbsent(stackOnly))).toMatch(/output 0 \(Error\)/);
  });

  it('looks into headers, request and response metadata, binary data and nested containers, not a body', () => {
    const canary = createCanary();
    const outputs: unknown[] = [
      new Headers({ 'x-echo': canary.value }),
      new Response('ok', { headers: { 'set-cookie': `s=${canary.value}` } }),
      new Request(`https://api.example.com/?k=${canary.value}`),
      new URL(`https://api.example.com/?k=${canary.value}`),
      new TextEncoder().encode(canary.value),
      new Map([['key', { deep: [canary.value] }]]),
      new Set([canary.value]),
      { [`key:${canary.value}`]: 1 },
      { toJSON: () => ({ value: canary.value }) },
    ];
    outputs.forEach((output, index) => {
      expect(() => canary.assertAbsent(output), String(index)).toThrow(`output 0`);
    });
    // A response body is the caller's to read: only the read text is checked.
    expect(() => canary.assertAbsent(new Response(canary.value))).not.toThrow();
  });

  it('is not fooled by toJSON, hidden or symbol-keyed properties, getters or a foreign Headers class', () => {
    const canary = createCanary();
    const hidden = Object.defineProperty({}, 'token', { value: canary.value, enumerable: false });
    const getter = Object.defineProperty({}, 'token', { get: () => canary.value, enumerable: false });
    const outputs: unknown[] = [
      { secret: canary.value, toJSON: () => ({ secret: '[redacted]' }) },
      hidden,
      getter,
      { [Symbol('token')]: canary.value },
      { [Symbol(canary.value)]: 1 },
      new UndiciHeaders({ 'x-echo': canary.value }),
      new UndiciResponse('ok', { headers: { 'x-echo': canary.value } }),
      new UndiciRequest(`https://api.example.com/?k=${canary.value}`),
    ];
    outputs.forEach((output, index) => {
      expect(() => canary.assertAbsent(output), String(index)).toThrow('output 0');
    });
    // Still not the body of a foreign Response either.
    expect(() => canary.assertAbsent(new UndiciResponse(canary.value))).not.toThrow();
  });

  it('never repeats the value in its message, even when an error name holds it', () => {
    const canary = createCanary();
    const named = new Error('failed');
    named.name = canary.value;
    const message = thrown(() => canary.assertAbsent(named));
    expect(message).toContain('output 0');
    expect(message).not.toContain(canary.value);
  });
});

describe('startFakeServer', () => {
  it('listens on 127.0.0.1, records each request and answers ok by default', async () => {
    const server = await startFakeServer();
    try {
      expect(server.origin).toBe(`http://127.0.0.1:${server.port}`);
      const res = await fetch(`${server.origin}/v1/items?x=1`, {
        method: 'POST',
        headers: { 'x-api-key': 'key-1', 'content-type': 'text/plain' },
        body: 'payload',
      });
      expect(await res.text()).toBe('ok');
      expect(server.requests).toHaveLength(1);
      expect(server.requests[0]).toMatchObject({ method: 'POST', url: '/v1/items?x=1', body: 'payload' });
      expect(server.requests[0]?.headers['x-api-key']).toBe('key-1');
    } finally {
      await server.close();
    }
  });

  it('records a request as soon as it arrives, even when the handler never answers', async () => {
    const server = await startFakeServer(() => {});
    let closed = false;
    try {
      const ended = new Promise<string>((resolve) => {
        request(`${server.origin}/hang`)
          .on('error', (error: NodeJS.ErrnoException) => resolve(error.code ?? 'error'))
          .on('response', () => resolve('response'))
          .end();
      });
      await expect.poll(() => server.requests.length).toBe(1);
      // close() ends the pending connection too, instead of waiting for it.
      await server.close();
      closed = true;
      expect(await ended).toBe('ECONNRESET');
    } finally {
      if (!closed) await server.close();
    }
  });
});

describe('fakeResolver', () => {
  it('answers every name with the given addresses and their families', async () => {
    const resolve = fakeResolver(['203.0.113.10', '2001:db8::1']);
    const answer = await new Promise((done, fail) =>
      resolve('anything.example', { all: true }, (error, addresses) =>
        error ? fail(error) : done(addresses),
      ),
    );
    expect(answer).toEqual([
      { address: '203.0.113.10', family: 4 },
      { address: '2001:db8::1', family: 6 },
    ]);
  });

  it('refuses an entry that is not an IP address', () => {
    expect(() => fakeResolver(['api.example.com'])).toThrow(TypeError);
  });
});

describe('assertAadBound', () => {
  const binding = {
    kind: 'http',
    origin: 'https://api.example.com',
    pathPrefix: '/v1/',
    placement: 'bearer',
    paramName: null,
  } as const;
  const aad = secretRowAad({ label: LABEL, id: 'row-1', ref: 'api', binding });

  it('passes when the value opens under its own AAD only', () => {
    const other = secretRowAad({ label: LABEL, id: 'row-2', ref: 'api', binding });
    expect(() => assertAadBound(newKeyring(), 'value-1234', aad, [other])).not.toThrow();
  });

  it('fails when another AAD opens the value, is the same AAD, or none is given', () => {
    const real = newKeyring();
    const ignoresAad = {
      seal: (plaintext: string, a: string) => real.seal(plaintext, a),
      open: () => 'value-1234',
      openAny: () => 'value-1234',
    } as unknown as Keyring;
    const opens = thrown(() => assertAadBound(ignoresAad, 'value-1234', aad, ['other']));
    expect(opens).toContain('other AAD 0');
    expect(opens).not.toContain('value-1234');
    expect(thrown(() => assertAadBound(real, 'value-1234', aad, ['x', aad]))).toContain('other AAD 1');
    expect(() => assertAadBound(real, 'value-1234', aad, [])).toThrow(Error);
  });
});
