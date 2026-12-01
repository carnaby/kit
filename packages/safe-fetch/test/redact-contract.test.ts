/**
 * The contract of echo redaction, end to end through `safeFetch`: the spellings that must be redacted, and the
 * documented misses that pass through. The README section "What is redacted" describes the same boundary; when a
 * miss starts being redacted or a required spelling stops, change both.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { type CredentialProvider, parsePrivateHosts, safeFetch } from '../src/index.ts';
import { startServer, type TestServer } from './helpers.ts';

const LOCAL = parsePrivateHosts('127.0.0.1')!;
const R = '[REDACTED]';

/** Values with the characters encoders treat differently: "/", "+", "=", a space, a quote, a backslash, "%". */
const VALUES = {
  slashy: 'sk_live_ab/c+d=Zz09',
  quoted: 'sk"live\\ab/c d=Zz09',
  percent: 'sk_live_%41bc/d+e=Zz09',
} as const;

const servers: TestServer[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => s.close()));
});

const header =
  (origin: string, value: string): CredentialProvider =>
  async (url) => {
    if (url.origin !== origin) throw new Error('bound to another address');
    return { placement: 'header', paramName: 'x-key', value };
  };

/** Python's urllib.parse.quote: "/" stays raw, everything outside the unreserved set is %XX. */
const pythonQuote = (s: string) =>
  [...Buffer.from(s, 'utf8')]
    .map((b) => {
      const c = String.fromCharCode(b);
      return /[A-Za-z0-9_.~/-]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    })
    .join('');
const jsonEscaped = (v: string) => JSON.stringify(v).slice(1, -1);
const unicodeEscaped = (v: string) =>
  [...v].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
const lowerHex = (s: string) => s.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());

interface Case {
  name: string;
  /** The response body that echoes `v`. */
  body: (v: string) => string;
  /** The part of the body that carries the value, as the server wrote it. */
  wire: (v: string) => string;
}

/** Spellings in any body: plain text, HTML, or text that is not valid JSON. */
const TEXT: Case[] = [
  { name: 'literal', body: (v) => `invalid key ${v}`, wire: (v) => v },
  { name: 'upper case', body: (v) => `INVALID KEY ${v.toUpperCase()}`, wire: (v) => v.toUpperCase() },
  { name: 'URL-encoded', body: (v) => `GET /x?k=${encodeURIComponent(v)}`, wire: encodeURIComponent },
  {
    name: 'URL-encoded, lowercase hex',
    body: (v) => `GET /x?k=${lowerHex(encodeURIComponent(v))}`,
    wire: (v) => lowerHex(encodeURIComponent(v)),
  },
  {
    name: 'form-encoded, "+" for a space',
    body: (v) => `body: ${new URLSearchParams({ k: v })}`,
    wire: (v) => new URLSearchParams({ k: v }).toString().slice(2),
  },
  { name: 'Python quote, "/" raw', body: (v) => `GET /x/${pythonQuote(v)}`, wire: pythonQuote },
  { name: 'JSON-escaped', body: (v) => `echo: "${jsonEscaped(v)}"`, wire: jsonEscaped },
  {
    name: 'JSON-escaped with "\\/"',
    body: (v) => `echo: "${jsonEscaped(v).replaceAll('/', '\\/')}"`,
    wire: (v) => jsonEscaped(v).replaceAll('/', '\\/'),
  },
  { name: 'JSON \\u escapes', body: (v) => `echo: "${unicodeEscaped(v)}"`, wire: unicodeEscaped },
  {
    name: 'URL-encoded inside JSON-escaped text',
    body: (v) => `{"next":"https:\\/\\/x.example\\/?k=${encodeURIComponent(v)}"`,
    wire: encodeURIComponent,
  },
  {
    // A URL whose query Python quoted ("/" raw), in JSON that escapes "/" (PHP): only both decodings together.
    name: 'URL-encoded with "/" raw, inside JSON escaping "/"',
    body: (v) => `{"next":"https:\\/\\/x.example\\/?k=${pythonQuote(v).replaceAll('/', '\\/')}"`,
    wire: (v) => pythonQuote(v).replaceAll('/', '\\/'),
  },
  {
    name: 'base64',
    body: (v) => `token ${Buffer.from(v).toString('base64')}`,
    wire: (v) => Buffer.from(v).toString('base64').slice(0, 20),
  },
  {
    name: 'base64url',
    body: (v) => `token ${Buffer.from(v).toString('base64url')}`,
    wire: (v) => Buffer.from(v).toString('base64url').slice(0, 20),
  },
  {
    name: 'Basic auth',
    body: (v) => `Authorization: Basic ${Buffer.from(`user:${v}`).toString('base64')}`,
    wire: (v) => Buffer.from(`user:${v}`).toString('base64').slice(8, 28),
  },
];

/** Spellings in a JSON body; the body must stay valid JSON. */
const JSON_BODY: Case[] = [
  { name: 'in a string', body: (v) => JSON.stringify({ error: `invalid key ${v}` }), wire: jsonEscaped },
  { name: 'as a key', body: (v) => JSON.stringify({ [v]: 1 }), wire: jsonEscaped },
  {
    name: 'URL-encoded in a string',
    body: (v) => JSON.stringify({ url: `https://x.example/?k=${encodeURIComponent(v)}` }),
    wire: encodeURIComponent,
  },
  {
    name: 'JSON inside a string',
    body: (v) => JSON.stringify({ error: JSON.stringify({ key: v }) }),
    wire: (v) => jsonEscaped(jsonEscaped(v)),
  },
  {
    name: 'JSON inside a string, "/" escaped on both levels (PHP)',
    body: (v) =>
      JSON.stringify({ error: JSON.stringify({ key: v }).replaceAll('/', '\\/') }).replaceAll('/', '\\/'),
    wire: (v) => jsonEscaped(jsonEscaped(v).replaceAll('/', '\\/')).replaceAll('/', '\\/'),
  },
  {
    name: 'base64 in a string',
    body: (v) => JSON.stringify({ auth: `Basic ${Buffer.from(`user:${v}`).toString('base64')}` }),
    wire: (v) => Buffer.from(`user:${v}`).toString('base64').slice(8, 28),
  },
];

/** A digits-only value and the number spellings that must be redacted from JSON. */
const DIGITS = '12345678901';
const NUMBERS = ['12345678901', '1.2345678901e10', '1234567890.1E+1', '"12345678901"'];

/**
 * Documented misses: spellings outside the bound, which pass through. Each is listed with the value it is shown for;
 * the README lists the same.
 */
const MISSES: (Case & { value: string })[] = [
  {
    name: 'URL-encoded twice',
    value: VALUES.slashy,
    body: (v) => `next=${encodeURIComponent(encodeURIComponent(v))}`,
    wire: (v) => encodeURIComponent(encodeURIComponent(v)),
  },
  {
    name: 'URL-encoded JSON with escapes',
    value: VALUES.quoted,
    body: (v) => `GET /log?q=${encodeURIComponent(JSON.stringify({ a: v }))}`,
    wire: (v) => encodeURIComponent(jsonEscaped(v)),
  },
  {
    name: 'JSON-escaped twice in text',
    value: VALUES.slashy,
    body: (v) => `echo: ${JSON.stringify(JSON.stringify({ k: v }).replaceAll('/', '\\/'))}`,
    wire: (v) => jsonEscaped(v.replaceAll('/', '\\/')),
  },
  {
    name: 'JSON three levels deep in a JSON body',
    value: VALUES.slashy,
    body: (v) =>
      JSON.stringify({ e: JSON.stringify({ inner: JSON.stringify({ key: v }).replaceAll('/', '\\/') }) }),
    wire: (v) => jsonEscaped(jsonEscaped(v.replaceAll('/', '\\/'))),
  },
  {
    name: 'a digits-only value in exponent form inside a string',
    value: '123456789012345678901',
    body: () => JSON.stringify({ n: '1.23456789012345678901e20' }),
    wire: () => '1.23456789012345678901e20',
  },
  {
    name: 'a partial echo',
    value: VALUES.slashy,
    body: (v) => `key ending in ${v.slice(-6)}`,
    wire: (v) => v.slice(-6),
  },
];

async function serve(bodies: string[]): Promise<TestServer> {
  const server = await startServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x');
    res.writeHead(Number(url.searchParams.get('status') ?? 200), {
      'content-type': url.searchParams.get('type') ?? 'text/plain',
    });
    res.end(bodies[Number(url.pathname.slice(1))] ?? '');
  });
  servers.push(server);
  return server;
}

/** Every way a body reaches the caller redacted: 2xx JSON or text, an error body in strict and in streaming. */
const MODES = [
  ['strict', '?type=application/json'],
  ['strict', '?type=text/plain'],
  ['strict', '?status=400&type=application/json'],
  ['streaming', '?status=500&type=text/plain'],
] as const;

async function fetchBody(
  server: TestServer,
  index: number,
  value: string,
  [limits, query]: (typeof MODES)[number],
): Promise<string> {
  const res = await safeFetch(`${server.origin}/${index}${query}`, undefined, {
    privateHosts: LOCAL,
    credentials: [header(server.origin, value)],
    limits,
  });
  return res.text();
}

describe('echo redaction contract', () => {
  for (const [kind, value] of Object.entries(VALUES)) {
    it(`redacts every required spelling of a ${kind} value`, async () => {
      const cases = [...TEXT, ...JSON_BODY];
      const server = await serve(cases.map((c) => c.body(value)));
      for (const [index, c] of cases.entries()) {
        for (const mode of MODES) {
          const label = `${c.name} ${mode.join('')}`;
          const out = await fetchBody(server, index, value, mode);
          expect(out, label).toContain(R);
          expect(out.toLowerCase(), label).not.toContain(c.wire(value).toLowerCase());
          expect(out.toLowerCase(), label).not.toContain(value.toLowerCase());
          if (JSON_BODY.includes(c)) expect(() => JSON.parse(out), label).not.toThrow();
        }
      }
    });
  }

  it('redacts a digits-only value in its number spellings and keeps the JSON valid', async () => {
    const server = await serve(NUMBERS.map((n) => `{"n":${n},"keep":7}`));
    for (const [index, n] of NUMBERS.entries()) {
      for (const mode of MODES) {
        const out = await fetchBody(server, index, DIGITS, mode);
        expect(JSON.parse(out), `${n} ${mode.join('')}`).toEqual({ n: R, keep: 7 });
      }
    }
  });

  it('redacts an error body over 64 kB read whole as a JSON body, and one cut there as text', async () => {
    const value = VALUES.quoted;
    // JSON inside a JSON string, and a number in another spelling: what only the JSON pass finds.
    const nested = (pad: number) =>
      JSON.stringify({ error: JSON.stringify({ key: value }), pad: 'a'.repeat(pad) });
    const number = (pad: number) => `{"n":1.2345678901e10,"pad":"${'a'.repeat(pad)}"}`;
    // Read whole: within 64 kB plus the slack read past it (16 bytes per byte of the value).
    const over = 64 * 1024 + 100;
    const server = await serve([nested(over), number(over), nested(200 * 1024)]);
    const fetchError = async (index: number, value: string) => {
      const res = await safeFetch(`${server.origin}/${index}?status=500&type=application/json`, undefined, {
        privateHosts: LOCAL,
        credentials: [header(server.origin, value)],
      });
      return res.text();
    };
    expect(nested(over).length).toBeLessThan(64 * 1024 + 16 * DIGITS.length);
    // Nothing echoed: still cut at 64 kB.
    expect(Buffer.byteLength(await fetchError(0, 'unrelated-secret-1'))).toBe(64 * 1024);
    expect(await fetchError(0, value)).not.toContain('live');
    expect(await fetchError(1, DIGITS)).not.toContain('1.2345678901e10');
    // Documented miss: a body cut at 64 kB is not JSON, so only the text spellings are looked for.
    expect(await fetchError(2, value)).toContain(jsonEscaped(jsonEscaped(value)));
  });

  it('lets the documented misses through', async () => {
    const server = await serve(MISSES.map((c) => c.body(c.value)));
    for (const [index, c] of MISSES.entries()) {
      const out = await fetchBody(server, index, c.value, MODES[1]);
      expect(out, c.name).toContain(c.wire(c.value));
    }
  });
});
