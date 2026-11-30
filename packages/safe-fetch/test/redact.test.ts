import { describe, expect, it } from 'vitest';
import { redactEcho, redactEchoJson } from '../src/index.ts';
import { echoRedactor, redactHeaders } from '../src/redact.ts';

const R = '[REDACTED]';
/** A value with characters that encoders treat differently: "/", "+", "=", a space and "~". */
const VALUE = 'Ab/c+D=e f~g_12345';

const pythonQuote = (s: string) =>
  // urllib.parse.quote: "/" stays raw, everything else outside unreserved is %XX.
  [...Buffer.from(s, 'utf8')]
    .map((b) => {
      const c = String.fromCharCode(b);
      return /[A-Za-z0-9_.~/-]/.test(c) ? c : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    })
    .join('');

describe('echo redaction', () => {
  it('catches the value in every spelling and keeps the rest', () => {
    const value = 'a+b/c=d%e-token';
    const forms = [
      value,
      value.toUpperCase(),
      encodeURIComponent(value),
      encodeURIComponent(encodeURIComponent(value)),
      new URLSearchParams({ v: value }).toString().slice(2),
      JSON.stringify(value).slice(1, -1).replace('/', '\\/'),
      Buffer.from(`u:${value}`).toString('base64'),
      Buffer.from(`xy${value}`).toString('base64url'),
    ];
    for (const form of forms) {
      const out = redactEcho(`before ${form} after`, [value]);
      expect(out, form).not.toContain(form);
      expect(out, form).toContain(R);
    }
    expect(redactEcho(`id=${value}&ok=1`, [value])).toBe(`id=${R}&ok=1`);
    expect(redactEcho('nothing here', [value])).toBe('nothing here');
    expect(redactEcho('anything', [''])).toBe('anything');
    expect(
      redactEchoJson({ n: 12345678, [value]: [encodeURIComponent(value)], keep: 1 }, ['0012345678', value]),
    ).toEqual({
      n: R,
      [R]: [R],
      keep: 1,
    });
  });

  it('redacts a value with a quote and a backslash in its JSON-escaped form', () => {
    const value = 'ab"cd\\ef-token-123';
    expect(redactEcho('{"x":"ab\\"cd\\\\ef-token-123"}', [value])).toBe(`{"x":"${R}"}`);
    expect(redactEcho('note: ab\\"CD\\\\ef-token-123 and \\u0061b\\"cd\\\\ef-token-123', [value])).toBe(R);
    expect(redactEcho('a \\\\"literal\\" b', [value])).toBe('a \\\\"literal\\" b');
  });

  it('catches the spellings an API may echo a value in', () => {
    const echoes: Record<string, string> = {
      raw: `token=${VALUE}`,
      upperHex: `q=${encodeURIComponent(VALUE)}`,
      lowerHex: `q=${encodeURIComponent(VALUE).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())}`,
      form: new URLSearchParams({ q: VALUE }).toString(),
      pythonQuote: `/echo?q=${pythonQuote(VALUE)}`,
      doubleEncoded: `next=${encodeURIComponent(`https://x.example/?q=${encodeURIComponent(VALUE)}`)}`,
      upperCase: `TOKEN=${VALUE.toUpperCase()}`,
      lowerCase: `token=${VALUE.toLowerCase()}`,
      base64: Buffer.from(VALUE).toString('base64'),
      base64url: Buffer.from(VALUE).toString('base64url'),
      basicAuth: `Basic ${Buffer.from(`user:${VALUE}`).toString('base64')}`,
      basicAuth2: `Basic ${Buffer.from(`us:${VALUE}`).toString('base64')}`,
      basicAuth3: `Basic ${Buffer.from(`u:${VALUE}`).toString('base64url')}`,
      jsonInString: JSON.stringify({ token: VALUE }).replace(/\//g, '\\/'),
      unicodeEscaped: `{"token":"${[...VALUE].map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')}"}`,
    };
    for (const [name, echo] of Object.entries(echoes)) {
      const out = redactEchoJson({ [echo]: echo }, [VALUE]) as Record<string, string>;
      const [key, value] = Object.entries(out)[0] as [string, string];
      for (const shown of [key, value]) {
        expect(shown, name).toContain(R);
        expect(shown.toLowerCase(), name).not.toContain(VALUE.toLowerCase());
        expect(shown, name).not.toContain(Buffer.from(VALUE).toString('base64').slice(0, 12));
      }
    }
  });

  it('catches numeric values, with or without leading zeros', () => {
    const out = redactEchoJson({ a: 12345678901234, b: '0012345678901234' }, ['0012345678901234']);
    expect(out).toEqual({ a: R, b: R });
    // A digits-only value whose significant part is short does not turn ordinary numbers into a redaction.
    expect(redactEchoJson({ n: 42 }, ['00000000000042'])).toEqual({ n: 42 });
  });

  it('keeps readable text around plain matches and leaves other data alone', () => {
    expect(redactEchoJson({ auth: `Bearer ${VALUE}` }, [VALUE])).toEqual({ auth: `Bearer ${R}` });
    expect(redactEchoJson({ auth: `Bearer ${VALUE.toUpperCase()}` }, [VALUE])).toEqual({
      auth: `Bearer ${R}`,
    });
    const data = {
      city: 'Bratislava',
      note: 'Ľudovít Štúr, 100% sure + more / less',
      when: '2026-10-26T12:00:00Z',
      n: 3.14,
      ok: true,
      none: null,
      list: ['a+b', 'c%2Fd', 'QWJjZGVm'],
    };
    expect(redactEchoJson(data, [VALUE])).toEqual(data);
  });

  it('redacts messages the same way', () => {
    expect(redactEcho(`failed for ${encodeURIComponent(VALUE).toLowerCase()}`, [VALUE])).not.toMatch(
      /ab%2fc/i,
    );
    expect(redactEcho(`plain ${VALUE} text`, [VALUE])).toBe(`plain ${R} text`);
  });

  it('treats percent-escapes that are invalid UTF-8 as U+FFFD instead of throwing', () => {
    expect(redactEcho('x=%ff%fe and %E0%A4 tail', ['secret-value-1'])).toBe('x=%ff%fe and %E0%A4 tail');
    expect(redactEcho('x=%ff secret%2Dvalue-1', ['secret-value-1'])).toBe(R);
  });

  it('redacts response headers, drops the listed ones and keeps each Set-Cookie separate', () => {
    const headers = new Headers({ 'x-echo': `token=${VALUE}`, 'content-type': 'text/plain' });
    headers.append('set-cookie', 'a=1');
    headers.append('set-cookie', `b=${encodeURIComponent(VALUE)}`);
    const out = redactHeaders(headers, echoRedactor([VALUE]), new Set(['content-type']));
    expect(out.get('x-echo')).toBe(`token=${R}`);
    expect(out.has('content-type')).toBe(false);
    expect(out.getSetCookie()).toEqual(['a=1', `b=${R}`]);
    expect(redactHeaders(headers, echoRedactor([])).get('x-echo')).toBe(`token=${VALUE}`);
    expect(redactHeaders(headers, echoRedactor([''])).get('content-type')).toBe('text/plain');
  });

  it('catches a value JSON-escaped more than once in text', () => {
    const value = 'nested/tok+en=1';
    const once = JSON.stringify({ k: value }).replace('/', '\\/');
    const thrice = JSON.stringify(JSON.stringify(once));
    expect(redactEcho(`body ${thrice}`, [value])).toBe(R);
    expect(redactEcho(`body ${JSON.stringify(once.replace('+', '\\u002b'))}`, [value])).toBe(R);
  });
});

describe('redactEchoJson on any value', () => {
  it('walks a value nested far deeper than the call stack reaches', () => {
    const depth = 100_000;
    let value: unknown = 'deep-token-123';
    for (let i = 0; i < depth; i += 1) value = i % 2 ? [value] : { k: value };
    let out = redactEchoJson(value, ['deep-token-123']);
    for (let i = depth - 1; i >= 0; i -= 1) out = i % 2 ? (out as unknown[])[0] : (out as { k: unknown }).k;
    expect(out).toBe(R);
  });

  it('keeps a "__proto__" key as an own property and redacts below it', () => {
    const out = redactEchoJson(JSON.parse('{"__proto__":{"x":"proto-token-1"},"y":1}'), ['proto-token-1']);
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(JSON.stringify(out)).toBe(`{"__proto__":{"x":"${R}"},"y":1}`);
  });

  it('refuses a value with a cycle and walks a shared one each time it appears', () => {
    const cyclic: Record<string, unknown> = { a: 'cycle-token-1' };
    cyclic.self = cyclic;
    expect(() => redactEchoJson(cyclic, ['cycle-token-1'])).toThrow(TypeError);
    const shared = { s: 'cycle-token-1' };
    expect(redactEchoJson({ x: shared, y: [shared] }, ['cycle-token-1'])).toEqual({
      x: { s: R },
      y: [{ s: R }],
    });
  });
});

describe('redaction of JSON text', () => {
  /** A seeded generator, so a failure repeats. */
  function random(seed: number): () => number {
    let a = seed;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  const isJson = (text: string): boolean => {
    try {
      JSON.parse(text);
      return true;
    } catch {
      return false;
    }
  };

  it('accepts exactly what JSON.parse accepts and redacts as the parsed walk does', () => {
    const next = random(20261130);
    const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;
    const spellings = [
      VALUE,
      `x ${VALUE} y`,
      encodeURIComponent(VALUE),
      JSON.stringify({ k: VALUE }),
      Buffer.from(`u:${VALUE}`).toString('base64'),
      'plain',
      '',
      'İ\u0000"\\',
    ];
    // biome-ignore format: a table of fragments reads better on a few lines
    const pieces = [
      '{', '}', '[', ']', ',', ':', ' ', '\n', '\t', '\r', '\u000b', ' ', '"', '\\', '\\u00', '41', '\\x',
      'a', '0', '1', '-', '+', '.', 'e', 'E', 'true', 'false', 'null', 'tru', 'nul', '01', '1.', '.5', '-0', '1e',
      '"ok"', '"\u0001"', '"\\/"', `"${VALUE}"`, JSON.stringify(JSON.stringify(VALUE)), '﻿', '\ud800',
    ];
    const value = (depth: number): unknown => {
      const kind = Math.floor(next() * (depth > 4 ? 4 : 7));
      if (kind === 0) return pick(spellings);
      if (kind === 1) return pick([0, -1, 1.5, 1e21, 1234567890123456, -0.000001]);
      if (kind === 2) return pick([true, false, null]);
      if (kind === 3) return pick(spellings).slice(0, Math.floor(next() * 8));
      if (kind === 4) return Array.from({ length: Math.floor(next() * 4) }, () => value(depth + 1));
      return Object.fromEntries(
        Array.from({ length: Math.floor(next() * 4) }, () => [pick(spellings), value(depth + 1)]),
      );
    };
    const redactor = echoRedactor([VALUE]);
    let valid = 0;
    for (let round = 0; round < 6000; round += 1) {
      const text =
        round % 2
          ? Array.from({ length: 1 + Math.floor(next() * 12) }, () => pick(pieces)).join('')
          : JSON.stringify(value(0), null, pick([0, 1, '\t']));
      const out = redactor.jsonText(text);
      expect(out !== null, text).toBe(isJson(text));
      if (out === null) continue;
      valid += 1;
      expect(JSON.parse(out), text).toEqual(redactor.json(JSON.parse(text)));
      if (!redactor.contains(text)) expect(out, text).toBe(text);
    }
    expect(valid).toBeGreaterThan(3000);
  });

  it('agrees with JSON.parse on the edges of the grammar', () => {
    const redactor = echoRedactor([VALUE]);
    // biome-ignore format: a table of fragments reads better on a few lines
    const edges = [
      '', ' ', '﻿[]', '[1,]', '[,1]', '[1,,2]', '{,}', '{"a":1,}', '{"a"}', '{"a":}', '{"a" 1}', '{1:2}',
      "{'a':1}", '[1 2]', '[]]', '{}}', '[', ']', '{', '"', '""""', '"a"b', 'truefalse', 'tru', 'nulls', 'True',
      '-', '--1', '+1', '-01', '01', '00', '1.', '.5', '1.e5', '1e', '1e+', '1E5', '-0.0e-0', '0x10', 'Infinity',
      'NaN', '1\u000b', ' 1', '"\\x"', '"\\u12"', '"\\u12G4"', '"\\U0041"', '"\u0000"', '"\u001f"', '"\u007f"',
      '"\ud800"', '"\\ud800"', '"\\', '"abc', '[1]x', ' [ 1 , { "a" : [ ] } ] \n', '{"__proto__":1}', '[[[]]]',
      `"${VALUE}"`, `{"${VALUE}":1}`, `[${JSON.stringify(VALUE)},]`,
    ];
    for (const text of edges) {
      expect(redactor.jsonText(text) !== null, JSON.stringify(text)).toBe(isJson(text));
    }
  });

  it('leaves text alone when no value was given', () => {
    expect(echoRedactor([]).jsonText('not json')).toBe('not json');
  });
});
