import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import { redactEcho, redactEchoJson } from '../src/index.ts';
import { decoders, echoRedactor, redactHeaders } from '../src/redact.ts';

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

describe('echo redaction', () => {
  it('catches the value in every spelling and keeps the rest', () => {
    const value = 'a+b/c=d%e-token';
    const forms = [
      value,
      value.toUpperCase(),
      encodeURIComponent(value),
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
    // A value with "%" goes whole (see below); one without is replaced in place.
    expect(redactEcho(`id=${value}&ok=1`, [value])).toBe(R);
    expect(redactEcho('id=tok+en/1=x&ok=1', ['tok+en/1=x'])).toBe(`id=${R}&ok=1`);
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

  it('redacts a value with a quote and a backslash in its JSON-escaped form, replacing the whole string', () => {
    const value = 'ab"cd\\ef-token-123';
    expect(redactEcho('{"x":"ab\\"cd\\\\ef-token-123"}', [value])).toBe(R);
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
    expect(redactEcho('x=%ff secret%2Dvalue-1', ['secret-value-1'])).toBe(`x=%ff ${R}`);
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

  it('decodes percent escapes of letters outside ASCII', () => {
    const value = 'value-\u00e9\u00e8\u00e0-42';
    // Every byte as %XX, so it is none of the forms replaced in place and only decoding finds it.
    const once = Buffer.from(value, 'utf8').toString('hex').replace(/../g, '%$&');
    expect(redactEcho(`x ${once} y`, [value])).toBe(`x ${R} y`);
  });

  it('replaces a value in place next to letters whose lowercase is longer', () => {
    // U+0130 lowercases to two characters; letters are compared one for one, so positions still line up.
    expect(redactEcho('\u0130\u0130 token-12345 tail', ['token-12345'])).toBe(`\u0130\u0130 ${R} tail`);
    // Sigma and final sigma are the same letter.
    expect(redactEcho('KEY \u03a3\u03a3-12345678', ['key \u03c3\u03c2-12345678'])).toBe(R);
  });

  it('finds a value that starts inside a partial match of itself or ends inside another value', () => {
    // The search falls back from "aa" to "a" when "a" comes instead of "b".
    expect(redactEcho('key aaab-123456 tail', ['aab-123456'])).toBe(`key a${R} tail`);
    // The second value ends while the text still follows the first one.
    expect(redactEcho('zzab-1234567 tail', ['zzab-1234567890', 'ab-1234567'])).toBe(`zz${R} tail`);
  });

  it('replaces an encoded echo that overlaps a plain one whole, not only the plain part', () => {
    const bs = String.fromCharCode(92);
    // The encoded echo ends with the "tok" the plain echo starts with.
    expect(redactEcho('tok_Secret/Key%3D99_tok_Secret/Key=99_tok', ['tok_Secret/Key=99_tok'])).toBe(R);
    // A shorter value that starts a longer one: replacing it alone would cut the longer one's encoded echo.
    const values = ['org_1234', 'org_1234_super/secret=key_9999'];
    expect(redactEcho('error: org_1234_super/secret%3Dkey_9999 end', values)).toBe(`error: ${R} end`);
    expect(redactEcho(`error: org_1234_super${bs}/secret${bs}u003dkey_9999 end`, values)).toBe(
      `error: ${R} end`,
    );
    const json = echoRedactor(values).jsonText(
      JSON.stringify({
        dump: JSON.stringify({ auth: 'org_1234_super/secret=key_9999' }).replaceAll('/', `${bs}/`),
      }),
    );
    expect(json).not.toContain('super');
    expect(JSON.parse(json ?? '')).toEqual({ dump: expect.stringContaining(R) });
  });

  it('replaces an echo found in each decoded spelling in place', () => {
    const bs = String.fromCharCode(92);
    // Percent-decoded, JSON-unescaped, and both: a URL with "/" raw in JSON that escapes "/".
    expect(redactEcho('k=sk%5Flive%2Fab x', ['sk_live/ab'])).toBe(`k=${R} x`);
    expect(redactEcho(`k="sk_live${bs}/ab" x`, ['sk_live/ab'])).toBe(`k="${R}" x`);
    expect(redactEcho(`k=sk_live${bs}/a%62 x`, ['sk_live/ab'])).toBe(`k=${R} x`);
  });

  it('replaces only the percent escapes of an echo, not the rest of their run', () => {
    expect(redactEcho('x=%41%42%43%44%45%46%47%48%49%4A y', ['BCDEFGHI'])).toBe(`x=%41${R}%4A y`);
    // A run with a letter outside ASCII is decoded as one piece of UTF-8, and replaced as one.
    expect(redactEcho('x=%C3%A9%42%43%44%45%46%47%48%49 y', ['BCDEFGHI'])).toBe(`x=${R} y`);
  });

  it('replaces the whole string when a value holds a backslash or a percent sign', () => {
    const bs = String.fromCharCode(92);
    const e9 = String.fromCharCode(0xe9);
    // An echo of such a value can take the start of an escape that the next echo begins with; a decoded spelling
    // can then stretch the first echo past that character, so where its span ends does not tell.
    const cases: [string[], string][] = [
      [['tok/12345678%', '25*secret-9999'], 'error tok/12345678%25%2Asecret-9999 end'],
      [
        [`tok-12345678${bs}`, `u005c-secret-9999${e9}`],
        `error tok-12345678${bs}u005c-secret-9999${bs}u00e9 end`,
      ],
      [['tok/12345678%2', '52*secret-9999'], 'error tok/12345678%252%2Asecret-9999 end'],
    ];
    for (const [values, text] of cases) {
      expect(redactEcho(text, values), text).toBe(R);
      expect(echoRedactor(values).jsonText(JSON.stringify({ error: text })), text).toBe(`{"error":"${R}"}`);
    }
  });

  it('replaces the whole string when an echo ends with a backslash', () => {
    const bs = String.fromCharCode(92);
    const u = (c: string) => `${bs}u${c.charCodeAt(0).toString(16).padStart(4, '0')}`;
    // The first value's last backslash starts the second value's first escape.
    const values = [`key"12345678${bs}`, `\u00e9secret-9999${bs}`];
    expect(redactEcho(`error key"12345678${bs}${u('\u00e9')}secret-9999${bs}${bs} end`, values)).toBe(R);
    // One value, as it is and then with every character escaped.
    const value = `tok-12345678${bs}`;
    expect(redactEcho(`error ${value}${[...value].map(u).join('')} end`, [value])).toBe(R);
  });

  it('keeps the larger end when echoes found in different spellings overlap', () => {
    const bs = String.fromCharCode(92);
    // The short value is in the text as it is, inside the long one's escaped spelling.
    const text = `e: xx${bs}u005forg_1234_super${bs}/secret=key_9999 end`;
    expect(redactEcho(text, ['_1234_super', 'xx_org_1234_super/secret=key_9999'])).toBe(`e: ${R} end`);
  });

  it('replaces runs of overlapping values as one', () => {
    expect(redactEcho('xab-cd tail', ['xab-cd', 'ab', '-c'])).toBe(`${R} tail`);
  });

  it('matches letters outside ASCII that fold into ASCII', () => {
    // The Kelvin sign is a capital K.
    expect(redactEcho(`${String.fromCharCode(0x212a)}EY-12345 tail`, ['key-12345'])).toBe(`${R} tail`);
  });

  it('catches a value JSON-escaped once in text, but not twice', () => {
    const value = 'nested/tok+en=1';
    const once = JSON.stringify({ k: value }).replace('/', '\\/').replace('+', '\\u002b');
    expect(redactEcho(`body ${once}`, [value])).toBe(`body {"k":"${R}"}`);
    // Outside the bound: documented in the README and in redact-contract.test.ts.
    const twice = `body ${JSON.stringify(once)}`;
    expect(redactEcho(twice, [value])).toBe(twice);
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
  /** JSON.parse as `Response.json()` uses it: a leading byte order mark is dropped first. */
  const parse = (text: string): unknown => JSON.parse(text.replace(/^\ufeff/, ''));
  const isJson = (text: string): boolean => {
    try {
      parse(text);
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
      '\u0130\u0000"\\',
    ];
    // biome-ignore format: a table of fragments reads better on a few lines
    const pieces = [
      '{', '}', '[', ']', ',', ':', ' ', '\n', '\t', '\r', '\u000b', '\u00a0', '"', '\\', '\\u00', '41', '\\x',
      'a', '0', '1', '-', '+', '.', 'e', 'E', 'true', 'false', 'null', 'tru', 'nul', '01', '1.', '.5', '-0', '1e',
      '"ok"', '"\u0001"', '"\\/"', `"${VALUE}"`, JSON.stringify(JSON.stringify(VALUE)), '\ufeff', '\ud800',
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
      expect(parse(out), text).toEqual(redactor.json(parse(text)));
      if (!redactor.contains(text)) expect(out, text).toBe(text);
    }
    expect(valid).toBeGreaterThan(3000);
  });

  it('redacts numbers in JSON text as the parsed walk does, for a digits-only value', () => {
    const next = random(1130);
    const pick = <T>(items: readonly T[]): T => items[Math.floor(next() * items.length)] as T;
    const value = '12345678900';
    // Spellings of the value, of numbers near it and of numbers that only share its digits; at most 17 significant
    // digits, so the parsed double the walk sees is exact.
    // biome-ignore format: a table of fragments reads better on a few lines
    const numbers = [
      '12345678900', '1.23456789e10', '1.234567890E+10', '123456789e2', '1234567890.0e1', '0.12345678900e11',
      '-12345678900', '12345678900.5', '1234567890000e-2', '1.23456789e9', '1.2345678901e10', '123456.789',
      '1.23456789e-5', '0', '-0.0', '1e400', '12345678', '9007199254740993',
    ];
    const redactor = echoRedactor([value]);
    for (let round = 0; round < 3000; round += 1) {
      const items = Array.from({ length: 1 + Math.floor(next() * 4) }, () =>
        next() < 0.3 ? `{"k":${pick(numbers)}}` : pick(numbers),
      );
      const text = `[${items.join(',')}]`;
      const out = redactor.jsonText(text);
      expect(out, text).not.toBeNull();
      expect(parse(out ?? ''), text).toEqual(redactor.json(parse(text)));
    }
  });

  it('agrees with JSON.parse on the edges of the grammar', () => {
    const redactor = echoRedactor([VALUE]);
    // biome-ignore format: a table of fragments reads better on a few lines
    const edges = [
      '', ' ', '\ufeff[]', '\ufeff', '\ufeff\ufeff[]', ' \ufeff[]', '[1,]', '[,1]', '[1,,2]', '{,}', '{"a":1,}', '{"a"}', '{"a":}', '{"a" 1}', '{1:2}',
      "{'a':1}", '[1 2]', '[]]', '{}}', '[', ']', '{', '"', '""""', '"a"b', 'truefalse', 'tru', 'nulls', 'True',
      '-', '--1', '+1', '-01', '01', '00', '1.', '.5', '1.e5', '1e', '1e+', '1E5', '-0.0e-0', '0x10', 'Infinity',
      'NaN', '1\u000b', '\u00a01', '"\\x"', '"\\u12"', '"\\u12G4"', '"\\U0041"', '"\u0000"', '"\u001f"', '"\u007f"',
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

  it('scans JSON after a byte order mark and keeps the mark', () => {
    expect(echoRedactor(['12345678901']).jsonText('\ufeff{"a":1.2345678901e10,"b":1}')).toBe(
      `\ufeff{"a":"${R}","b":1}`,
    );
  });

  it('checks a partly replaced string token again in its raw spelling', () => {
    // The plain echo at the end is replaced in place; the token written back still spells the value once its
    // percent escape is decoded, so the whole string goes.
    const bs = '\\';
    const value = `a${bs}nb-12345678`;
    const text = `["a${bs}n%62-12345678 and a${bs}${bs}nb-12345678",7]`;
    expect(echoRedactor([value]).jsonText(text)).toBe(`["${R}",7]`);
  });

  it('catches a value in JSON inside a string token', () => {
    const value = 'nested/tok+en=1';
    // "/" is escaped too, as PHP does, so neither level spells the value literally.
    const inner = JSON.stringify({ k: value }).replace('/', '\\/');
    expect(echoRedactor([value]).jsonText(`[${JSON.stringify(inner)},7]`)).toBe(
      `[${JSON.stringify(JSON.stringify({ k: R }))},7]`,
    );
  });

  it('catches a value with a backslash written into a JSON string unescaped and partly percent-encoded', () => {
    // The raw token percent-decoded is the value; the string it stands for (with a line feed) is not.
    expect(echoRedactor(['k\\nA-12345678']).jsonText('["k\\n%41-12345678",7]')).toBe(`["${R}",7]`);
  });

  it('writes a string token back whole when a spelling is left after the plain ones are replaced', () => {
    const value = 'nested/tok+en=1';
    const base64 = Buffer.from(value).toString('base64');
    const out = echoRedactor([value]).jsonText(JSON.stringify([`key ${value} and ${base64}`, 7]));
    expect(out).toBe(`["${R}",7]`);
    // A value the server wrote with "\/" unescaped: the string it stands for spells another text, so it goes whole.
    const bs = String.fromCharCode(92);
    expect(echoRedactor([`tok${bs}/12345678`]).jsonText(`["bad key tok${bs}/12345678",7]`)).toBe(
      `["${R}",7]`,
    );
  });

  it('catches a value with a backslash written into a JSON string unescaped, and keeps the JSON valid', () => {
    const value = 'tok\\n12345';
    expect(echoRedactor([value]).jsonText(`{"error":"bad key ${value}","keep":1}`)).toBe(
      `{"error":"${R}","keep":1}`,
    );
  });
});

describe('redaction of numbers', () => {
  const json = (value: string, text: string) => JSON.parse(echoRedactor([value]).jsonText(text) ?? 'null');

  it('catches a signed or decimal value echoed as a number in another spelling', () => {
    expect(json('-1234567890', '{"b":-1.234567890e9,"keep":1}')).toEqual({ b: R, keep: 1 });
    expect(json('1234567890.5', '{"c":12345678905e-1,"keep":1}')).toEqual({ c: R, keep: 1 });
    expect(redactEchoJson({ b: -1.23456789e9 }, ['-1234567890'])).toEqual({ b: R });
  });

  it('catches a digits-only value whose spelling moves the point or drops its trailing zeros', () => {
    expect(json('12345678900', '[1.23456789e10,1234567890.0e1,123456789e2,7]')).toEqual([R, R, R, 7]);
    expect(json('12345678901', '[1.2345678901e10,1234567890.1E+1,7]')).toEqual([R, R, 7]);
  });

  it('catches a digits-only value past the precision of a double in any spelling of the integer', () => {
    // A double keeps 17 digits: only the exact digits of the source can match these.
    const long = '12345678901234567890';
    const text = '[1.234567890123456789e19,12345678901234567890000e-3,0.0012345678901234567890e22,7]';
    expect(json(long, text)).toEqual([R, R, R, 7]);
    expect(json('1000000000000000000000', '[1e21,1E+21,10e20,7]')).toEqual([R, R, R, 7]);
    expect(json('100000000000000000000000', '[1e23,7]')).toEqual([R, 7]);
  });

  it('checks an integer of more than 15 digits as JavaScript prints it', () => {
    // 12345678901234567890 prints as 12345678901234567000, as the parsed walk sees it; 9007199254740993 (16 digits)
    // as 9007199254740992.
    expect(json('12345678901234567000', '[12345678901234567890,7]')).toEqual([R, 7]);
    expect(json('9007199254740992', '[9007199254740993,7]')).toEqual([R, 7]);
    expect(redactEchoJson([Number('12345678901234567890')], ['12345678901234567000'])).toEqual([R]);
  });

  it('checks a number in parsed JSON as the JSON text pass checks its spelling', () => {
    expect(redactEchoJson([1e21, 7], ['1000000000000000000000'])).toEqual([R, 7]);
    // A value spelled as JavaScript prints a long integer is caught in both.
    expect(redactEchoJson([1e21], ['1e+21'])).toEqual([R]);
    expect(json('1e+21', '[1000000000000000000000,7]')).toEqual([R, 7]);
  });

  it('keeps a number that only shares the digits of a value', () => {
    // Not the case for 1.2345678901e109: an integer whose digits hold the value, as text holding it is redacted.
    const text = '[1234567.8901,1.2345678901e5,1.2345678901e1,123456.78]';
    expect(json('12345678901', text)).toEqual(JSON.parse(text));
    expect(redactEchoJson([1234567.8901, 123456.78], ['12345678901'])).toEqual([1234567.8901, 123456.78]);
  });
});

describe('cost of echo redaction', () => {
  /** The fastest of three runs, in milliseconds: a slow runner or a GC pause in one run does not decide. */
  function fastest(run: () => void): number {
    let best = Number.POSITIVE_INFINITY;
    for (let i = 0; i < 3; i += 1) {
      const start = performance.now();
      run();
      best = Math.min(best, performance.now() - start);
    }
    return best;
  }

  it('redacts one echo in 5 MB of JSON in a fraction of a second', () => {
    // 0.1.0 took 0.7 to 1.5 s for each: a reviver, a rebuilt tree and a re-serialisation on the main thread. About
    // 0.1 s now; the bound only catches a return to that, with room for a slow runner.
    const value = '12345678901';
    const redactor = echoRedactor([value]);
    for (const unit of ['1234', '[]', '"a%2Fb_0123456"', '{"a":1}']) {
      const count = Math.floor((5 * 1024 * 1024) / (unit.length + 1));
      const text = `[${`${unit},`.repeat(count)}"${value}"]`;
      const expected = `[${`${unit},`.repeat(count)}"${R}"]`;
      expect(
        fastest(() => expect(redactor.jsonText(text) === expected).toBe(true)),
        unit,
      ).toBeLessThan(1500);
    }
  });

  it('costs no more for a repetitive value than for a random one of the same length', () => {
    // A substring search costs about body × value for a value like "ab" + "a" × 2046 against a run of "a": 2.3 s for
    // 1 MB, and 33 s with a tail that makes every decoding a new string. Compared with itself, not with a clock.
    const next = random(1201);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const randomValue = () => Array.from({ length: 2048 }, () => alphabet[Math.floor(next() * 64)]).join('');
    const shaped = echoRedactor(['b', 'c', 'd'].map((c) => `a${c}${'a'.repeat(2046)}`));
    const plain = echoRedactor([randomValue(), randomValue(), randomValue()]);
    const bodies = {
      plain: `{"items":[{"a":"${'a'.repeat(1_000_000)}"}]}`,
      forms: `{"items":[{"a":"${'a'.repeat(250_000)}\\\\\\\\+%2525252541"}]}`,
    };
    for (const [name, body] of Object.entries(bodies)) {
      const run = (redactor: typeof shaped) => () => {
        expect(redactor.jsonText(body)).toBe(body);
        expect(redactor.contains(`x${body}`)).toBe(false);
      };
      const [repetitive, baseline] = fastestPair(run(shaped), run(plain));
      expect(repetitive, name).toBeLessThan(3 * baseline + 30);
    }
  }, 120_000);

  it('reads a long number with zeros inside in linear time, echo or not', () => {
    // A quadratic strip of trailing zeros took seconds here and hours at 5 MB.
    const text = `{"price":1.${'0'.repeat(200_000)}1,"e":1${'0'.repeat(200_000)}1e5}`;
    const redactor = echoRedactor(['sk_live_12345678']);
    expect(fastest(() => expect(redactor.jsonText(text)).toBe(text))).toBeLessThan(500);
  });

  it('replaces a long value inside a long text in linear time', () => {
    // One alternation of long spellings backtracked at every position: 1.5 s for 1 MB.
    const value = `${'a'.repeat(4094)}+b`;
    const text = `${'a'.repeat(1_000_000)}${value} tail`;
    expect(
      fastest(() => expect(redactEcho(text, [value])).toBe(`${'a'.repeat(1_000_000)}${R} tail`)),
    ).toBeLessThan(300);
  });

  it('searches a string a bounded number of times, whatever its escapes', () => {
    // Every string decodes in each spelling. Decoded round after round, this shape took 3.8 s in 0.1.0 and 0.6 s in
    // 0.1.1; the bound leaves room for a slow runner.
    const unit = JSON.stringify('%2525252541+\\\\n');
    const text = `[${`${unit},`.repeat(Math.floor((2 * 1024 * 1024) / (unit.length + 1)))}0]`;
    const redactor = echoRedactor(['12345678901', 'sk live abcdefgh']);
    expect(fastest(() => expect(redactor.jsonText(text)).toBe(text))).toBeLessThan(2000);
    // The work itself, without a clock: characters read, by the scanner, the decoders and the searches. Six
    // searches of the token and its decodings at most, so well under ten reads per character.
    const read = vi.spyOn(String.prototype, 'charCodeAt');
    try {
      const one = `[${unit}]`;
      redactor.jsonText(one);
      expect(read.mock.calls.length).toBeLessThan(10 * one.length);
    } finally {
      read.mockRestore();
    }
  });

  it('keeps the stack of open containers small: 5 MB of "[" fit in a 32 MB heap', () => {
    // An array of booleans for the stack needed more than 32 MB of heap here.
    const source = pathToFileURL(fileURLToPath(new URL('../src/redact.ts', import.meta.url))).href;
    const script = `const { echoRedactor } = await import(${JSON.stringify(source)});
      const out = echoRedactor(['12345678901']).jsonText('['.repeat(5_000_000));
      console.log(out === null ? 'not json' : 'json');`;
    const child = spawnSync(
      process.execPath,
      ['--max-old-space-size=32', '--input-type=module', '--eval', script],
      { encoding: 'utf8', timeout: 60_000 },
    );
    expect(child.stderr.includes('heap out of memory'), child.stderr.slice(0, 300)).toBe(false);
    expect(child.stdout.trim()).toBe('not json');
  });

  it('decodes 5 MB of escapes in a 64 MB heap, JSON or not, for any value', () => {
    // A regex with a callback kept a record of every escape until the end of the string: hundreds of MB.
    const source = pathToFileURL(fileURLToPath(new URL('../src/redact.ts', import.meta.url))).href;
    const script = `const { echoRedactor } = await import(${JSON.stringify(source)});
      const bs = String.fromCharCode(92);
      const size = 5 * 1024 * 1024;
      const strings = (unit) => {
        const token = JSON.stringify(unit) + ',';
        return '[' + token.repeat(Math.floor(size / token.length)) + '0]';
      };
      const long = (unit) => JSON.stringify(unit.repeat(Math.floor(size / (JSON.stringify(unit).length - 2))));
      // Each body is built in its turn, so the heap holds one at a time and the limit measures the redaction.
      const shapes = {
        backslashes: () => strings(bs.repeat(16) + 'abcdefgh'),
        slashes: () => strings('a/b/c/d/e/f/g/h/'.replace(/\\//g, bs + '/')),
        long: () => long('%2525252541+' + bs + bs + 'n'),
        // One percent run of 5 MB, and dense short runs.
        run: () => long('%41'),
        percent: () => long('%41x'),
      };
      for (const [name, build] of Object.entries(shapes)) {
        const text = build();
        if (text.length < size * 0.95) throw new Error('short ' + name + ' ' + text.length);
        for (const value of ['user:pass/word', 'user_pass/word']) {
          const r = echoRedactor([value]);
          const json = r.jsonText(text);
          if (json === null || r.contains(json)) throw new Error(name + ' ' + value);
          if (r.contains('x' + text)) throw new Error('text ' + name);
        }
      }
      console.log('done');`;
    const child = spawnSync(
      process.execPath,
      ['--max-old-space-size=64', '--input-type=module', '--eval', script],
      { encoding: 'utf8', timeout: 120_000 },
    );
    expect(child.stderr.includes('heap out of memory'), child.stderr.slice(0, 300)).toBe(false);
    expect(child.stdout.trim(), child.stderr.slice(0, 300)).toBe('done');
  }, 130_000);

  it('decodes with loops exactly as the regular expressions did', () => {
    // The former decoders, kept here as the reference.
    const escapes: Record<string, string> = {
      '"': '"',
      '\\': '\\',
      '/': '/',
      b: '\b',
      f: '\f',
      n: '\n',
      r: '\r',
      t: '\t',
    };
    const unescapeRef = (s: string) =>
      s.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (_, code: string) =>
        code.length === 5 ? String.fromCharCode(Number.parseInt(code.slice(1), 16)) : (escapes[code] ?? code),
      );
    const percentRef = (s: string) =>
      s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => Buffer.from(run.replace(/%/g, ''), 'hex').toString('utf8'));
    let seed = 1130;
    const next = () => {
      seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
      return seed / 2147483648;
    };
    // biome-ignore format: a table of fragments reads better on a few lines
    const pieces = ['\\', '\\\\', '\\u', '\\u00', '\\u0041', '\\uD83D', '\\uDE00', '\\uzz12', '\\u004G', '\\u004g',
      '\\u004:', '\\n', '\\x', '"', '/', 'u', '%', '%4', '%41', '%2F', '%25', '%C4%8D', '%F0%9F%98%80', '%FF', '%c4',
      '%zz', '%80', '%9F', '%7F', '%8a', '%4G', '%4g', '%4:', '%4@', '%4`', 'a', 'B', '0', 'f', '+', ' ', '\u0130'];
    const fixed = ['%41'.repeat(64), '%41'.repeat(65), `${'%41'.repeat(64)}%C4%8D`, '%80', '%9F%41', 'x%7F'];
    for (let round = 0; round < 20_000; round += 1) {
      const length = round < 19_990 ? Math.floor(next() * 12) : 2000 + Math.floor(next() * 4000);
      const s =
        round < fixed.length
          ? (fixed[round] as string)
          : Array.from({ length }, () => pieces[Math.floor(next() * pieces.length)]).join('');
      expect(decoders.unescapeJson(s), s).toBe(unescapeRef(s));
      expect(decoders.percentDecode(s), s).toBe(percentRef(s));
    }
  });

  it('checks a number with a huge exponent without reading its zeros, whatever the values', () => {
    // 1e9999 written out was searched as 1 and as many zeros as the longest digits-only value: with a value of 4096
    // digits, every such number cost 4097 characters, 10 s for 5 MB of them.
    const long = `1${'2'.repeat(4094)}3`;
    const zeros = `1${'0'.repeat(4095)}`;
    for (const values of [[`${'a'.repeat(4094)}+b`], [long, '12345678901'], [zeros]]) {
      const redactor = echoRedactor(values);
      const read = vi.spyOn(String.prototype, 'charCodeAt');
      try {
        redactor.jsonText('[1e9999,1.5e9999,7]');
        expect(read.mock.calls.length, values[0]?.slice(0, 12)).toBeLessThan(500);
      } finally {
        read.mockRestore();
      }
    }
    // The answers stay those of the digits written out.
    expect(echoRedactor([zeros]).jsonText('[1e9999,1e4094,1e4095,2e4095,7]')).toBe(
      `["${R}",1e4094,"${R}",2e4095,7]`,
    );
    expect(echoRedactor(['12345678900']).jsonText('[1.23456789e10,1.23456789e9,1234567890.0e1]')).toBe(
      `["${R}",1.23456789e9,"${R}"]`,
    );
    expect(echoRedactor(['00000000']).jsonText('[1e8,1e7,100000000]')).toBe(`["${R}",1e7,"${R}"]`);
    // Inside the digits of a number a double cannot hold, and not where the digits only share a part of the value.
    expect(echoRedactor(['12345678901']).jsonText('[1.2345678901999999999e30,7]')).toBe(`["${R}",7]`);
    expect(echoRedactor(['1234500']).jsonText('[1.23456e7,1.2345e6]')).toBe(`[1.23456e7,"${R}"]`);
  });

  /** The fastest of three runs of each, interleaved, so a change of load hits both sides alike. */
  function fastestPair(a: () => void, b: () => void): [number, number] {
    let bestA = Number.POSITIVE_INFINITY;
    let bestB = Number.POSITIVE_INFINITY;
    for (let i = 0; i < 3; i += 1) {
      let start = performance.now();
      a();
      bestA = Math.min(bestA, performance.now() - start);
      start = performance.now();
      b();
      bestB = Math.min(bestB, performance.now() - start);
    }
    return [bestA, bestB];
  }

  it('searches and builds for many values that branch at one place as for random ones', () => {
    // A node's children in a list cost text × branching: 2,000 values "a" + their own letter + "bc" against a run of
    // "a" took 0.9 s for 200 kB, and 20,000 values each with their own first letter took 2 s to build.
    const next = random(1202);
    const ascii = (length: number) =>
      Array.from({ length }, () => String.fromCharCode(97 + Math.floor(next() * 26))).join('');
    const branching = Array.from({ length: 2000 }, (_, i) => `a${String.fromCharCode(0x4e00 + i)}bc`);
    const plain = Array.from({ length: 2000 }, () => ascii(4));
    const text = 'a'.repeat(200_000);
    const [wide, narrow] = fastestPair(
      () => expect(echoRedactor(branching).contains(text)).toBe(false),
      () => expect(echoRedactor(plain).contains(text)).toBe(false),
    );
    expect(wide).toBeLessThan(3 * narrow + 30);
    const firsts = Array.from({ length: 20_000 }, (_, i) => `${String.fromCharCode(0x4e00 + i)}${ascii(3)}`);
    const randoms = Array.from({ length: 20_000 }, () => ascii(4));
    const [own, shared] = fastestPair(
      () => echoRedactor(firsts),
      () => echoRedactor(randoms),
    );
    // Building is about 1.75 times as costly for these by nature; four times leaves room for a slow runner.
    expect(own).toBeLessThan(4 * shared + 30);
  }, 60_000);

  it('does not reuse the redaction for a different list of the same length', () => {
    expect(redactEcho('x alpha-secret-1 y', ['alpha-secret-1', 'beta-secret-22'])).toBe(`x ${R} y`);
    // A sparse array: its holes are not the old strings.
    expect(redactEcho('x alpha-secret-1 y', new Array(2))).toBe('x alpha-secret-1 y');
    // The same array changed in place.
    const values = ['alpha-secret-1'];
    expect(redactEcho('x alpha-secret-1 y', values)).toBe(`x ${R} y`);
    values[0] = 'gamma-secret-333';
    expect(redactEcho('x alpha-secret-1 y', values)).toBe('x alpha-secret-1 y');
  });

  it('decodes and places back a 5 MB text full of escapes with an echo in a 64 MB heap', () => {
    // Where every decoded character came from was recorded for every spelling, in arrays on the heap: 580 MB of RSS,
    // and a process with a heap of 192 MB died.
    const source = pathToFileURL(fileURLToPath(new URL('../src/redact.ts', import.meta.url))).href;
    const script = `const { echoRedactor } = await import(${JSON.stringify(source)});
      const bs = String.fromCharCode(92);
      const unit = bs + 'n%41';
      const text = unit.repeat(Math.floor((5 * 1024 * 1024) / unit.length)) + ' key sk_live_12345678 end';
      const out = echoRedactor(['sk_live_12345678']).text(text);
      if (!out.endsWith(' key [REDACTED] end') || out.length < text.length - 20) throw new Error('not placed');
      console.log('done');`;
    const child = spawnSync(
      process.execPath,
      ['--max-old-space-size=64', '--input-type=module', '--eval', script],
      { encoding: 'utf8', timeout: 120_000 },
    );
    expect(child.stderr.includes('heap out of memory'), child.stderr.slice(0, 300)).toBe(false);
    expect(child.stdout.trim(), child.stderr.slice(0, 300)).toBe('done');
  }, 130_000);

  it('costs the same for a value crafted against a fixed hash of the trie edges', () => {
    // 0.1.2's first automaton kept its edges in a linear-probing table hashed by (node, unit) with this function: a
    // value could put all its edges in one run of slots, and a text that missed at the run's start probed the whole
    // run for every character (2.3 s per MB for 4,096 units). The search must not depend on anything a value steers.
    const mix = (node: number, unit: number) => {
      let h = Math.imul(node ^ Math.imul(unit, 0x9e3779b1), 0x85ebca6b);
      h ^= h >>> 13;
      h = Math.imul(h, 0xc2b2ae35);
      return h ^ (h >>> 16);
    };
    const mask = 262_143; // The table size that 4,096 units of CJK and their base64 needed.
    const probe = 0x4e00;
    const start = mix(0, probe) & mask;
    let filled = 0;
    let crafted = '';
    for (let parent = 0; parent < 4096; parent += 1) {
      let chosen = 0x4e01 + ((parent * 7) % 20_000);
      for (let unit = 0x4e01; unit < 0x9fff; unit += 1) {
        if ((((mix(parent, unit) & mask) - start) & mask) <= filled) {
          chosen = unit;
          filled += 1;
          break;
        }
      }
      crafted += String.fromCharCode(chosen);
    }
    const next = random(1203);
    const plain = Array.from({ length: 4096 }, () =>
      String.fromCharCode(0x4e01 + Math.floor(next() * 20_000)),
    ).join('');
    const text = String.fromCharCode(probe).repeat(200_000);
    const [steered, baseline] = fastestPair(
      () => expect(echoRedactor([crafted]).contains(text)).toBe(false),
      () => expect(echoRedactor([plain]).contains(text)).toBe(false),
    );
    expect(steered).toBeLessThan(3 * baseline + 30);
  }, 60_000);

  it('builds the redaction for a list of values once while the list stays the same', () => {
    const values = Array.from({ length: 50 }, (_, i) => `sk_live_${i}_abcdefghijklmnop`);
    redactEcho('first line', values);
    const from = vi.spyOn(Buffer, 'from');
    try {
      // A new array with the same strings, as a caller that copies its set each time passes.
      expect(redactEcho('a line with sk_live_7_abcdefghijklmnop', [...values])).toBe(`a line with ${R}`);
      expect(from).not.toHaveBeenCalled();
    } finally {
      from.mockRestore();
    }
  });

  it('checks the zeros a digits-only value wants, the fewest of its spellings', () => {
    // Past the digits a double keeps, so only the digits before the zeros and the count of zeros can match.
    const head = '123456789012345678901';
    // Two values with the same digits before their zeros: a number with two zeros spells the first.
    const two = echoRedactor([`${head}00`, `${head}0000`]);
    expect(two.jsonText('[1.23456789012345678901e22,7]')).toBe(`["${R}",7]`);
    // A value with leading zeros: its significant digits are a spelling of their own.
    expect(echoRedactor([`00${head}000`]).jsonText('[1.23456789012345678901e23,7]')).toBe(`["${R}",7]`);
  });

  it('checks a number against many long digits-only values in time that does not grow with their number', () => {
    // Each number was compared with every value's digits: 200 values of 4,096 digits took 2.9 s for 5 MB.
    const values = (count: number) =>
      Array.from({ length: count }, (_, i) => `${'1'.repeat(4085)}2${10_000 + i}`);
    const one = echoRedactor(values(1));
    const many = echoRedactor(values(200));
    const text = `[${Array.from({ length: 200 }, () => `${'1'.repeat(4500)}e5000`).join(',')}]`;
    const [few, lots] = fastestPair(
      () => expect(one.jsonText(text)).toBe(text),
      () => expect(many.jsonText(text)).toBe(text),
    );
    expect(lots).toBeLessThan(3 * few + 30);
  }, 60_000);

  it('builds a redactor for tens of thousands of values', () => {
    const values = Array.from({ length: 60_000 }, (_, i) => `remembered-value-${i}`);
    expect(redactEcho('x remembered-value-59999 y', values)).toBe(`x ${R} y`);
  });

  it('keeps the holes of a sparse array', () => {
    // biome-ignore lint/suspicious/noSparseArray: the hole is what is tested
    const out = redactEchoJson([1, , 'hole-token-1'], ['hole-token-1']) as unknown[];
    expect(out).toHaveLength(3);
    expect(1 in out).toBe(false);
    expect(out[2]).toBe(R);
  });
});
