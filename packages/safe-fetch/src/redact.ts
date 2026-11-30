/**
 * Redaction of echoed secrets. An API may reflect a credential it was sent (in an error message, a request dump,
 * a header); every spelling of the value we can reasonably predict is replaced before the response leaves this
 * package. Not caught: a partial echo (the last four characters, say) and any other transformation (hashing, hex,
 * splitting across fields).
 */

export const REDACTED = '[REDACTED]';
/** Significant digits shorter than this are too common to treat a number as an echo of a digits-only value. */
const MIN_NUMERIC_NEEDLE = 8;
/** JSON escapes (JSON carried in a JSON string, and so on) and percent escapes are undone up to this many times. */
const DECODE_ROUNDS = 4;

/** Base64/base64url cores of a value at each byte alignment (finds `user:value` in Basic auth echoes). */
function base64Cores(value: string): string[] {
  const bytes = Buffer.from(value, 'utf8');
  return [0, 1, 2].flatMap((pad) => {
    const encoded = Buffer.concat([Buffer.alloc(pad), bytes]).toString('base64');
    const core = encoded.slice(Math.ceil((8 * pad) / 6), Math.floor((8 * (pad + bytes.length)) / 6));
    return [core, core.replace(/\+/g, '-').replace(/\//g, '_')];
  });
}

interface Matcher {
  /** Lowercased strings whose presence in a normalised candidate means an echo. */
  needles: string[];
  /** The length of the shortest and the longest needle. */
  shortest: number;
  longest: number;
  /** Whether a needle has a space, the only case where "+" read as a space can matter. */
  space: boolean;
  /**
   * The value as is, JSON-escaped and in the two common URL encodings, matched without case, for a readable
   * partial redaction.
   */
  spans: RegExp;
}

function matcher(values: readonly string[]): Matcher {
  const needles = values.flatMap((v) => {
    const significant = /^\d+$/.test(v) ? v.replace(/^0+/, '') : '';
    return [v, ...base64Cores(v), ...(significant.length >= MIN_NUMERIC_NEEDLE ? [significant] : [])];
  });
  const spans = values
    .flatMap((v) => [
      v,
      JSON.stringify(v).slice(1, -1),
      encodeURIComponent(v),
      new URLSearchParams({ v }).toString().slice(2),
    ])
    // Longest first, so a shorter form never splits a longer one.
    .sort((a, b) => b.length - a.length)
    .map((form) => form.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const lowered = [...new Set(needles.map((n) => n.toLowerCase()))].filter((n) => n.length > 0);
  return {
    needles: lowered,
    shortest: Math.min(...lowered.map((n) => n.length)),
    longest: Math.max(...lowered.map((n) => n.length)),
    space: lowered.some((n) => n.includes(' ')),
    spans: new RegExp(spans.join('|'), 'gi'),
  };
}

const JSON_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
};

const PERCENT_ESCAPE = /%[0-9a-fA-F]{2}/;

/** Decodes every run of %XX, leaving malformed escapes as they are; invalid UTF-8 becomes U+FFFD. */
function percentDecode(s: string): string {
  return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) =>
    Buffer.from(run.replace(/%/g, ''), 'hex').toString('utf8'),
  );
}

/** One pass over every JSON escape, so `\\"` is a backslash followed by a quote, not an escaped quote. */
function unescapeJson(s: string): string {
  return s.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (_, code: string) =>
    code.length === 5
      ? String.fromCharCode(Number.parseInt(code.slice(1), 16))
      : (JSON_ESCAPES[code] ?? code),
  );
}

/**
 * Whether a string carries a value in any spelling we decode, without case: as is and with JSON escapes undone level
 * by level (JSON carried in a JSON string is escaped twice), each level percent-decoded repeatedly (double encoding),
 * with and without "+" as a space. Each spelling is checked as soon as it is made, and only the ones that can differ
 * are made: most strings of a large body cost one lowercase and a few `includes`.
 */
function contains(m: Matcher, s: string): boolean {
  // Decoding never lengthens a string and lowercasing at most doubles it (U+0130 is the only character that grows),
  // so a string under half the shortest needle cannot hold one.
  if (2 * s.length < m.shortest) return false;
  const holds = (spelling: string): boolean => {
    const lower = spelling.toLowerCase();
    return m.needles.some((n) => lower.includes(n));
  };
  if (holds(s)) return true;
  if (!/[%\\+]/.test(s)) return false;
  let level = s;
  for (let round = 0; ; round += 1) {
    // "+" as a space matters only to a needle with a space; elsewhere the two spellings match alike.
    const starts = m.space && level.includes('+') ? [level, level.replace(/\+/g, ' ')] : [level];
    for (const start of starts) {
      let current = start;
      if (current !== s && holds(current)) return true;
      for (let i = 0; i < DECODE_ROUNDS && PERCENT_ESCAPE.test(current); i += 1) {
        current = percentDecode(current);
        if (holds(current)) return true;
      }
    }
    if (round === DECODE_ROUNDS || !level.includes('\\')) return false;
    const next = unescapeJson(level);
    if (next === level) return false;
    level = next;
  }
}

/**
 * Whether a JSON number spells a value: its source text, or the digits of the number it stands for (any exponent
 * applied, leading and trailing zeros dropped), so `1.2345678901e10` is caught as `12345678901`. Trailing zeros
 * are put back only as many as a needle could use.
 */
function numberContains(m: Matcher, source: string, int: string, frac: string, exp: string): boolean {
  if (contains(m, source)) return true;
  if (frac === '' && exp === '') return false;
  const digits = int + frac;
  const lead = digits.length - digits.replace(/^0+/, '').length;
  const significant = digits.slice(lead).replace(/0+$/, '');
  if (significant === '') return false;
  const point = int.length - lead + (exp === '' ? 0 : Number(exp));
  const zeros = Math.min(Math.max(point - significant.length, 0), m.longest);
  return contains(m, significant + '0'.repeat(zeros));
}

/** A JSON number; the groups are the integer digits, the fraction digits and the exponent. */
const JSON_NUMBER = /-?(0|[1-9]\d*)(?:\.(\d+))?(?:[eE]([+-]?\d+))?/y;
/** What the JSON scanner reads next: a value, an object key, or what follows a value (`,`, a closer, the end). */
const Expect = { Value: 0, Key: 1, Next: 2 } as const;

/**
 * JSON text with every key, string and number that carries a value rewritten in place and everything else byte for
 * byte; the same text when nothing does; null when the text is not JSON. One pass with its own stack: no parse
 * tree, no recursion, so neither size nor depth reaches the call stack.
 */
function redactJsonText(m: Matcher, text: string): string | null {
  const parts: string[] = [];
  let copied = 0;
  const replace = (start: number, end: number, by: string): void => {
    parts.push(text.slice(copied, start), by);
    copied = end;
  };
  /** The containers still open: true for an object, false for an array. */
  const open: boolean[] = [];
  const n = text.length;
  let i = 0;

  /** Reads the string at `i` and redacts it; false when it is not a valid JSON string. */
  const string = (): boolean => {
    const start = i;
    let escaped = false;
    let j = i + 1;
    for (;;) {
      if (j >= n) return false;
      const c = text.charCodeAt(j);
      if (c === 0x22) break;
      if (c < 0x20) return false;
      if (c === 0x5c) {
        const e = text.charCodeAt(j + 1);
        if (e === 0x75) {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(j + 2, j + 6))) return false;
          j += 6;
        } else if (
          e === 0x22 ||
          e === 0x5c ||
          e === 0x2f ||
          e === 0x62 ||
          e === 0x66 ||
          e === 0x6e ||
          e === 0x72 ||
          e === 0x74
        ) {
          j += 2;
        } else {
          return false;
        }
        escaped = true;
      } else {
        j += 1;
      }
    }
    i = j + 1;
    const value = escaped ? (JSON.parse(text.slice(start, i)) as string) : text.slice(start + 1, j);
    if (contains(m, value)) replace(start, i, JSON.stringify(scrub(m, value)));
    return true;
  };

  const skipSpace = (): void => {
    for (; i < n; i += 1) {
      const c = text.charCodeAt(i);
      if (c !== 0x20 && c !== 0x0a && c !== 0x0d && c !== 0x09) return;
    }
  };

  let expect: (typeof Expect)[keyof typeof Expect] = Expect.Value;
  for (;;) {
    skipSpace();
    if (expect === Expect.Key) {
      if (text.charCodeAt(i) !== 0x22 || !string()) return null;
      skipSpace();
      if (text.charCodeAt(i) !== 0x3a) return null;
      i += 1;
      expect = Expect.Value;
      continue;
    }
    if (expect === Expect.Next) {
      if (open.length === 0)
        return i < n ? null : parts.length === 0 ? text : parts.join('') + text.slice(copied);
      const inObject = open[open.length - 1];
      const c = text.charCodeAt(i);
      if (c === 0x2c) {
        i += 1;
        expect = inObject ? Expect.Key : Expect.Value;
      } else if (c === (inObject ? 0x7d : 0x5d)) {
        i += 1;
        open.pop();
      } else {
        return null;
      }
      continue;
    }
    const c = text.charCodeAt(i);
    if (c === 0x7b || c === 0x5b) {
      i += 1;
      skipSpace();
      if (text.charCodeAt(i) === (c === 0x7b ? 0x7d : 0x5d)) {
        i += 1;
        expect = Expect.Next;
      } else {
        open.push(c === 0x7b);
        expect = c === 0x7b ? Expect.Key : Expect.Value;
      }
      continue;
    }
    expect = Expect.Next;
    if (c === 0x22) {
      if (!string()) return null;
      continue;
    }
    const literal = c === 0x74 ? 'true' : c === 0x66 ? 'false' : c === 0x6e ? 'null' : '';
    if (literal !== '') {
      if (!text.startsWith(literal, i)) return null;
      i += literal.length;
      continue;
    }
    JSON_NUMBER.lastIndex = i;
    const number = JSON_NUMBER.exec(text);
    if (!number) return null;
    const start = i;
    i += number[0].length;
    if (numberContains(m, number[0], number[1] ?? '', number[2] ?? '', number[3] ?? '')) {
      replace(start, i, JSON.stringify(REDACTED));
    }
  }
}

/**
 * Parsed JSON (or any value) with keys and strings scrubbed and numbers that spell a value replaced. Walked with
 * its own stack, so depth never reaches the call stack; a value that contains itself is refused with a TypeError.
 */
function redactValue(m: Matcher, root: unknown): unknown {
  const leaf = (v: unknown): unknown => {
    if (typeof v === 'string') return scrub(m, v);
    if (typeof v === 'number' || typeof v === 'bigint') return contains(m, String(v)) ? REDACTED : v;
    return v;
  };
  if (root === null || typeof root !== 'object') return leaf(root);
  interface Frame {
    node: object;
    /** Scrubbed keys of an object; null for an array. */
    keys: string[] | null;
    values: unknown[];
    out: unknown[];
  }
  const inProgress = new Set<object>();
  const enter = (node: object): Frame => {
    if (inProgress.has(node)) throw new TypeError('redactEchoJson: the value contains itself');
    inProgress.add(node);
    if (Array.isArray(node)) return { node, keys: null, values: [...node], out: [] };
    const entries = Object.entries(node);
    return { node, keys: entries.map(([k]) => scrub(m, k)), values: entries.map(([, v]) => v), out: [] };
  };
  const stack = [enter(root)];
  for (;;) {
    const top = stack[stack.length - 1] as Frame;
    if (top.out.length < top.values.length) {
      const v = top.values[top.out.length];
      if (v !== null && typeof v === 'object') stack.push(enter(v));
      else top.out.push(leaf(v));
      continue;
    }
    inProgress.delete(top.node);
    stack.pop();
    const { keys, out } = top;
    // fromEntries, not assignment: a "__proto__" key stays an own property.
    const done = keys ? Object.fromEntries(keys.map((k, i) => [k, out[i]])) : out;
    const parent = stack[stack.length - 1];
    if (!parent) return done;
    parent.out.push(done);
  }
}

/**
 * Plain spellings are replaced in place so the rest stays readable; if any other spelling is still found (another
 * encoding, base64, escapes), the whole string is replaced.
 */
function scrub(m: Matcher, s: string): string {
  if (!contains(m, s)) return s;
  const partial = s.replace(m.spans, REDACTED);
  return contains(m, partial) ? REDACTED : partial;
}

/**
 * The redaction for one set of sent values, built once and used for every string of one response (headers, status
 * text, body). Empty values are ignored; without any value nothing is changed.
 */
export interface EchoRedactor {
  /** Whether a string carries any spelling of a value. */
  contains(text: string): boolean;
  text(text: string): string;
  /** Parsed JSON: keys, strings, and numbers that spell a digits-only value. */
  json(value: unknown): unknown;
  /**
   * JSON text with only the keys, strings and numbers that carry a value rewritten; the same string when none does
   * (or no value was given); null when the text is not JSON.
   */
  jsonText(text: string): string | null;
}

const NO_VALUES: EchoRedactor = { contains: () => false, text: (t) => t, json: (v) => v, jsonText: (t) => t };

export function echoRedactor(values: readonly string[]): EchoRedactor {
  const usable = values.filter((v) => v.length > 0);
  if (usable.length === 0) return NO_VALUES;
  const m = matcher(usable);
  return {
    contains: (t) => contains(m, t),
    text: (t) => scrub(m, t),
    json: (v) => redactValue(m, v),
    jsonText: (t) => redactJsonText(m, t),
  };
}

/** An echoed value is replaced literally, URL-encoded, JSON-escaped and as base64; empty values are ignored. */
export function redactEcho(text: string, values: readonly string[]): string {
  return echoRedactor(values).text(text);
}

/** Replaces echoed values in parsed JSON: keys, strings, and numbers that spell a digits-only value. */
export function redactEchoJson(value: unknown, values: readonly string[]): unknown {
  return echoRedactor(values).json(value);
}

/**
 * Response headers with echoed values replaced and the `dropped` ones left out; every header stays a separate entry
 * (each Set-Cookie too).
 */
export function redactHeaders(
  headers: Headers,
  redactor: EchoRedactor,
  dropped: ReadonlySet<string> = new Set(),
): Headers {
  const out = new Headers();
  headers.forEach((value, name) => {
    // append, not set: each Set-Cookie arrives separately and must stay separate.
    if (!dropped.has(name)) out.append(name, redactor.text(value));
  });
  return out;
}
