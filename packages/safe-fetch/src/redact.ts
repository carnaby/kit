/**
 * Redaction of echoed secrets. An API may reflect a credential it was sent (in an error message, a request dump,
 * a header); every spelling of the value we can reasonably predict is replaced before the response leaves this
 * package. Not caught: a partial echo (the last four characters, say) and any other transformation (hashing, hex,
 * splitting across fields).
 */

export const REDACTED = '[REDACTED]';
/** Significant digits shorter than this are too common to treat a number as an echo of a digits-only value. */
const MIN_NUMERIC_NEEDLE = 8;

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
  return {
    needles: [...new Set(needles.map((n) => n.toLowerCase()))].filter((n) => n.length > 0),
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

/** Decodes every run of %XX, leaving malformed escapes as they are; invalid UTF-8 becomes U+FFFD. */
function percentDecode(s: string): string {
  return s.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) =>
    Buffer.from((run.match(/%[0-9a-fA-F]{2}/g) ?? []).map((h) => Number.parseInt(h.slice(1), 16))).toString(
      'utf8',
    ),
  );
}

/**
 * The spellings a string may hide a value in, lowercased: as is, with JSON escapes undone, and percent-decoded
 * repeatedly (double encoding) with and without "+" as a space.
 */
function candidates(s: string): string[] {
  if (!/[%\\+]/.test(s)) return [s.toLowerCase()];
  const out = new Set([s]);
  // One pass over every JSON escape, so `\\"` is a backslash followed by a quote, not an escaped quote.
  const unescaped = s.replace(/\\(u[0-9a-fA-F]{4}|["\\/bfnrt])/g, (_, code: string) =>
    code.length === 5
      ? String.fromCharCode(Number.parseInt(code.slice(1), 16))
      : (JSON_ESCAPES[code] ?? code),
  );
  out.add(unescaped);
  for (const start of [unescaped, unescaped.replace(/\+/g, ' ')]) {
    let current = start;
    out.add(current);
    for (let i = 0; i < 4; i += 1) {
      const next = percentDecode(current);
      if (next === current) break;
      out.add(next);
      current = next;
    }
  }
  return [...out].map((c) => c.toLowerCase());
}

function contains(m: Matcher, s: string): boolean {
  return candidates(s).some((c) => m.needles.some((n) => c.includes(n)));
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
}

const NO_VALUES: EchoRedactor = { contains: () => false, text: (t) => t, json: (v) => v };

export function echoRedactor(values: readonly string[]): EchoRedactor {
  const usable = values.filter((v) => v.length > 0);
  if (usable.length === 0) return NO_VALUES;
  const m = matcher(usable);
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return scrub(m, v);
    if (typeof v === 'number' || typeof v === 'bigint') return contains(m, String(v)) ? REDACTED : v;
    if (Array.isArray(v)) return v.map(walk);
    if (v && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [scrub(m, k), walk(x)]));
    }
    return v;
  };
  return { contains: (t) => contains(m, t), text: (t) => scrub(m, t), json: walk };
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
