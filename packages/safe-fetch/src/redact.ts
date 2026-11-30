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
  /**
   * When a needle has a space (the only case where "+" read as a space can matter): the needles with every "+" as a
   * space, matched against spellings with every "+" as a space. One spelling then stands for both readings of "+":
   * decoding neither makes nor consumes a "+", except %2B, where the match only widens.
   */
  spaced: string[] | null;
  /**
   * The value as is, JSON-escaped and in the two common URL encodings, lowercased, longest first: replaced in place
   * for a readable partial redaction.
   */
  forms: string[];
  /** The length of the longest needle made of digits only; 0 when there is none. */
  digits: number;
  /**
   * Whether a value holds a double quote. Of the spellings the matcher decodes (escapes, percent encoding, base64),
   * all live inside a string token, and a value can leave a string token only through its closing quote, which no
   * decoding removes: so only such a value can be spelled across tokens in a decoded form. A value spanning tokens is
   * otherwise matched as the server wrote the structure; a number written another way there, or other whitespace
   * between the tokens, is not caught (nor was it before).
   */
  quoted: boolean;
}

function matcher(values: readonly string[]): Matcher {
  const needles = values.flatMap((v) => {
    const significant = /^\d+$/.test(v) ? v.replace(/^0+/, '') : '';
    return [v, ...base64Cores(v), ...(significant.length >= MIN_NUMERIC_NEEDLE ? [significant] : [])];
  });
  const forms = values.flatMap((v) => [
    v,
    JSON.stringify(v).slice(1, -1),
    encodeURIComponent(v),
    new URLSearchParams({ v }).toString().slice(2),
  ]);
  const lowered = [...new Set(needles.map((n) => n.toLowerCase()))].filter((n) => n.length > 0);
  // A loop, not Math.min(...): a spread of tens of thousands of needles overflows the call stack.
  let shortest = Number.POSITIVE_INFINITY;
  let longest = 0;
  let digits = 0;
  for (const n of lowered) {
    shortest = Math.min(shortest, n.length);
    longest = Math.max(longest, n.length);
    if (/^\d+$/.test(n)) digits = Math.max(digits, n.length);
  }
  return {
    needles: lowered,
    shortest,
    longest,
    spaced: lowered.some((n) => n.includes(' ')) ? lowered.map((n) => n.replace(/\+/g, ' ')) : null,
    forms: [...new Set(forms.map((f) => f.toLowerCase()))]
      .filter((f) => f.length > 0)
      // Longest first, so a shorter form never splits a longer one.
      .sort((a, b) => b.length - a.length),
    digits,
    quoted: values.some((v) => v.includes('"')),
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
/** Percent runs up to this many bytes are decoded by hand; longer ones, or any outside ASCII, through a Buffer. */
const SHORT_RUN = 64;

const isHex = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66);
/** The value of the hex digit at `at`, which `isHex` accepted. */
const hexValue = (s: string, at: number): number => {
  const c = s.charCodeAt(at);
  return c <= 0x39 ? c - 0x30 : (c | 0x20) - 0x57;
};

/**
 * The pieces of a decoded string, joined a few thousand at a time. The decoders are loops rather than a regular
 * expression with a callback, which keeps a record of every match alive until the end of the string: for a long
 * string full of escapes that was hundreds of MB. Here only the output is kept.
 */
class Pieces {
  readonly #chunks: string[] = [];
  #parts: string[] = [];

  push(piece: string): void {
    this.#parts.push(piece);
    if (this.#parts.length >= 8192) {
      this.#chunks.push(this.#parts.join(''));
      this.#parts = [];
    }
  }

  end(): string {
    this.#chunks.push(this.#parts.join(''));
    return this.#chunks.join('');
  }
}

/** Decodes every run of %XX, leaving malformed escapes as they are; invalid UTF-8 becomes U+FFFD. */
function percentDecode(s: string): string {
  let at = s.indexOf('%');
  const out = new Pieces();
  let last = 0;
  while (at !== -1) {
    let end = at;
    let ascii = true;
    while (s.charCodeAt(end) === 0x25 && isHex(s.charCodeAt(end + 1)) && isHex(s.charCodeAt(end + 2))) {
      // A first hex digit above 7 is a byte above 0x7f.
      if (s.charCodeAt(end + 1) > 0x37) ascii = false;
      end += 3;
    }
    if (end === at) {
      at = s.indexOf('%', at + 1);
      continue;
    }
    out.push(s.slice(last, at));
    if (ascii && end - at <= 3 * SHORT_RUN) {
      let run = '';
      for (let k = at; k < end; k += 3)
        run += String.fromCharCode(hexValue(s, k + 1) * 16 + hexValue(s, k + 2));
      out.push(run);
    } else {
      // Straight into one Buffer: no copy of the run without its "%" signs, which for a run of megabytes alone
      // needed more heap than the output.
      const bytes = Buffer.allocUnsafe((end - at) / 3);
      for (let k = at, b = 0; k < end; k += 3, b += 1)
        bytes[b] = hexValue(s, k + 1) * 16 + hexValue(s, k + 2);
      out.push(bytes.toString('utf8'));
    }
    last = end;
    at = s.indexOf('%', end);
  }
  if (last === 0) return s;
  out.push(s.slice(last));
  return out.end();
}

/** One pass over every JSON escape, so `\\"` is a backslash followed by a quote, not an escaped quote. */
function unescapeJson(s: string): string {
  let at = s.indexOf('\\');
  const out = new Pieces();
  let last = 0;
  while (at !== -1) {
    let decoded: string | undefined;
    let length = 2;
    if (s.charCodeAt(at + 1) === 0x75) {
      if ([2, 3, 4, 5].every((k) => isHex(s.charCodeAt(at + k)))) {
        decoded = String.fromCharCode(Number.parseInt(s.slice(at + 2, at + 6), 16));
        length = 6;
      }
    } else {
      const code = s.charAt(at + 1);
      decoded = Object.hasOwn(JSON_ESCAPES, code) ? JSON_ESCAPES[code] : undefined;
    }
    if (decoded === undefined) {
      at = s.indexOf('\\', at + 1);
      continue;
    }
    out.push(s.slice(last, at));
    out.push(decoded);
    last = at + length;
    at = s.indexOf('\\', last);
  }
  if (last === 0) return s;
  out.push(s.slice(last));
  return out.end();
}

/** The decoders, for tests that compare them with the regular expressions they replace. */
export const decoders = { percentDecode, unescapeJson };

/**
 * Whether a string carries a value in any spelling we decode, without case: as is and with JSON escapes undone level
 * by level (JSON carried in a JSON string is escaped twice), each level percent-decoded repeatedly (double encoding),
 * with and without "+" as a space. Each spelling is checked as soon as it is made, and only the ones that can differ
 * are made: most strings of a large body cost one lowercase and a few `includes`.
 *
 * Decoding replaces an escape of two or more characters with one character, whose lowercase is at most two (U+0130
 * is the only character that grows), so no decoding makes a lowercased spelling longer. Once a spelling is shorter
 * than the shortest needle, nothing decoded from it can hold one.
 */
function contains(m: Matcher, s: string, rounds = DECODE_ROUNDS): boolean {
  if (2 * s.length < m.shortest) return false;
  /** -1 when the spelling holds a needle, otherwise the length of its lowercase. */
  const needles = m.spaced ?? m.needles;
  const check = (spelling: string): number => {
    const lower = m.spaced ? spelling.toLowerCase().replace(/\+/g, ' ') : spelling.toLowerCase();
    return needles.some((n) => lower.includes(n)) ? -1 : lower.length;
  };
  const first = check(s);
  if (first < 0) return true;
  if (first < m.shortest || !/[%\\+]/.test(s)) return false;
  let level = s;
  let levelLength = first;
  for (let round = 0; ; round += 1) {
    let current = level;
    let length = levelLength;
    for (let i = 0; i < DECODE_ROUNDS && length >= m.shortest && PERCENT_ESCAPE.test(current); i += 1) {
      current = percentDecode(current);
      length = check(current);
      if (length < 0) return true;
    }
    if (round === rounds || !level.includes('\\')) return false;
    const next = unescapeJson(level);
    if (next === level) return false;
    level = next;
    levelLength = check(level);
    if (levelLength < 0) return true;
    if (levelLength < m.shortest) return false;
  }
}

/**
 * Whether a JSON number spells a value. Beside its source text, the number written two other ways: as JavaScript
 * prints it (a signed or decimal value, `-1.23456789e9` as `-1234567890`), and, when it is an integer, as its exact
 * digits past the 17 a double keeps (`1.2345678901e10` as `12345678901`). A number that is not an integer only
 * shares digits with a digits-only value and is left alone. Trailing zeros are put back only as many as the longest
 * digits-only needle could use, and none without such a needle, so a huge exponent costs nothing.
 */
function numberContains(m: Matcher, source: string, int: string, frac: string, exp: string): boolean {
  if (contains(m, source)) return true;
  const plain = frac === '' && exp === '';
  // An integer of up to 15 digits prints as it is written; a longer one may print rounded or as `1e+21`.
  if (plain && int.length <= 15) return false;
  if (contains(m, String(Number(source)))) return true;
  if (plain) return false;
  const digits = int + frac;
  // Loops, not /0+$/: that is retried from every zero of an inner run, quadratic in a long number.
  let first = 0;
  while (first < digits.length && digits.charCodeAt(first) === 0x30) first += 1;
  let end = digits.length;
  while (end > first && digits.charCodeAt(end - 1) === 0x30) end -= 1;
  if (first === end) return false;
  const significant = digits.slice(first, end);
  const point = int.length - first + (exp === '' ? 0 : Number(exp));
  if (point < significant.length) return false;
  return contains(m, significant + '0'.repeat(Math.min(point - significant.length, m.digits)));
}

/** A number as JavaScript prints it (or any other text), checked as a JSON number is. */
function printedNumberContains(m: Matcher, printed: string): boolean {
  const parts = /^-?(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(printed);
  return parts
    ? numberContains(m, printed, parts[1] ?? '', parts[2] ?? '', parts[3] ?? '')
    : contains(m, printed);
}

/** A JSON number; the groups are the integer digits, the fraction digits and the exponent. */
const JSON_NUMBER = /-?(0|[1-9]\d*)(?:\.(\d+))?(?:[eE]([+-]?\d+))?/y;
/** What the JSON scanner reads next: a value, an object key, or what follows a value (`,`, a closer, the end). */
const Expect = { Value: 0, Key: 1, Next: 2 } as const;

/**
 * JSON text with every key, string and number that carries a value rewritten in place and everything else byte for
 * byte; the same text when nothing does; null when the text is not JSON. A leading byte order mark is skipped and
 * kept, as `Response.json()` skips it. One pass with its own stack of one byte per open container: no parse tree, no
 * recursion, so neither size nor depth reaches the call stack.
 */
function redactJsonText(m: Matcher, text: string): string | null {
  const parts: string[] = [];
  let copied = 0;
  const replace = (start: number, end: number, by: string): void => {
    parts.push(text.slice(copied, start), by);
    copied = end;
  };
  /** The containers still open, 1 for an object and 0 for an array; grown by doubling. */
  let open = new Uint8Array(64);
  let depth = 0;
  const n = text.length;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;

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
    const raw = text.slice(start + 1, j);
    /**
     * The string written back: scrubbed, or replaced whole when its raw spelling still carries a value (a partial
     * replacement can leave another spelling that only decoding the written-back escapes shows).
     */
    const writeBack = (value: string): string => {
      const partial = replaceForms(m.forms, value);
      const written = JSON.stringify(partial);
      // The written-back raw text decodes into the partial text on its first level, so this one check also covers
      // the check `scrub` makes of the partial text.
      return partial === REDACTED || contains(m, written.slice(1, -1), DECODE_ROUNDS + 1)
        ? JSON.stringify(REDACTED)
        : written;
    };
    if (!escaped) {
      if (contains(m, raw)) replace(start, i, writeBack(raw));
      return true;
    }
    // The raw text undoes its JSON escapes into the value on its first level, so one check with one more round covers
    // both. Only the raw text shows a value the server wrote into the string without escaping it (one with a
    // backslash, say): then the whole string goes, so no stray backslash is left to break the JSON.
    if (contains(m, raw, DECODE_ROUNDS + 1)) {
      const value = JSON.parse(text.slice(start, i)) as string;
      replace(start, i, contains(m, value) ? writeBack(value) : JSON.stringify(REDACTED));
    }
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
      if (depth === 0) return i < n ? null : parts.length === 0 ? text : parts.join('') + text.slice(copied);
      const inObject = open[depth - 1] === 1;
      const c = text.charCodeAt(i);
      if (c === 0x2c) {
        i += 1;
        expect = inObject ? Expect.Key : Expect.Value;
      } else if (c === (inObject ? 0x7d : 0x5d)) {
        i += 1;
        depth -= 1;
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
        if (depth === open.length) {
          const grown = new Uint8Array(open.length * 2);
          grown.set(open);
          open = grown;
        }
        open[depth] = c === 0x7b ? 1 : 0;
        depth += 1;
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
 * Parsed JSON (or any value) with keys and strings scrubbed and numbers that spell a value replaced, as the JSON text
 * pass does. Walked with its own stack, so depth never reaches the call stack; a value that contains itself is refused
 * with a TypeError; the holes of a sparse array stay holes.
 */
function redactValue(m: Matcher, root: unknown): unknown {
  const leaf = (v: unknown): unknown => {
    if (typeof v === 'string') return scrub(m, v);
    if (typeof v === 'number' || typeof v === 'bigint')
      return printedNumberContains(m, String(v)) ? REDACTED : v;
    return v;
  };
  if (root === null || typeof root !== 'object') return leaf(root);
  interface Frame {
    node: object;
    /** Scrubbed keys of an object; null for an array. */
    keys: string[] | null;
    values: unknown[];
    out: unknown[];
    /** The index of the next value to walk; the one before it is the one being walked. */
    next: number;
  }
  const inProgress = new Set<object>();
  const enter = (node: object): Frame => {
    if (inProgress.has(node)) throw new TypeError('redactEchoJson: the value contains itself');
    inProgress.add(node);
    if (Array.isArray(node)) return { node, keys: null, values: node, out: new Array(node.length), next: 0 };
    const entries = Object.entries(node);
    return {
      node,
      keys: entries.map(([k]) => scrub(m, k)),
      values: entries.map(([, v]) => v),
      out: new Array(entries.length),
      next: 0,
    };
  };
  const stack = [enter(root)];
  for (;;) {
    const top = stack[stack.length - 1] as Frame;
    if (top.next < top.values.length) {
      const index = top.next;
      top.next += 1;
      if (top.keys === null && !(index in top.values)) continue;
      const v = top.values[index];
      if (v !== null && typeof v === 'object') stack.push(enter(v));
      else top.out[index] = leaf(v);
      continue;
    }
    inProgress.delete(top.node);
    stack.pop();
    const { keys, out } = top;
    // fromEntries, not assignment: a "__proto__" key stays an own property.
    const done = keys ? Object.fromEntries(keys.map((k, i) => [k, out[i]])) : out;
    const parent = stack[stack.length - 1];
    if (!parent) return done;
    parent.out[parent.next - 1] = done;
  }
}

/**
 * `s` with every plain spelling replaced, leftmost first and the longest one at a place, as one alternation of them
 * would; found with `indexOf` on a lowercase copy, so a long value cannot make the search backtrack. A string that
 * changes length when lowercased (U+0130) is replaced whole: its positions would not line up.
 */
function replaceForms(forms: readonly string[], s: string): string {
  const lower = s.toLowerCase();
  if (lower.length !== s.length) return REDACTED;
  const found = forms.map((f) => lower.indexOf(f));
  const parts: string[] = [];
  let pos = 0;
  for (;;) {
    let at = -1;
    let length = 0;
    for (let k = 0; k < forms.length; k += 1) {
      const form = forms[k] as string;
      let index = found[k] as number;
      if (index !== -1 && index < pos) {
        index = lower.indexOf(form, pos);
        found[k] = index;
      }
      if (index !== -1 && (at === -1 || index < at)) {
        at = index;
        length = form.length;
      }
    }
    if (at === -1) break;
    parts.push(s.slice(pos, at), REDACTED);
    pos = at + length;
  }
  return parts.length === 0 ? s : parts.join('') + s.slice(pos);
}

/**
 * Plain spellings are replaced in place so the rest stays readable; if any other spelling is still found (another
 * encoding, base64, escapes), the whole string is replaced. `holds` is true when the caller already knows that `s`
 * carries a value, which saves a pass over it.
 */
function scrub(m: Matcher, s: string, holds = false): string {
  if (!holds && !contains(m, s)) return s;
  const partial = replaceForms(m.forms, s);
  return partial === REDACTED || contains(m, partial) ? REDACTED : partial;
}

/**
 * The redaction for one set of sent values, built once and used for every string of one response (headers, status
 * text, body). Empty values are ignored; without any value nothing is changed.
 */
export interface EchoRedactor {
  /** Whether a string carries any spelling of a value. */
  contains(text: string): boolean;
  /** Plain-text redaction; `holds` is true when the text is already known to carry a value. */
  text(text: string, holds?: boolean): string;
  /** Parsed JSON: keys, strings, and numbers that spell a digits-only value. */
  json(value: unknown): unknown;
  /**
   * JSON text with only the keys, strings and numbers that carry a value rewritten; the same string when none does
   * (or no value was given); null when the text is not JSON.
   */
  jsonText(text: string): string | null;
  /**
   * Whether the output of `jsonText` still carries a value: one spelled partly by the JSON structure, across tokens,
   * with the contents of the tokens escaped or not. Only a value with a double quote can leave a string token in a
   * decoded spelling (see `Matcher.quoted`); any other value can span tokens only as written (`true`, `1234,5678`), so
   * its needles are looked for as they are, without case and with "+" read as a space. A value with a double quote
   * gets the full check, with every decoding, which costs a pass over the whole result.
   */
  leftOver(json: string): boolean;
}

const NO_VALUES: EchoRedactor = {
  contains: () => false,
  text: (t) => t,
  json: (v) => v,
  jsonText: (t) => t,
  leftOver: () => false,
};

export function echoRedactor(values: readonly string[]): EchoRedactor {
  const usable = values.filter((v) => v.length > 0);
  if (usable.length === 0) return NO_VALUES;
  const m = matcher(usable);
  return {
    contains: (t) => contains(m, t),
    text: (t, holds) => scrub(m, t, holds),
    json: (v) => redactValue(m, v),
    jsonText: (t) => redactJsonText(m, t),
    leftOver: (json) => {
      if (m.quoted) return contains(m, json);
      const lower = m.spaced ? json.toLowerCase().replace(/\+/g, ' ') : json.toLowerCase();
      return (m.spaced ?? m.needles).some((n) => lower.includes(n));
    },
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
