/**
 * Redaction of echoed secrets: a defence in depth for an upstream that reflects a credential it was sent (in an error
 * message, a request dump, a header), not a guarantee. The spellings are bounded on purpose: the value as it is, in
 * any case; URL-encoded once ("+" read as a space); JSON-escaped once; both, URL-encoded inside JSON-escaped text; as
 * base64 or base64url; and for a digits-only value, its number spellings. A JSON string token gets one JSON level
 * more (JSON inside a JSON string). Not caught: deeper or repeated encodings, a partial echo and any other
 * transformation. Every search is one pass of one automaton over all needles, so the cost is linear in the text and
 * does not depend on what the values look like.
 */

export const REDACTED = '[REDACTED]';
/** Significant digits shorter than this are too common to treat a number as an echo of a digits-only value. */
const MIN_NUMERIC_NEEDLE = 8;

let foldTable: Uint16Array | undefined;

/**
 * Each UTF-16 code unit mapped to the one it is compared as: its lowercase (through its uppercase, so "ς" and "σ"
 * meet), itself when the case mapping is not one unit (U+0130), and "+" as a space. One unit for one unit, so
 * positions in the text and in what is matched stay the same. Built once, on first use (about 5 ms).
 */
function fold(): Uint16Array {
  if (foldTable) return foldTable;
  const table = new Uint16Array(0x10000);
  for (let unit = 0; unit < 0x10000; unit += 1) {
    const c = String.fromCharCode(unit);
    const upper = c.toUpperCase();
    const lower = (upper.length === 1 ? upper : c).toLowerCase();
    const plain = c.toLowerCase();
    table[unit] = lower.length === 1 ? lower.charCodeAt(0) : plain.length === 1 ? plain.charCodeAt(0) : unit;
  }
  table[0x2b] = 0x20;
  foldTable = table;
  return table;
}

/** A growable Int32Array. */
class Ints {
  data = new Int32Array(64);
  push(at: number, value: number): void {
    if (at >= this.data.length) {
      const grown = new Int32Array(this.data.length * 2);
      grown.set(this.data);
      this.data = grown;
    }
    this.data[at] = value;
  }
}

/**
 * Aho–Corasick over a set of needles, compared after `fold`. A search is one pass over the text whatever the needles
 * look like: a substring search per needle costs about text × needle for a repetitive needle ("ab" + "a" × 2046
 * against a run of "a"). The trie is kept in typed arrays (children as sibling lists), so tens of thousands of needles
 * cost memory in proportion to their length and nothing per node beyond that.
 */
class Automaton {
  /** The class of each folded unit that some needle has, from 1; 0 for any other. */
  readonly #ascii = new Uint16Array(128);
  readonly #wide = new Map<number, number>();
  /** The class of each ASCII unit as it is, before folding: most text is ASCII, and this skips a lookup. */
  readonly #byAscii = new Uint16Array(128);
  /** The child of the root for each class; 0 when there is none (the root is node 0, never a child). */
  readonly #rootChild: Int32Array;
  readonly #firstChild: Int32Array;
  readonly #nextSibling: Int32Array;
  readonly #key: Int32Array;
  readonly #fail: Int32Array;
  /** The length of the longest needle that ends at this node (as a suffix of its path); 0 for none. */
  readonly #out: Int32Array;
  /** The length of the shortest needle. */
  readonly shortest: number;

  constructor(needles: readonly string[]) {
    const f = fold();
    let classes = 0;
    const classOf = (unit: number): number => {
      const folded = f[unit] as number;
      if (folded < 128) {
        if (this.#ascii[folded] === 0) this.#ascii[folded] = ++classes;
        return this.#ascii[folded] as number;
      }
      let c = this.#wide.get(folded);
      if (c === undefined) {
        c = ++classes;
        this.#wide.set(folded, c);
      }
      return c;
    };
    const firstChild = new Ints();
    const nextSibling = new Ints();
    const key = new Ints();
    const ends = new Ints();
    let nodes = 1;
    firstChild.push(0, 0);
    nextSibling.push(0, 0);
    key.push(0, 0);
    ends.push(0, 0);
    let shortest = Number.POSITIVE_INFINITY;
    for (const needle of needles) {
      if (needle.length === 0) continue;
      shortest = Math.min(shortest, needle.length);
      let node = 0;
      for (let i = 0; i < needle.length; i += 1) {
        const c = classOf(needle.charCodeAt(i));
        let child = firstChild.data[node] as number;
        while (child !== 0 && key.data[child] !== c) child = nextSibling.data[child] as number;
        if (child === 0) {
          child = nodes;
          nodes += 1;
          key.push(child, c);
          firstChild.push(child, 0);
          nextSibling.push(child, firstChild.data[node] as number);
          ends.push(child, 0);
          firstChild.data[node] = child;
        }
        node = child;
      }
      ends.data[node] = needle.length;
    }
    this.shortest = shortest;
    for (let unit = 0; unit < 128; unit += 1) this.#byAscii[unit] = this.#ascii[f[unit] as number] as number;
    this.#firstChild = firstChild.data;
    this.#nextSibling = nextSibling.data;
    this.#key = key.data;
    this.#rootChild = new Int32Array(classes + 1);
    for (let child = this.#firstChild[0] as number; child !== 0; child = this.#nextSibling[child] as number) {
      this.#rootChild[this.#key[child] as number] = child;
    }
    // Failure links and outputs, breadth first: a node's failure link is shallower, so it is done before the node.
    this.#fail = new Int32Array(nodes);
    this.#out = new Int32Array(nodes);
    const queue = new Int32Array(nodes);
    let head = 0;
    let tail = 0;
    for (let child = this.#firstChild[0] as number; child !== 0; child = this.#nextSibling[child] as number) {
      this.#out[child] = ends.data[child] as number;
      queue[tail++] = child;
    }
    while (head < tail) {
      const node = queue[head++] as number;
      for (
        let child = this.#firstChild[node] as number;
        child !== 0;
        child = this.#nextSibling[child] as number
      ) {
        const target = this.#step(this.#fail[node] as number, this.#key[child] as number);
        this.#fail[child] = target;
        this.#out[child] = (ends.data[child] as number) || (this.#out[target] as number);
        queue[tail++] = child;
      }
    }
  }

  /** The node after reading class `c` at `node`, following failure links; the root when no needle goes on. */
  #step(node: number, c: number): number {
    let at = node;
    for (;;) {
      if (at === 0) return this.#rootChild[c] as number;
      let child = this.#firstChild[at] as number;
      while (child !== 0 && this.#key[child] !== c) child = this.#nextSibling[child] as number;
      if (child !== 0) return child;
      at = this.#fail[at] as number;
    }
  }

  #classOf(unit: number): number {
    if (unit < 128) return this.#byAscii[unit] as number;
    const folded = (foldTable as Uint16Array)[unit] as number;
    return folded < 128 ? (this.#ascii[folded] as number) : (this.#wide.get(folded) ?? 0);
  }

  /** Whether `s` holds any needle. */
  find(s: string): boolean {
    if (s.length < this.shortest) return false;
    let node = 0;
    for (let i = 0; i < s.length; i += 1) {
      const c = this.#classOf(s.charCodeAt(i));
      node = c === 0 ? 0 : this.#step(node, c);
      if (this.#out[node] !== 0) return true;
    }
    return false;
  }

  /**
   * Where needles are in `s`: start and end of each run of overlapping matches, in order, as one flat list. Each
   * position reports the longest needle ending there, and every shorter one ending there lies inside it.
   */
  spans(s: string): number[] {
    const spans: number[] = [];
    if (s.length < this.shortest) return spans;
    let node = 0;
    for (let i = 0; i < s.length; i += 1) {
      const c = this.#classOf(s.charCodeAt(i));
      node = c === 0 ? 0 : this.#step(node, c);
      const length = this.#out[node] as number;
      if (length === 0) continue;
      let start = i + 1 - length;
      // Runs end in order; a long needle can reach back over several runs, which merge into it.
      while (spans.length > 0 && (spans[spans.length - 1] as number) > start) {
        start = Math.min(start, spans[spans.length - 2] as number);
        spans.length -= 2;
      }
      spans.push(start, i + 1);
    }
    return spans;
  }
}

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
  /** The value, its base64 cores and, for a digits-only value, its significant digits: found in a decoded spelling. */
  needles: Automaton;
  /** The length of the shortest needle. */
  shortest: number;
  /**
   * The value as is, JSON-escaped and in the two common URL encodings: replaced in place for a readable partial
   * redaction. Built on the first echo.
   */
  forms(): Automaton;
  /** Each needle made of digits only, as its digits before its trailing zeros and the number of those zeros. */
  digits: { head: string; zeros: number }[];
}

function matcher(values: readonly string[]): Matcher {
  const needles: string[] = [];
  const digits: Matcher['digits'] = [];
  for (const v of values) {
    needles.push(v, ...base64Cores(v));
    if (/^\d+$/.test(v)) {
      const significant = v.replace(/^0+/, '');
      const own = significant.length >= MIN_NUMERIC_NEEDLE ? [v, significant] : [v];
      needles.push(...own.slice(1));
      for (const n of own) {
        let end = n.length;
        while (end > 0 && n.charCodeAt(end - 1) === 0x30) end -= 1;
        digits.push({ head: n.slice(0, end), zeros: n.length - end });
      }
    }
  }
  const automaton = new Automaton(needles);
  let forms: Automaton | undefined;
  return {
    needles: automaton,
    shortest: automaton.shortest,
    forms: () => {
      forms ??= new Automaton(
        values.flatMap((v) => [
          v,
          JSON.stringify(v).slice(1, -1),
          encodeURIComponent(v),
          new URLSearchParams({ v }).toString().slice(2),
        ]),
      );
      return forms;
    },
    digits,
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
 * Whether a string carries a value, without case and with "+" read as a space, in one of four spellings: as it is,
 * percent-decoded, with its JSON escapes undone, and both (URL-encoded text inside JSON-escaped text). At most four
 * passes, each linear; a spelling that decoding leaves as it was is not searched again. Decoding only shortens a
 * string, so one shorter than the shortest needle is not decoded at all.
 */
function contains(m: Matcher, s: string): boolean {
  if (s.length < m.shortest) return false;
  if (m.needles.find(s) || percentFound(m, s)) return true;
  const unescaped = unescapeJson(s);
  if (unescaped === s) return false;
  if (m.needles.find(unescaped)) return true;
  return percentFound(m, unescaped);
}

/** Whether `s` percent-decoded, when that changes it, holds a needle. */
function percentFound(m: Matcher, s: string): boolean {
  const decoded = percentDecode(s);
  return decoded !== s && m.needles.find(decoded);
}

/**
 * Whether a JSON number spells a value. Beside its source text, the number written two other ways: as JavaScript
 * prints it (a signed or decimal value, `-1.23456789e9` as `-1234567890`), and, when it is an integer, as its exact
 * digits past the 17 a double keeps (`1.2345678901e10` as `12345678901`). A number that is not an integer only
 * shares digits with a digits-only value and is left alone. The work grows with the number as written, not with its
 * exponent.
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
  // The integer is `significant` and then `zeros` zeros, which are not written out: for 1e9999 against a long value
  // that was thousands of characters for every such number. A needle is either inside `significant`, or it ends in
  // the zeros: then, as `significant` ends with a digit that is not zero, the needle's digits before its own trailing
  // zeros end where `significant` ends (for a needle of zeros only, the empty head ends there too).
  const zeros = point - significant.length;
  if (m.needles.find(significant)) return true;
  return m.digits.some((d) => d.zeros <= zeros && significant.endsWith(d.head));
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
    // Decoding only shortens: a token shorter than every needle holds none in any spelling.
    if (j - start - 1 < m.shortest) return true;
    const raw = text.slice(start + 1, j);
    if (!escaped) {
      if (contains(m, raw)) replace(start, i, writeBack(m, raw));
      return true;
    }
    // A token with escapes: the raw text as it is and percent-decoded (a value the server wrote without escaping it,
    // one with a backslash, say), then the string it stands for in all its spellings, so JSON inside a JSON string is
    // one level more. The scanner accepted only valid escapes, so undoing them gives what JSON.parse gives, and the
    // raw text's own unescaped spellings are the value's first two: searched once, through the value.
    const value = unescapeJson(raw);
    if (m.needles.find(raw) || percentFound(m, raw) || contains(m, value))
      replace(start, i, writeBack(m, value));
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

/** `s` with every run of plain spellings replaced by one marker; `s` itself when it has none. */
function replaceForms(m: Matcher, s: string): string {
  const spans = m.forms().spans(s);
  if (spans.length === 0) return s;
  const parts: string[] = [];
  let pos = 0;
  for (let k = 0; k < spans.length; k += 2) {
    parts.push(s.slice(pos, spans[k]), REDACTED);
    pos = spans[k + 1] as number;
  }
  parts.push(s.slice(pos));
  return parts.join('');
}

/**
 * Plain spellings are replaced in place so the rest stays readable; if there is none, or another spelling is still
 * found (another encoding, base64, escapes), the whole string is replaced. `holds` is true when the caller already
 * knows that `s` carries a value, which saves a pass over it.
 */
function scrub(m: Matcher, s: string, holds = false): string {
  if (!holds && !contains(m, s)) return s;
  const partial = replaceForms(m, s);
  return partial === s || contains(m, partial) ? REDACTED : partial;
}

/**
 * A JSON string token that carries a value, written back: scrubbed, or `"[REDACTED]"` when the scrub leaves a
 * spelling in the text or in the escaped form written back.
 */
function writeBack(m: Matcher, value: string): string {
  const whole = JSON.stringify(REDACTED);
  const partial = replaceForms(m, value);
  if (partial === value || contains(m, partial)) return whole;
  const written = JSON.stringify(partial);
  return contains(m, written.slice(1, -1)) ? whole : written;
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
}

const NO_VALUES: EchoRedactor = {
  contains: () => false,
  text: (t) => t,
  json: (v) => v,
  jsonText: (t) => t,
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
  };
}

/**
 * An echoed value is replaced as it is, URL-encoded, JSON-escaped and as base64, in the spellings `contains`
 * describes; empty values are ignored.
 */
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
