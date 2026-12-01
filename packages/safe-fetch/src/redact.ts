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

/** Typed arrays that grow by doubling, for the trie while it is built. */
function grown<T extends Int32Array | Uint16Array | Uint8Array>(array: T, need: number): T {
  if (need <= array.length) return array;
  let length = array.length;
  while (length < need) length *= 2;
  const bigger = new (array.constructor as new (length: number) => T)(length);
  bigger.set(array);
  return bigger;
}

/**
 * Aho–Corasick over a set of needles, compared after `fold`. A search is one pass over the text whatever the needles
 * look like: a substring search per needle costs about text × needle for a repetitive needle ("ab" + "a" × 2046
 * against a run of "a"). The trie is built from the needles sorted, so each node's children are contiguous and sorted
 * by unit and a step is a binary search among them (the root's ASCII children in a direct table): nothing in the
 * values can steer it, and a step costs at most about 16 comparisons however many values there are. Failure links are
 * set in order of depth. Building costs the sort, and about 20 bytes per character of the needles.
 */
class Automaton {
  readonly #rootAscii = new Int32Array(128);
  /** Node `n`'s children are `#childList[#childStart[n] .. #childStart[n + 1]]`, sorted by `#childUnit`. */
  readonly #childStart: Int32Array;
  readonly #childList: Int32Array;
  readonly #childUnit: Uint16Array;
  readonly #fail: Int32Array;
  /** The length of the longest needle that ends at this node (as a suffix of its path); 0 for none. */
  readonly #out: Int32Array;
  /** The length of the shortest needle. */
  readonly shortest: number;

  constructor(needles: readonly string[]) {
    const f = fold();
    const folded: string[] = [];
    let shortest = Number.POSITIVE_INFINITY;
    let longest = 0;
    for (const needle of needles) {
      if (needle.length === 0) continue;
      // Unit by unit, not through a decoder: a lone surrogate must stay as it is.
      const units: number[] = [];
      const pieces: string[] = [];
      for (let i = 0; i < needle.length; i += 1) {
        units.push(f[needle.charCodeAt(i)] as number);
        if (units.length === 4096) pieces.push(String.fromCharCode(...units.splice(0)));
      }
      pieces.push(String.fromCharCode(...units));
      folded.push(pieces.join(''));
      shortest = Math.min(shortest, needle.length);
      longest = Math.max(longest, needle.length);
    }
    this.shortest = shortest;
    // Sorted by code unit: needles that share a prefix are neighbours, and a node's children are made in order.
    folded.sort();
    let parent = new Int32Array(64);
    let unit = new Uint16Array(64);
    let depth = new Int32Array(64);
    let ends = new Uint8Array(64);
    const path = new Int32Array(longest + 1);
    let nodes = 1;
    let previous = '';
    for (const needle of folded) {
      let common = 0;
      const limit = Math.min(needle.length, previous.length);
      while (common < limit && needle.charCodeAt(common) === previous.charCodeAt(common)) common += 1;
      for (let i = common; i < needle.length; i += 1) {
        const node = nodes;
        nodes += 1;
        parent = grown(parent, nodes);
        unit = grown(unit, nodes);
        depth = grown(depth, nodes);
        ends = grown(ends, nodes);
        parent[node] = path[i] as number;
        unit[node] = needle.charCodeAt(i);
        depth[node] = i + 1;
        path[i + 1] = node;
      }
      ends[path[needle.length] as number] = 1;
      previous = needle;
    }
    // Children grouped by parent, in the order they were made, which is the order of their units.
    this.#childStart = new Int32Array(nodes + 1);
    for (let node = 1; node < nodes; node += 1) {
      const p = (parent[node] as number) + 1;
      this.#childStart[p] = (this.#childStart[p] as number) + 1;
    }
    for (let node = 1; node <= nodes; node += 1) {
      this.#childStart[node] = (this.#childStart[node] as number) + (this.#childStart[node - 1] as number);
    }
    this.#childList = new Int32Array(Math.max(nodes - 1, 1));
    this.#childUnit = new Uint16Array(Math.max(nodes - 1, 1));
    const next = this.#childStart.slice(0, nodes);
    for (let node = 1; node < nodes; node += 1) {
      const p = parent[node] as number;
      const at = next[p] as number;
      next[p] = at + 1;
      this.#childList[at] = node;
      this.#childUnit[at] = unit[node] as number;
      if (p === 0 && (unit[node] as number) < 128) this.#rootAscii[unit[node] as number] = node;
    }
    // Nodes in order of depth (a counting sort), so each node's failure link is set before its children's.
    const counts = new Int32Array(longest + 2);
    for (let node = 1; node < nodes; node += 1) {
      const d = (depth[node] as number) + 1;
      counts[d] = (counts[d] as number) + 1;
    }
    for (let d = 1; d < counts.length; d += 1) counts[d] = (counts[d] as number) + (counts[d - 1] as number);
    const order = new Int32Array(nodes);
    for (let node = 1; node < nodes; node += 1) {
      const d = depth[node] as number;
      order[counts[d] as number] = node;
      counts[d] = (counts[d] as number) + 1;
    }
    this.#fail = new Int32Array(nodes);
    this.#out = new Int32Array(nodes);
    for (let k = 0; k < nodes - 1; k += 1) {
      const node = order[k] as number;
      const p = parent[node] as number;
      const fail = p === 0 ? 0 : this.#step(this.#fail[p] as number, unit[node] as number);
      this.#fail[node] = fail;
      this.#out[node] = ends[node] === 1 ? (depth[node] as number) : (this.#out[fail] as number);
    }
  }

  /** The child of `node` along `unit`; 0 when there is none. */
  #child(node: number, unit: number): number {
    if (node === 0 && unit < 128) return this.#rootAscii[unit] as number;
    let low = this.#childStart[node] as number;
    let high = (this.#childStart[node + 1] as number) - 1;
    while (low <= high) {
      const middle = (low + high) >>> 1;
      const at = this.#childUnit[middle] as number;
      if (at === unit) return this.#childList[middle] as number;
      if (at < unit) low = middle + 1;
      else high = middle - 1;
    }
    return 0;
  }

  /** The node after reading `unit` at `node`, following failure links; the root when no needle goes on. */
  #step(node: number, unit: number): number {
    let at = node;
    for (;;) {
      const child = this.#child(at, unit);
      if (child !== 0 || at === 0) return child;
      at = this.#fail[at] as number;
    }
  }

  /** Whether `s` holds any needle. */
  find(s: string): boolean {
    if (s.length < this.shortest) return false;
    const f = foldTable as Uint16Array;
    let node = 0;
    for (let i = 0; i < s.length; i += 1) {
      node = this.#step(node, f[s.charCodeAt(i)] as number);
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
    const f = foldTable as Uint16Array;
    let node = 0;
    for (let i = 0; i < s.length; i += 1) {
      node = this.#step(node, f[s.charCodeAt(i)] as number);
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
  /**
   * Whether some value holds "%" or a backslash, the characters that start an escape. An echo of such a value can take
   * the start of an escape that a following echo begins with, so no echo of any value is replaced in place.
   */
  escapes: boolean;
  /** The needles made of digits only, for numbers whose trailing zeros are not written out; null when there is none. */
  digits: DigitHeads | null;
}

/**
 * Digits-only needles, each split into its digits before its trailing zeros (its head) and the number of those
 * zeros, in a trie of the heads read backwards: whether a run of digits ends with a head that wants no more zeros
 * than there are costs at most one step per digit, however many needles there are.
 */
class DigitHeads {
  /** Ten children per node, by digit; 0 for none. */
  #children = new Int32Array(10 * 64);
  /** The fewest trailing zeros a head ending at this node wants; -1 for no head. */
  #zeros = new Int32Array(64).fill(-1);
  #nodes = 1;

  add(needle: string): void {
    let end = needle.length;
    while (end > 0 && needle.charCodeAt(end - 1) === 0x30) end -= 1;
    const zeros = needle.length - end;
    let node = 0;
    for (let i = end - 1; i >= 0; i -= 1) {
      const slot = 10 * node + needle.charCodeAt(i) - 0x30;
      let child = this.#children[slot] as number;
      if (child === 0) {
        child = this.#nodes;
        this.#nodes += 1;
        this.#children = grown(this.#children, 10 * this.#nodes);
        if (this.#nodes > this.#zeros.length) {
          const bigger = new Int32Array(2 * this.#zeros.length).fill(-1);
          bigger.set(this.#zeros);
          this.#zeros = bigger;
        }
        this.#children[slot] = child;
      }
      node = child;
    }
    const known = this.#zeros[node] as number;
    this.#zeros[node] = known === -1 ? zeros : Math.min(known, zeros);
  }

  /** Whether `significant` (digits, the last one not zero) followed by `zeros` zeros holds a needle there. */
  endsWith(significant: string, zeros: number): boolean {
    let node = 0;
    for (let i = significant.length; ; i -= 1) {
      const wanted = this.#zeros[node] as number;
      if (wanted !== -1 && wanted <= zeros) return true;
      if (i === 0) return false;
      node = this.#children[10 * node + significant.charCodeAt(i - 1) - 0x30] as number;
      if (node === 0) return false;
    }
  }
}

function matcher(values: readonly string[]): Matcher {
  const needles: string[] = [];
  let digits: DigitHeads | null = null;
  for (const v of values) {
    needles.push(v, ...base64Cores(v));
    if (/^\d+$/.test(v)) {
      digits ??= new DigitHeads();
      digits.add(v);
      const significant = v.replace(/^0+/, '');
      if (significant.length >= MIN_NUMERIC_NEEDLE && significant !== v) {
        needles.push(significant);
        digits.add(significant);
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
    escapes: values.some((v) => v.includes('%') || v.includes('\\')),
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
/** Whether four hex digits start at `at` (past the end of `s` is not a digit). */
const hex4 = (s: string, at: number): boolean =>
  isHex(s.charCodeAt(at)) &&
  isHex(s.charCodeAt(at + 1)) &&
  isHex(s.charCodeAt(at + 2)) &&
  isHex(s.charCodeAt(at + 3));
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

/**
 * Where the characters of a decoded string came from, as runs: a copied run maps one for one, and every character an
 * escape (or a run of percent escapes) made maps to the whole escape. Recorded only when asked for, to place an echo
 * found in a decoded spelling back in the text.
 */
class Origins {
  /** Where each run starts in the decoded string and in the original, in typed arrays: off the heap, 12 bytes a run. */
  #at = new Int32Array(64);
  #from = new Int32Array(64);
  /** Where a decoded run ends in the original; -1 for a copied run. */
  #to = new Int32Array(64);
  #runs = 0;
  #length = 0;

  copy(from: number, length: number): void {
    if (length > 0) this.#add(from, -1, length);
  }

  decoded(from: number, to: number, length: number): void {
    if (length > 0) this.#add(from, to, length);
  }

  #add(from: number, to: number, length: number): void {
    const run = this.#runs;
    this.#runs += 1;
    this.#at = grown(this.#at, this.#runs);
    this.#from = grown(this.#from, this.#runs);
    this.#to = grown(this.#to, this.#runs);
    this.#at[run] = this.#length;
    this.#from[run] = from;
    this.#to[run] = to;
    this.#length += length;
  }

  /** The part of the original that characters `start` to `end` of the decoded string came from. */
  range(start: number, end: number): [number, number] {
    const first = this.#run(start);
    const lastRun = this.#run(end - 1);
    const from = this.#from[first] as number;
    const begin = this.#to[first] === -1 ? from + start - (this.#at[first] as number) : from;
    const to = this.#to[lastRun] as number;
    const finish = to === -1 ? (this.#from[lastRun] as number) + end - (this.#at[lastRun] as number) : to;
    return [begin, finish];
  }

  /** The run that holds character `k` of the decoded string. */
  #run(k: number): number {
    let low = 0;
    let high = this.#runs - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if ((this.#at[middle] as number) <= k) low = middle;
      else high = middle - 1;
    }
    return low;
  }
}

/** Decodes every run of %XX, leaving malformed escapes as they are; invalid UTF-8 becomes U+FFFD. */
function percentDecode(s: string, origins?: Origins): string {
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
    origins?.copy(last, at - last);
    if (ascii && end - at <= 3 * SHORT_RUN) {
      let run = '';
      for (let k = at; k < end; k += 3)
        run += String.fromCharCode(hexValue(s, k + 1) * 16 + hexValue(s, k + 2));
      out.push(run);
      // One character for each escape: placed back escape by escape.
      if (origins) for (let k = at; k < end; k += 3) origins.decoded(k, k + 3, 1);
    } else {
      // Straight into one Buffer: no copy of the run without its "%" signs, which for a run of megabytes alone
      // needed more heap than the output.
      const bytes = Buffer.allocUnsafe((end - at) / 3);
      for (let k = at, b = 0; k < end; k += 3, b += 1)
        bytes[b] = hexValue(s, k + 1) * 16 + hexValue(s, k + 2);
      const run = bytes.toString('utf8');
      out.push(run);
      origins?.decoded(at, end, run.length);
    }
    last = end;
    at = s.indexOf('%', end);
  }
  if (last === 0) return s;
  out.push(s.slice(last));
  origins?.copy(last, s.length - last);
  return out.end();
}

/** One pass over every JSON escape, so `\\"` is a backslash followed by a quote, not an escaped quote. */
function unescapeJson(s: string, origins?: Origins): string {
  let at = s.indexOf('\\');
  const out = new Pieces();
  let last = 0;
  while (at !== -1) {
    let decoded: string | undefined;
    let length = 2;
    if (s.charCodeAt(at + 1) === 0x75) {
      if (hex4(s, at + 2)) {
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
    origins?.copy(last, at - last);
    origins?.decoded(at, at + length, 1);
    last = at + length;
    at = s.indexOf('\\', last);
  }
  if (last === 0) return s;
  out.push(s.slice(last));
  origins?.copy(last, s.length - last);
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
  // zeros end where `significant` ends and its zeros fit (`DigitHeads`; a needle of zeros only has an empty head).
  const zeros = point - significant.length;
  if (m.needles.find(significant)) return true;
  return m.digits?.endsWith(significant, zeros) === true;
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
          if (!hex4(text, j + 2)) return false;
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

/**
 * Where the plain spellings of a value are in `s` (the value, JSON-escaped, URL-encoded), also as they appear in each
 * decoded spelling, placed back in `s`: an encoded echo that overlaps a plain one, or a value that starts another,
 * is then replaced as one run, not cut where the plain one ends. Start and end pairs, sorted and merged.
 */
function echoSpans(m: Matcher, s: string): number[] {
  const forms = m.forms();
  const found = forms.spans(s);
  const place = (decoded: string, back: (start: number, end: number) => [number, number]): void => {
    const spans = forms.spans(decoded);
    for (let k = 0; k < spans.length; k += 2) found.push(...back(spans[k] as number, spans[k + 1] as number));
  };
  // Each decoded spelling is searched first; where it came from is recorded (decoding again) only for one that
  // holds an echo, so a large text full of escapes with an echo elsewhere costs no record of its escapes.
  const decoded = percentDecode(s);
  if (decoded !== s && forms.find(decoded)) {
    const percent = new Origins();
    percentDecode(s, percent);
    place(decoded, (start, end) => percent.range(start, end));
  }
  const unescaped = unescapeJson(s);
  if (unescaped !== s) {
    let escapes: Origins | undefined;
    const escapesOf = (): Origins => {
      if (escapes === undefined) {
        escapes = new Origins();
        unescapeJson(s, escapes);
      }
      return escapes;
    };
    if (forms.find(unescaped)) place(unescaped, (start, end) => escapesOf().range(start, end));
    const both = percentDecode(unescaped);
    if (both !== unescaped && forms.find(both)) {
      const inner = new Origins();
      percentDecode(unescaped, inner);
      place(both, (start, end) => {
        const [from, to] = inner.range(start, end);
        return escapesOf().range(from, to);
      });
    }
  }
  const order = Array.from({ length: found.length / 2 }, (_, k) => k).sort(
    (x, y) => (found[2 * x] as number) - (found[2 * y] as number),
  );
  const merged: number[] = [];
  for (const k of order) {
    const start = found[2 * k] as number;
    const end = found[2 * k + 1] as number;
    const top = merged.length - 1;
    if (top > 0 && start <= (merged[top] as number)) merged[top] = Math.max(merged[top] as number, end);
    else merged.push(start, end);
  }
  return merged;
}

/** `s` with every span of an echo replaced by one marker; `s` itself when there is none. */
function replaceEchoes(m: Matcher, s: string): string {
  const spans = echoSpans(m, s);
  if (spans.length === 0) return s;
  if (m.escapes) return REDACTED;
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
 * Echoes are replaced in place so the rest stays readable; if none is placed, or a spelling is still found after that
 * (base64, say), the whole string is replaced. `holds` is true when the caller already
 * knows that `s` carries a value, which saves a pass over it.
 */
function scrub(m: Matcher, s: string, holds = false): string {
  if (!holds && !contains(m, s)) return s;
  const partial = replaceEchoes(m, s);
  return partial === s || contains(m, partial) ? REDACTED : partial;
}

/**
 * A JSON string token that carries a value, written back: scrubbed, or `"[REDACTED]"` when the scrub leaves a
 * spelling in the text or in the escaped form written back.
 */
function writeBack(m: Matcher, value: string): string {
  const whole = JSON.stringify(REDACTED);
  const partial = replaceEchoes(m, value);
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

/** The values and redactor of the last `redactEcho` call, reused while a caller passes the same strings. */
let last: { values: readonly string[]; redactor: EchoRedactor } | undefined;

/**
 * An echoed value is replaced as it is, URL-encoded, JSON-escaped and as base64, in the spellings `contains`
 * describes; empty values are ignored. A caller that passes the same strings again (a new array of them too, as a
 * copy of a set) reuses the redactor built for them: building costs in proportion to their total length.
 */
export function redactEcho(text: string, values: readonly string[]): string {
  // Indexed, not every(): a hole of a sparse array is compared too.
  let same = last !== undefined && last.values.length === values.length;
  for (let i = 0; same && i < values.length; i += 1) same = values[i] === last?.values[i];
  if (!same || last === undefined) last = { values: Array.from(values), redactor: echoRedactor(values) };
  return last.redactor.text(text);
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
