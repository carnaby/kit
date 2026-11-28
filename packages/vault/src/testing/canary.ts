import { randomBytes } from 'node:crypto';

export interface Canary {
  /** A unique value to stand in for a secret: `<prefix>-` and 24 random hex digits. */
  readonly value: string;
  /**
   * Throws a plain `Error` when the value appears in any of `outputs`. Strings are searched as they are; `Headers`
   * and a `Request` or `Response` of any fetch implementation by their entries, URL, method, status text and headers
   * only (a body is the caller's to read, then pass the text); binary data decoded as UTF-8; every other object by
   * all its own keys and values (non-enumerable, symbol-keyed and getters included), plus an error's name, message,
   * stack and cause chain, a URL's text, map and set entries, and what `toJSON()` returns. The spellings searched
   * are the value as it is, JSON-escaped, URL- and form-encoded (all without case), and its base64 and base64url at
   * every byte alignment. The message names the output by index and constructor, and the spelling, never the value.
   */
  assertAbsent(...outputs: unknown[]): void;
}

interface Spelling {
  name: string;
  needle: string;
  /** Text spellings match without case; base64 is case-sensitive. */
  caseless: boolean;
}

/** The base64/base64url characters that encode only `value`, at each of the three byte alignments. */
function base64Cores(value: string, encoding: 'base64' | 'base64url'): string[] {
  const bytes = Buffer.from(value, 'utf8');
  return [0, 1, 2].map((pad) =>
    Buffer.concat([Buffer.alloc(pad), bytes])
      .toString(encoding)
      .slice(Math.ceil((8 * pad) / 6), Math.floor((8 * (pad + bytes.length)) / 6)),
  );
}

function spellings(value: string): Spelling[] {
  const text = (name: string, needle: string): Spelling => ({
    name,
    needle: needle.toLowerCase(),
    caseless: true,
  });
  const binary = (name: string, needles: string[]): Spelling[] =>
    needles.map((needle) => ({ name, needle, caseless: false }));
  return [
    text('verbatim', value),
    text('JSON-escaped', JSON.stringify(value).slice(1, -1)),
    text('URL-encoded', encodeURIComponent(value)),
    text('form-encoded', new URLSearchParams({ v: value }).toString().slice(2)),
    ...binary('base64', base64Cores(value, 'base64')),
    ...binary('base64url', base64Cores(value, 'base64url')),
  ];
}

/** `Headers`, `Request` and `Response` of any fetch implementation (the global ones or another copy of undici). */
function tagOf(output: object): string {
  return Object.prototype.toString.call(output).slice(8, -1);
}

const isHeadersLike = (o: object): o is { forEach(cb: (value: string, name: string) => void): void } =>
  tagOf(o) === 'Headers' && typeof (o as { forEach?: unknown }).forEach === 'function';

/** A property's value; a getter that throws counts as no value. */
function read(output: object, key: PropertyKey): unknown {
  try {
    return Reflect.get(output, key);
  } catch {
    return undefined;
  }
}

/**
 * Every string an output holds, as described on `assertAbsent`. Every object is walked by `Reflect.ownKeys`
 * (non-enumerable and symbol keys, and getters, included), on top of what its kind adds. Cycles are visited once.
 */
function texts(output: unknown, seen: WeakSet<object>, out: string[]): void {
  if (output === null || output === undefined) return;
  if (typeof output === 'string') {
    out.push(output);
    return;
  }
  if (typeof output !== 'object') {
    if (typeof output !== 'function') out.push(String(output));
    return;
  }
  if (seen.has(output)) return;
  seen.add(output);
  if (isHeadersLike(output)) {
    output.forEach((value, name) => {
      out.push(`${name}: ${value}`);
    });
    return;
  }
  const tag = tagOf(output);
  // Only the metadata: their own keys hold the body, which is the caller's to read.
  if (tag === 'Response' || tag === 'Request') {
    const message = output as { url?: unknown; statusText?: unknown; method?: unknown; headers?: unknown };
    for (const field of [message.url, message.statusText, message.method]) texts(field, seen, out);
    texts(message.headers, seen, out);
    return;
  }
  if (ArrayBuffer.isView(output)) {
    out.push(Buffer.from(output.buffer, output.byteOffset, output.byteLength).toString('utf8'));
    return;
  }
  if (output instanceof ArrayBuffer) {
    out.push(Buffer.from(output).toString('utf8'));
    return;
  }
  if (output instanceof Error) {
    out.push(output.name, output.message, output.stack ?? '');
    // A cause defined on a prototype (a getter) is not an own property.
    if (!Object.hasOwn(output, 'cause')) texts(output.cause, seen, out);
  } else if (output instanceof URL || output instanceof URLSearchParams) {
    out.push(output.toString());
  } else if (output instanceof Map) {
    for (const [key, value] of output) {
      texts(key, seen, out);
      texts(value, seen, out);
    }
  } else if (output instanceof Set) {
    for (const item of output) texts(item, seen, out);
  }
  const toJSON = read(output, 'toJSON');
  if (typeof toJSON === 'function') {
    // In addition to the walk below: what JSON shows is one more place to look, not the only one.
    try {
      texts(toJSON.call(output), seen, out);
    } catch {
      // A toJSON that throws shows nothing.
    }
  }
  for (const key of Reflect.ownKeys(output)) {
    out.push(String(key));
    texts(read(output, key), seen, out);
  }
}

/** The output's kind for the failure message, from its constructor; never a name or message it holds. */
function kindOf(output: unknown): string {
  if (output === null) return 'null';
  if (typeof output !== 'object') return typeof output;
  const name = (output as { constructor?: { name?: unknown } }).constructor?.name;
  return typeof name === 'string' && name !== '' ? name : 'object';
}

/** A unique value to use as a secret in a test, and a check that it leaked into none of the captured outputs. */
export function createCanary(prefix = 'canary'): Canary {
  const value = `${prefix}-${randomBytes(12).toString('hex')}`;
  const forms = spellings(value);
  return {
    value,
    assertAbsent(...outputs: unknown[]): void {
      outputs.forEach((output, index) => {
        const found: string[] = [];
        texts(output, new WeakSet(), found);
        for (const text of found) {
          const lower = text.toLowerCase();
          const hit = forms.find((form) => (form.caseless ? lower : text).includes(form.needle));
          if (hit) {
            throw new Error(`The canary was found in output ${index} (${kindOf(output)}), ${hit.name}`);
          }
        }
      });
    },
  };
}
