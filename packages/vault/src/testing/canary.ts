import { randomBytes } from 'node:crypto';

export interface Canary {
  /** A unique value to stand in for a secret: `<prefix>-` and 24 random hex digits. */
  readonly value: string;
  /**
   * Throws a plain `Error` when the value appears in any of `outputs`. Strings are searched as they are; errors with
   * their name, message, stack, cause chain and every own property; `Headers`; a `Request` or `Response` by its URL,
   * status text and headers (a body is the caller's to read, then pass the text); URLs, binary data, arrays, maps,
   * sets and objects (keys and values, or `toJSON()`). The spellings searched are the value as it is, JSON-escaped,
   * URL- and form-encoded (all without case), and its base64 and base64url at every byte alignment. The message
   * names the output by index and kind, and the spelling, never the value.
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

/** Every string an output holds, as described on `assertAbsent`. Cycles are visited once. */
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
  if (output instanceof Error) {
    out.push(output.name, output.message, output.stack ?? '');
    for (const key of Reflect.ownKeys(output)) {
      if (key === 'stack' || key === 'message') continue;
      out.push(String(key));
      texts((output as unknown as Record<PropertyKey, unknown>)[key], seen, out);
    }
    // A cause defined on a prototype (a getter) is not an own property.
    if (!Object.hasOwn(output, 'cause')) texts(output.cause, seen, out);
    return;
  }
  if (output instanceof Headers) {
    output.forEach((value, name) => {
      out.push(`${name}: ${value}`);
    });
    return;
  }
  if (output instanceof Response) {
    out.push(output.url, output.statusText);
    texts(output.headers, seen, out);
    return;
  }
  if (output instanceof Request) {
    out.push(output.url, output.method);
    texts(output.headers, seen, out);
    return;
  }
  if (output instanceof URL || output instanceof URLSearchParams) {
    out.push(output.toString());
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
  if (output instanceof Map) {
    for (const [key, value] of output) {
      texts(key, seen, out);
      texts(value, seen, out);
    }
    return;
  }
  if (output instanceof Set || Array.isArray(output)) {
    for (const item of output) texts(item, seen, out);
    return;
  }
  const toJSON = (output as { toJSON?: unknown }).toJSON;
  if (typeof toJSON === 'function') {
    texts(toJSON.call(output), seen, out);
    return;
  }
  for (const [key, value] of Object.entries(output)) {
    out.push(key);
    texts(value, seen, out);
  }
}

function kindOf(output: unknown): string {
  if (output === null) return 'null';
  if (typeof output !== 'object') return typeof output;
  if (output instanceof Error) return output.name;
  return output.constructor?.name ?? 'object';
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
