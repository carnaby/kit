/**
 * The limits of a request and the response the caller gets: always a new global `Response` without `url`, with
 * echoed values redacted from its headers and status text, and a body read and redacted (2xx in `strict`), streamed
 * as it is, up to `maxBytes` when set (2xx in `streaming`), or cut to at most 64 kB and redacted (an error body, in both modes). Every read
 * error leaves as a `SafeFetchError`, except while an error body is read: then any failure but the caller's abort
 * gives the response its status and headers with an empty body.
 */
import type { fetch as undiciFetch } from 'undici';
import { rewriteError, SafeFetchError, type StopReason } from './errors.ts';
import { type EchoRedactor, echoRedactor, REDACTED, redactHeaders } from './redact.ts';

type UndiciResponse = Awaited<ReturnType<typeof undiciFetch>>;

export const STRICT_MAX_BYTES = 5 * 1024 * 1024;
export const STRICT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 3;
/** An error body (status outside 200-299) is cut to this size and redacted; in `strict` a lower `maxBytes` wins. */
const ERROR_BODY_MAX_BYTES = 64 * 1024;
/** The longest delay a Node timer accepts; a larger one fires after 1 ms. */
export const MAX_TIMER_MS = 2_147_483_647;
/**
 * Statuses whose response has no body. 1xx never reaches here (fetch handles it) and could not be represented
 * anyway: a `Response` status must be 200 to 599.
 */
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
/** They describe the body on the wire, not the decoded one the caller gets. */
const DROPPED_RESPONSE_HEADERS = new Set(['content-length', 'content-encoding', 'transfer-encoding']);

/**
 * A caller limit that can only lower `cap`: rounded and clamped to [0, cap]. `undefined`, NaN and ±Infinity give
 * `undefined`, so the default applies and no bad value can lift a cap.
 */
export function lowerOnly(requested: number | undefined, cap: number): number | undefined {
  if (requested === undefined || !Number.isFinite(requested)) return undefined;
  return Math.min(Math.max(Math.round(requested), 0), cap);
}

/** The signal of one request, and what stopped it once it has fired. */
export interface Deadline {
  signal: AbortSignal | undefined;
  stopped(): StopReason | undefined;
}

/** The caller's signal and our own timeout as one signal; whichever fires first decides the reason. */
export function combineSignals(caller: AbortSignal | undefined, timeoutMs: number | undefined): Deadline {
  const timer = timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs);
  const signals = [caller, timer].filter((s): s is AbortSignal => s !== undefined);
  const signal = signals.length > 1 ? AbortSignal.any(signals) : signals[0];
  return {
    signal,
    stopped: () => {
      if (!signal?.aborted) return undefined;
      if (timer?.aborted && signal.reason === timer.reason) return 'timeout';
      // A caller's own `AbortSignal.timeout()`, alone or inside `AbortSignal.any()`, is a timeout too.
      const reason: unknown = signal.reason;
      return typeof reason === 'object' &&
        reason !== null &&
        (reason as { name?: unknown }).name === 'TimeoutError'
        ? 'timeout'
        : 'aborted';
    },
  };
}

export interface FinalizeContext {
  strict: boolean;
  /** Always set in `strict`; in `streaming` the caller's cap of a 2xx body, or undefined for none. */
  maxBytes: number | undefined;
  method: string;
  /** Every credential value sent on any hop of this request. */
  values: readonly string[];
  hop: number;
  stopped: Deadline['stopped'];
  /** `streaming` only: the longest an error body may take to read, when no timeout covers the request. */
  errorBodyTimeoutMs?: number | undefined;
}

type Fail = (error: unknown) => SafeFetchError;

const tooLarge = (hop: number): SafeFetchError =>
  new SafeFetchError('too_large', 'Response is larger than the allowed limit', { hop, phase: 'response' });

/**
 * Bytes past the 64 kB cut of an error body that are read too, so an echo straddling the cut is seen whole. 16 per
 * byte of the value covers the spellings servers write: the value as is, JSON-escaped (`\u00XX`, 6 bytes),
 * URL-encoded (3 bytes), URL-encoded inside JSON-escaped text (`\u0025` and two digits, 8 bytes), JSON inside a
 * JSON string (`\\u00XX`, 7 bytes) and base64 (under 2). A spelling no encoder writes can be longer (every
 * character of a percent escape as `\u00XX`, 18 bytes); cut at the limit, it can stay partly readable.
 */
const SLACK_PER_VALUE_BYTE = 16;

/**
 * The body up to `limit` bytes: past it `strict` fails with `too_large`, otherwise the rest is cut off and `cut`
 * says so. When `deadline` fires first, the body is cancelled and the read fails with `timeout`.
 */
async function readCapped(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
  strict: boolean,
  hop: number,
  deadline?: AbortSignal,
): Promise<{ bytes: Buffer; cut: boolean }> {
  if (!body) return { bytes: Buffer.alloc(0), cut: false };
  const reader = body.getReader();
  // A cancelled reader ends a pending read as done; the deadline check below turns that into the timeout.
  const onDeadline = () => {
    reader.cancel().catch(() => undefined);
  };
  deadline?.addEventListener('abort', onDeadline, { once: true });
  try {
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (deadline?.aborted) throw rewriteError(null, hop, '', { reason: 'timeout', phase: 'response' });
      if (done) break;
      if (total + value.byteLength > limit) {
        await reader.cancel().catch(() => undefined);
        if (strict) throw tooLarge(hop);
        chunks.push(value.subarray(0, limit - total));
        return { bytes: Buffer.concat(chunks), cut: true };
      }
      chunks.push(value);
      total += value.byteLength;
    }
    return { bytes: Buffer.concat(chunks), cut: false };
  } finally {
    deadline?.removeEventListener('abort', onDeadline);
  }
}

/**
 * A whole body with echoed values redacted; one with nothing echoed goes out byte for byte. A body that is JSON,
 * whatever its content type says, keeps every token that carries no value as it is and stays valid JSON, unless an
 * echo survives the token pass (a value that is itself JSON echoed as structure, or one spread over two tokens): then
 * what the token pass produced gets plain-text redaction on top, so nothing it took out comes back, and redaction wins
 * over validity.
 */
function redactedBody(bytes: Buffer, redactor: EchoRedactor): Buffer | string {
  const text = bytes.toString('utf8');
  const json = redactor.jsonText(text);
  if (json !== null) {
    if (!redactor.contains(json)) return json === text ? bytes : json;
    return redactor.text(json, true);
  }
  // Nothing echoed: binary stays intact.
  return redactor.contains(text) ? redactor.text(text) : bytes;
}

/** `text` cut to at most `max` bytes, at a character boundary. */
function cutBytes(text: string, max: number): string {
  const bytes = Buffer.from(text, 'utf8');
  if (bytes.length <= max) return text;
  let end = Math.max(max, 0);
  while (end > 0 && ((bytes[end] ?? 0) & 0xc0) === 0x80) end -= 1;
  return bytes.subarray(0, end).toString('utf8');
}

/**
 * A redacted body within `limit` bytes: redaction can make a body longer than it was read. A body that is only the
 * redaction marker is kept whole or, past a `limit` lower than the marker, dropped.
 */
function withinLimit(body: Buffer | string, limit: number): Buffer | string {
  if (typeof body !== 'string') return body;
  if (body === REDACTED) return Buffer.byteLength(body, 'utf8') <= limit ? body : '';
  return cutBytes(body, limit);
}

/**
 * An error body cut to `limit` bytes, redacted before the cut: `limit + slack` bytes are read, so every echo that
 * reaches into the first `limit` bytes is seen whole. A body that fits in what is read is redacted as a whole body
 * (as JSON when it is JSON); a longer one is cut there, is no longer JSON, and gets plain-text redaction. Only an echo
 * cut off at the end of what was read can stay partly unredacted; it lies in the last `slack` bytes, which are dropped.
 */
async function truncatedErrorBody(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
  values: readonly string[],
  redactor: EchoRedactor,
  context: { hop: number; deadline: AbortSignal | undefined },
): Promise<Buffer | string> {
  // A loop, not Math.max(...): a spread of a very long list overflows the call stack.
  let longest = 0;
  for (const v of values) longest = Math.max(longest, Buffer.byteLength(v, 'utf8'));
  const slack = SLACK_PER_VALUE_BYTE * longest;
  const { bytes, cut } = await readCapped(body, limit + slack, false, context.hop, context.deadline);
  if (bytes.length <= limit) return withinLimit(redactedBody(bytes, redactor), limit);
  if (!cut) {
    // Read whole, so a JSON body is still JSON: redacted as one, then cut.
    const whole = redactedBody(bytes, redactor);
    return typeof whole === 'string' ? withinLimit(whole, limit) : whole.subarray(0, limit);
  }
  // Cut: not JSON any more, so only the spellings in text are looked for.
  const text = bytes.toString('utf8');
  if (!redactor.contains(text)) return bytes.subarray(0, limit);
  const redacted = redactor.text(text);
  if (redacted === REDACTED) return withinLimit(redacted, limit);
  return cutBytes(redacted, Math.min(limit, Buffer.byteLength(redacted, 'utf8') - slack));
}

/**
 * The body as a stream the caller reads, with every read error rewritten: an abort, a timeout or a lost connection
 * while the caller reads is a `SafeFetchError` too, and nothing is read before the caller asks.
 */
function guardedStream(
  body: ReadableStream<Uint8Array>,
  fail: Fail,
  limit: number | undefined,
  hop: number,
): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  let total = 0;
  return new ReadableStream(
    {
      type: 'bytes',
      async pull(controller) {
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) {
              controller.close();
              controller.byobRequest?.respond(0);
              return;
            }
            if (limit !== undefined && total + value.byteLength > limit) {
              // Nothing past the cap goes out, and the connection is closed instead of read on.
              await reader.cancel().catch(() => undefined);
              controller.error(tooLarge(hop));
              return;
            }
            total += value.byteLength;
            // A byte stream refuses an empty chunk; read on instead.
            if (value.byteLength > 0) return controller.enqueue(value);
          }
        } catch (error) {
          controller.error(fail(error));
        }
      },
      cancel: (reason) => reader.cancel(reason).catch(() => undefined),
    },
    { highWaterMark: 0 },
  );
}

/** The response for the caller, built from the final hop's response. */
export async function finalizeResponse(
  response: UndiciResponse,
  context: FinalizeContext,
): Promise<Response> {
  const fail: Fail = (error) => {
    const reason = context.stopped();
    return rewriteError(error, context.hop, '', reason && { reason, phase: 'response' });
  };
  const body = response.body as unknown as ReadableStream<Uint8Array> | null;
  try {
    const redactor = echoRedactor(context.values);
    const init = {
      status: response.status,
      statusText: redactor.text(response.statusText),
      headers: redactHeaders(response.headers as unknown as Headers, redactor, DROPPED_RESPONSE_HEADERS),
    };
    if (NULL_BODY_STATUSES.has(response.status) || context.method === 'HEAD') {
      await body?.cancel().catch(() => undefined);
      return new Response(null, init);
    }
    if (!response.ok) {
      // Cut, never refused: no `content-length` check, and a lower `maxBytes` of the caller still holds.
      const limit =
        context.maxBytes === undefined
          ? ERROR_BODY_MAX_BYTES
          : Math.min(context.maxBytes, ERROR_BODY_MAX_BYTES);
      let truncated: Buffer | string;
      try {
        truncated = await truncatedErrorBody(body, limit, context.values, redactor, {
          hop: context.hop,
          deadline:
            context.errorBodyTimeoutMs === undefined
              ? undefined
              : AbortSignal.timeout(context.errorBodyTimeoutMs),
        });
      } catch (error) {
        // A body that fails to read for any reason (ours, the error body's or the caller's `AbortSignal.timeout`, a
        // lost connection, a body that does not decode) is dropped whole, nothing read before the failure goes out,
        // so the status still reaches the caller. Only the caller's own abort stays an error, `aborted`.
        const failed = fail(error);
        if (failed.code !== 'aborted') return new Response(null, init);
        throw failed;
      }
      return new Response(truncated, init);
    }
    if (
      context.maxBytes !== undefined &&
      Number(response.headers.get('content-length') ?? '0') > context.maxBytes
    ) {
      await body?.cancel().catch(() => undefined);
      throw tooLarge(context.hop);
    }
    if (!context.strict) {
      // A 2xx body in streaming mode goes out as it is, without redaction, up to `maxBytes` when it is set.
      return new Response(body && guardedStream(body, fail, context.maxBytes, context.hop), init);
    }
    const { bytes } = await readCapped(body, context.maxBytes ?? 0, true, context.hop);
    return new Response(redactedBody(bytes, redactor), init);
  } catch (error) {
    throw fail(error);
  }
}
