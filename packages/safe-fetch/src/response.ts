/**
 * The limits of a request and the response the caller gets: always a new global `Response` without `url`, with
 * echoed values redacted from its headers and status text, and a body read and redacted (`strict`, and error bodies
 * in `streaming`) or streamed as it is (2xx in `streaming`). Every read error leaves as a `SafeFetchError`.
 */
import type { fetch as undiciFetch } from 'undici';
import { rewriteError, SafeFetchError, type StopReason } from './errors.ts';
import { echoRedactor, redactHeaders } from './redact.ts';

type UndiciResponse = Awaited<ReturnType<typeof undiciFetch>>;

export const STRICT_MAX_BYTES = 5 * 1024 * 1024;
export const STRICT_TIMEOUT_MS = 10_000;
export const MAX_REDIRECTS = 3;
/** An error body in `streaming` is read up to this size and redacted. */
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
      return timer?.aborted && signal.reason === timer.reason ? 'timeout' : 'aborted';
    },
  };
}

export interface FinalizeContext {
  strict: boolean;
  maxBytes: number;
  method: string;
  /** Every credential value sent on any hop of this request. */
  values: readonly string[];
  hop: number;
  stopped: Deadline['stopped'];
}

type Fail = (error: unknown) => SafeFetchError;

const tooLarge = (hop: number): SafeFetchError =>
  new SafeFetchError('too_large', 'Response is larger than the allowed limit', { hop, phase: 'response' });

/** The body up to `limit` bytes: past it `strict` fails with `too_large`, otherwise the rest is cut off. */
async function readCapped(
  body: ReadableStream<Uint8Array> | null,
  limit: number,
  strict: boolean,
  hop: number,
): Promise<Buffer> {
  if (!body) return Buffer.alloc(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (total + value.byteLength > limit) {
      await reader.cancel().catch(() => undefined);
      if (strict) throw tooLarge(hop);
      chunks.push(value.subarray(0, limit - total));
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  return Buffer.concat(chunks);
}

/**
 * The body as a stream the caller reads, with every read error rewritten: an abort, a timeout or a lost connection
 * while the caller reads is a `SafeFetchError` too, and nothing is read before the caller asks.
 */
function guardedStream(body: ReadableStream<Uint8Array>, fail: Fail): ReadableStream<Uint8Array> {
  const reader = body.getReader();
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
    if (!context.strict && response.ok) {
      // A 2xx body in streaming mode goes out as it is: no cap, no redaction.
      return new Response(body && guardedStream(body, fail), init);
    }
    const limit = context.strict ? context.maxBytes : ERROR_BODY_MAX_BYTES;
    if (context.strict && Number(response.headers.get('content-length') ?? '0') > limit) {
      await body?.cancel().catch(() => undefined);
      throw tooLarge(context.hop);
    }
    const bytes = await readCapped(body, limit, context.strict, context.hop);
    const text = bytes.toString('utf8');
    // Nothing echoed: the body goes out byte for byte (binary intact, no JSON re-serialisation).
    if (!redactor.contains(text)) return new Response(bytes, init);
    if ((response.headers.get('content-type') ?? '').includes('json')) {
      try {
        return new Response(JSON.stringify(redactor.json(JSON.parse(text))), init);
      } catch {
        // Not valid JSON: plain-text redaction below.
      }
    }
    return new Response(redactor.text(text), init);
  } catch (error) {
    throw fail(error);
  }
}
