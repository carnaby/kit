/**
 * The request loop: every hop is checked (URL, mode, guarded lookup), passed to the caller's guard and credential
 * providers, sent with its credentials attached here and nowhere else, and redirects are followed by hand so each
 * one goes through the same checks. Errors leave without a cause, a URL or a value.
 */
import { FormData as UndiciFormData, fetch as undiciFetch } from 'undici';
import { dispatcherFor } from './dispatcher.ts';
import { rewriteError, SafeFetchError } from './errors.ts';
import { checkHop, type Hop, redirectTarget } from './hop.ts';
import type { PrivateHosts } from './private-hosts.ts';
import { echoRedactor } from './redact.ts';
import {
  combineSignals,
  type Deadline,
  finalizeResponse,
  lowerOnly,
  MAX_REDIRECTS,
  MAX_TIMER_MS,
  STRICT_MAX_BYTES,
  STRICT_TIMEOUT_MS,
} from './response.ts';
import type { AttachableCredential, CredentialProvider, DnsResolver, HopContext, HopGuard } from './types.ts';

/** Like native fetch: the caller's own credentials never follow a redirect to another origin. */
const CROSS_ORIGIN_DROPPED_HEADERS = ['authorization', 'cookie', 'proxy-authorization'] as const;

type UndiciRequestInit = NonNullable<Parameters<typeof undiciFetch>[1]>;

export interface SafeFetchOptions {
  /**
   * The private hosts this request may reach, or null for public addresses only. Parse the policy once and pass the
   * same object to every request: connection agents are cached by the identity of this object, so a policy parsed
   * per request gets new agents (and new connections) every time.
   */
  privateHosts: PrivateHosts | null;
  /** Called in order on every hop, after `beforeHop`; each one's credential is attached to that hop only. */
  credentials?: readonly CredentialProvider[];
  /** Called on every hop after its checks; its last call is the final URL. */
  beforeHop?: HopGuard;
  /**
   * `strict` (the default): at most 5 MB and 10 s (both only lowerable), the body read and redacted of echoed
   * credential values. `streaming`: a 2xx body is streamed as it is (no redaction, no cap unless `maxBytes` sets one,
   * no timeout unless `timeoutMs` sets one). In both, a body outside 2xx is redacted first and then cut to 64 kB (to
   * `min(maxBytes, 64 kB)` when `maxBytes` is set), read within 10 s when `timeoutMs` is not set; when reading it
   * fails for any reason (a timeout, a lost connection, a body that does not decode), the response keeps its status
   * and redacted headers with an empty body, while a caller's abort stays `aborted`. The address checks, redirects,
   * error rewriting and header redaction are the same in both.
   */
  limits?: 'strict' | 'streaming';
  /**
   * `strict`: at most 5 MB (the default); a higher value is capped. `streaming`: caps the decoded 2xx body, with no
   * default and no ceiling; a declared `content-length` above it is `too_large` at once, and a body that grows past it
   * fails with `too_large` while it is read, no byte past the cap is handed out and the connection is closed; a value
   * that is not a finite number is refused (`failed`) instead of read as no cap. In both
   * modes a set value also bounds an error body, which is cut to `min(maxBytes, 64 kB)`.
   */
  maxBytes?: number;
  /**
   * Values the caller holds itself (a key an SDK attaches, say) that are redacted like the credentials sent by
   * providers: from the response, from the host of a redirect hop's error and in `HopContext.redact` of a redirect
   * hop (hop 0 is never redacted). It only redacts: it never restricts where a value goes. Empty entries are ignored.
   */
  redactValues?: readonly string[];
  /** For the whole request, body included. `strict`: at most 10 s (the default); a higher value is capped. */
  timeoutMs?: number;
  /** At most 3 (the default); a higher value is capped. */
  maxRedirects?: number;
  /** Sent as `User-Agent` unless the caller's headers set one. */
  userAgent?: string;
  /** Tests only: a fake DNS resolver for the guarded lookup. */
  dnsResolver?: DnsResolver;
}

/** An error thrown by the caller's own code (`beforeHop`, a credential provider): it leaves exactly as thrown. */
class CallerError {
  readonly error: unknown;
  constructor(error: unknown) {
    this.error = error;
  }
}

async function fromCaller<T>(call: () => Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (error) {
    throw new CallerError(error);
  }
}

/** The name of a header or query credential; one without a name is refused, never sent as `?=value`. */
function paramNameOf(credential: AttachableCredential, hop: number): string {
  const name = credential.paramName;
  if (typeof name !== 'string' || name === '') {
    throw new SafeFetchError('failed', 'A header or query credential has no parameter name', {
      hop,
      phase: 'url',
    });
  }
  return name;
}

/**
 * The request for one hop: a copy of the URL (plus query secrets) and the headers with the credentials. A credential
 * with an unknown placement, or a header or query credential without a name, stops the request before anything is
 * sent.
 */
function attach(
  url: URL,
  base: Headers,
  credentials: readonly AttachableCredential[],
  hop: number,
): { target: URL; headers: Record<string, string> } {
  const headers: Record<string, string> = {};
  base.forEach((value, name) => {
    headers[name] = value;
  });
  let search = url.search;
  for (const c of credentials) {
    switch (c.placement) {
      case 'bearer':
        headers.authorization = `Bearer ${c.value}`;
        break;
      case 'header':
        headers[paramNameOf(c, hop).toLowerCase()] = c.value;
        break;
      case 'query': {
        // Appended as text, so the caller's own query string keeps its exact encoding.
        const pair = `${encodeURIComponent(paramNameOf(c, hop))}=${encodeURIComponent(c.value)}`;
        search = search ? `${search}&${pair}` : `?${pair}`;
        break;
      }
      default:
        throw new SafeFetchError('failed', 'A credential has an unknown placement', { hop, phase: 'url' });
    }
  }
  const target = new URL(url.href);
  target.search = search;
  return { target, headers };
}

/**
 * A redirect that keeps the query string brings back the query secrets we sent. Each is removed only when its value
 * is exactly ours, so the next hop is checked without it and gets it attached again; a redirect that sets the
 * parameter to anything else keeps it, and the provider decides. Other parameters keep their exact encoding.
 */
function withoutOwnQuerySecrets(url: URL, credentials: readonly AttachableCredential[]): URL {
  const own = credentials.filter((c) => c.placement === 'query' && c.paramName);
  if (own.length === 0 || !url.search) return url;
  const decode = (s: string): string => {
    try {
      return decodeURIComponent(s.replace(/\+/g, ' '));
    } catch {
      return s;
    }
  };
  const pairs = url.search.slice(1).split('&');
  const kept = pairs.filter((pair) => {
    const eq = pair.indexOf('=');
    const name = decode(eq < 0 ? pair : pair.slice(0, eq)).toLowerCase();
    const value = eq < 0 ? '' : decode(pair.slice(eq + 1));
    return !own.some((c) => c.paramName?.toLowerCase() === name && c.value === value);
  });
  if (kept.length === pairs.length) return url;
  const next = new URL(url.href);
  next.search = kept.length > 0 ? `?${kept.join('&')}` : '';
  return next;
}

function isStreamBody(body: unknown): boolean {
  return typeof (body as { getReader?: unknown } | null | undefined)?.getReader === 'function';
}

/**
 * The request body for undici. Its fetch does not recognise the global `FormData` (another copy of the class) and
 * would send the text "[object FormData]", so the entries are copied into undici's own: it is encoded as
 * multipart with its boundary and length, and a content type the caller set is kept as it is, as fetch does.
 */
function requestBody(body: RequestInit['body']): UndiciRequestInit['body'] {
  if (Object.prototype.toString.call(body) !== '[object FormData]' || body instanceof UndiciFormData) {
    return (body ?? undefined) as UndiciRequestInit['body'];
  }
  const form = new UndiciFormData();
  for (const [name, value] of body as FormData) form.append(name, value);
  return form;
}

/**
 * A redirect hop's host comes from the server's `Location`, which can echo a value sent on an earlier hop: such a
 * host is redacted from the error. The first hop's host is the caller's own.
 */
export function withoutEchoedHost(error: SafeFetchError, sent: readonly string[]): SafeFetchError {
  if (error.hop === 0 || error.host === undefined) return error;
  const redactor = echoRedactor(sent);
  if (!redactor.contains(error.host)) return error;
  return new SafeFetchError(error.code, error.message, {
    hop: error.hop,
    phase: error.phase,
    host: redactor.text(error.host),
    ...(error.reason === undefined ? {} : { reason: error.reason }),
  });
}

/**
 * `maxBytes` of a `streaming` request: missing means no cap, so anything else that is not a finite number is refused
 * rather than read as no cap (in `strict` such a value falls back to the 5 MB default instead).
 */
function streamingMaxBytesOf(raw: unknown): number | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'number' || !Number.isFinite(raw)) {
    throw new SafeFetchError('failed', 'maxBytes must be a finite number', { hop: 0, phase: 'url' });
  }
  return raw;
}

/**
 * `redactValues` as a list of strings. Indexed, so a hole of a sparse array is refused too; nothing of the value
 * goes into the error.
 */
function redactValuesOf(raw: unknown): string[] {
  const extra: unknown = raw ?? [];
  const bad = (): SafeFetchError =>
    new SafeFetchError('failed', 'redactValues must be an array of strings', { hop: 0, phase: 'url' });
  if (!Array.isArray(extra)) throw bad();
  const values: string[] = [];
  for (let i = 0; i < extra.length; i += 1) {
    const value: unknown = extra[i];
    if (!Object.hasOwn(extra, i) || typeof value !== 'string') throw bad();
    values.push(value);
  }
  return values;
}

/** A provider's credential, refused when its value is not a string (a JS caller), before anything is sent. */
function checkedCredential(credential: unknown, hop: number): AttachableCredential {
  const value = (credential as { value?: unknown } | null | undefined)?.value;
  if (typeof value !== 'string') {
    throw new SafeFetchError('failed', 'A credential has no string value', { hop, phase: 'url' });
  }
  return credential as AttachableCredential;
}

/**
 * The contexts of one hop's hooks, over the values sent on earlier hops (and `redactValues`). Hop 0 redacts nothing:
 * its URL is the caller's own, and redacting a value there would confirm a guess of one not sent yet. Every hook
 * gets its own object.
 */
function hopContextFor(index: number, sent: readonly string[]): () => HopContext {
  if (index === 0) return () => ({ index, redact: (text) => text });
  const redactor = echoRedactor(sent);
  return () => ({ index, redact: (text) => redactor.text(text) });
}

const hostOf = (url: URL): string => url.hostname.replace(/^\[|\]$/g, '');

/**
 * Fetches a URL with the address checks on every hop, the caller's credentials attached only to the hops their
 * providers accept, and redirects followed by hand (at most 3, never for a request that is not GET or HEAD). Errors thrown by
 * `beforeHop` or a credential provider leave unchanged; every other failure is a `SafeFetchError`.
 */
export async function safeFetch(
  input: string | URL,
  init: RequestInit | undefined,
  options: SafeFetchOptions,
): Promise<Response> {
  let hop: Hop | undefined;
  let stopped: Deadline['stopped'] = () => undefined;
  /** Every credential value sent on any hop, redacted from the response wherever it is echoed. */
  const sent: string[] = [];
  // Everything, option parsing included, runs inside the try: a bad option or header never escapes unrewritten.
  try {
    sent.push(...redactValuesOf(options.redactValues));
    const request = init ?? {};
    // Fails closed: anything but exactly 'streaming' keeps the strict caps.
    const strict = options.limits !== 'streaming';
    // `strict`: at most 5 MB, the default. `streaming`: the caller's cap, no ceiling, none by default.
    const maxBytes = strict
      ? (lowerOnly(options.maxBytes, STRICT_MAX_BYTES) ?? STRICT_MAX_BYTES)
      : lowerOnly(streamingMaxBytesOf(options.maxBytes), Number.MAX_SAFE_INTEGER);
    const timeoutMs = strict
      ? (lowerOnly(options.timeoutMs, STRICT_TIMEOUT_MS) ?? STRICT_TIMEOUT_MS)
      : lowerOnly(options.timeoutMs, MAX_TIMER_MS);
    const deadline = combineSignals(request.signal ?? undefined, timeoutMs);
    stopped = deadline.stopped;
    const maxRedirects = lowerOnly(options.maxRedirects, MAX_REDIRECTS) ?? MAX_REDIRECTS;
    const method = (request.method ?? 'GET').toUpperCase();
    const canFollow = method === 'GET' || method === 'HEAD';
    const baseHeaders = new Headers(request.headers);
    if (options.userAgent !== undefined && !baseHeaders.has('user-agent')) {
      baseHeaders.set('user-agent', options.userAgent);
    }
    const body = requestBody(request.body);

    hop = checkHop(input, options.privateHosts, 0);
    for (;;) {
      const current: Hop = hop;
      // Each hook gets its own copy: the checked URL is never handed out, so no hook can change where the hop goes.
      const checked = current.url.href;
      // Built here, outside the caller's code, so a failure in it is ours and gets rewritten.
      const hopContext = hopContextFor(current.index, sent);
      if (options.beforeHop) {
        const guard = options.beforeHop;
        const context = hopContext();
        await fromCaller(() => guard(new URL(checked), context));
      }
      const credentials: AttachableCredential[] = [];
      for (const provider of options.credentials ?? []) {
        const context = hopContext();
        const credential = await fromCaller(() => provider(new URL(checked), context));
        credentials.push(checkedCredential(credential, current.index));
      }
      sent.push(...credentials.map((c) => c.value));
      const { target, headers } = attach(current.url, baseHeaders, credentials, current.index);
      // Without deflate, which the agent refuses (see `dispatcher.ts`); undici would offer it. A ranged request is
      // left to fetch, which sends `identity` for it.
      if (headers.range === undefined) {
        headers['accept-encoding'] ??= target.protocol === 'https:' ? 'br, gzip, zstd' : 'gzip';
      }
      const response = await undiciFetch(target, {
        method,
        headers,
        body,
        redirect: 'manual',
        signal: deadline.signal,
        dispatcher: dispatcherFor(current.mode, options.privateHosts, options.dnsResolver),
        ...(isStreamBody(body) ? { duplex: 'half' as const } : {}),
      });
      const location = response.headers.get('location');
      if (response.status < 300 || response.status >= 400 || !location) {
        return await finalizeResponse(response, {
          strict,
          maxBytes,
          method,
          values: sent,
          hop: current.index,
          stopped,
          // Streaming without a timeout of the caller's: an error body is still read in bounded time.
          errorBodyTimeoutMs: timeoutMs === undefined ? STRICT_TIMEOUT_MS : undefined,
        });
      }

      await response.body?.cancel().catch(() => undefined);
      if (!canFollow) {
        throw new SafeFetchError(
          'redirect_rejected',
          'A redirect of a request that is not GET or HEAD is not followed',
          {
            hop: current.index,
            phase: 'response',
            reason: 'method',
          },
        );
      }
      if (current.index >= maxRedirects) {
        throw new SafeFetchError('too_many_redirects', 'Too many redirects', {
          hop: current.index,
          phase: 'response',
        });
      }
      // Resolved against the hop URL, never against the request URL that carried a query secret.
      const next = redirectTarget(current, location, options.privateHosts);
      if (next.url.origin !== current.url.origin) {
        for (const name of CROSS_ORIGIN_DROPPED_HEADERS) baseHeaders.delete(name);
      }
      hop = { ...next, url: withoutOwnQuerySecrets(next.url, credentials) };
    }
  } catch (error) {
    if (error instanceof CallerError) throw error.error;
    // Errors after the headers leave `finalizeResponse` rewritten already; anything here came before them.
    const reason = stopped();
    throw withoutEchoedHost(
      rewriteError(
        error,
        hop?.index ?? 0,
        hop ? hostOf(hop.url) : '',
        reason && { reason, phase: 'connect' },
        hop?.url,
      ),
      sent,
    );
  }
}

/** A `fetch`-compatible function for clients that accept one; it takes a URL string or object, not a `Request`. */
export function createSafeFetch(options: SafeFetchOptions): typeof fetch {
  const guarded = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    if (typeof input !== 'string' && !(input instanceof URL)) {
      throw new SafeFetchError(
        'invalid_url',
        'Only a URL string or a URL object is accepted, not a Request',
        {
          hop: 0,
          phase: 'url',
          reason: 'request_object',
        },
      );
    }
    return safeFetch(input, init, options);
  };
  return guarded as typeof fetch;
}
