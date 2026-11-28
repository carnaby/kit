/**
 * The request loop: every hop is checked (URL, mode, guarded lookup), passed to the caller's guard and credential
 * providers, sent with its credentials attached here and nowhere else, and redirects are followed by hand so each
 * one goes through the same checks. Errors leave without a cause, a URL or a value.
 */
import { fetch as undiciFetch } from 'undici';
import { rewriteError, SafeFetchError } from './errors.ts';
import { checkUrl, dispatcherFor, type Hop, redirectTarget } from './hop.ts';
import type { PrivateHosts } from './private-hosts.ts';
import type { AttachableCredential, CredentialProvider, DnsResolver, HopGuard } from './types.ts';

const MAX_REDIRECTS = 3;
/** Like native fetch: the caller's own credentials never follow a redirect to another origin. */
const CROSS_ORIGIN_DROPPED_HEADERS = ['authorization', 'cookie', 'proxy-authorization'] as const;
const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);

type UndiciRequestInit = NonNullable<Parameters<typeof undiciFetch>[1]>;
type UndiciResponse = Awaited<ReturnType<typeof undiciFetch>>;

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
  limits?: 'strict' | 'streaming';
  maxBytes?: number;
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

/**
 * A caller limit that can only lower `cap`: rounded and clamped to [0, cap]. `undefined`, NaN and ±Infinity give
 * `undefined`, so the default applies and no bad value can lift a cap.
 */
function lowerOnly(requested: number | undefined, cap: number): number | undefined {
  if (requested === undefined || !Number.isFinite(requested)) return undefined;
  return Math.min(Math.max(Math.round(requested), 0), cap);
}

/** The request for one hop: a copy of the URL (plus query secrets) and the headers with the credentials. */
function attach(
  url: URL,
  base: Headers,
  credentials: readonly AttachableCredential[],
): { target: URL; headers: Record<string, string> } {
  const headers: Record<string, string> = {};
  base.forEach((value, name) => {
    headers[name] = value;
  });
  let search = url.search;
  for (const c of credentials) {
    if (c.placement === 'bearer') headers.authorization = `Bearer ${c.value}`;
    else if (c.placement === 'header') headers[(c.paramName ?? '').toLowerCase()] = c.value;
    else {
      // Appended as text, so the caller's own query string keeps its exact encoding.
      const pair = `${encodeURIComponent(c.paramName ?? '')}=${encodeURIComponent(c.value)}`;
      search = search ? `${search}&${pair}` : `?${pair}`;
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

/** A new global Response: never the undici one, and without `url` (it may carry a query secret). */
async function toResponse(response: UndiciResponse, method: string): Promise<Response> {
  const headers = new Headers();
  response.headers.forEach((value, name) => {
    // append, not set: each Set-Cookie arrives separately and must stay separate.
    headers.append(name, value);
  });
  const init = { status: response.status, statusText: response.statusText, headers };
  if (NULL_BODY_STATUSES.has(response.status) || method === 'HEAD') {
    await response.body?.cancel().catch(() => undefined);
    return new Response(null, init);
  }
  return new Response(response.body as unknown as ReadableStream<Uint8Array> | null, init);
}

const hostOf = (url: URL): string => url.hostname.replace(/^\[|\]$/g, '');

/**
 * Fetches a URL with the address checks on every hop, the caller's credentials attached only to the hops their
 * providers accept, and redirects followed by hand (at most 3, never for a request with a body). Errors thrown by
 * `beforeHop` or a credential provider leave unchanged; every other failure is a `SafeFetchError`.
 */
export async function safeFetch(
  input: string | URL,
  init: RequestInit | undefined,
  options: SafeFetchOptions,
): Promise<Response> {
  let hop: Hop | undefined;
  // Everything, option parsing included, runs inside the try: a bad option or header never escapes unrewritten.
  try {
    const request = init ?? {};
    const maxRedirects = lowerOnly(options.maxRedirects, MAX_REDIRECTS) ?? MAX_REDIRECTS;
    const method = (request.method ?? 'GET').toUpperCase();
    const canFollow = method === 'GET' || method === 'HEAD';
    const baseHeaders = new Headers(request.headers);
    if (options.userAgent !== undefined && !baseHeaders.has('user-agent')) {
      baseHeaders.set('user-agent', options.userAgent);
    }

    hop = checkUrl(input, options.privateHosts, 0);
    for (;;) {
      const current: Hop = hop;
      // Each hook gets its own copy: the checked URL is never handed out, so no hook can change where the hop goes.
      const checked = current.url.href;
      if (options.beforeHop) {
        const guard = options.beforeHop;
        await fromCaller(() => guard(new URL(checked)));
      }
      const credentials: AttachableCredential[] = [];
      for (const provider of options.credentials ?? []) {
        credentials.push(await fromCaller(() => provider(new URL(checked))));
      }
      const { target, headers } = attach(current.url, baseHeaders, credentials);
      const response = await undiciFetch(target, {
        method,
        headers,
        body: (request.body ?? undefined) as UndiciRequestInit['body'],
        redirect: 'manual',
        signal: request.signal ?? undefined,
        dispatcher: dispatcherFor(current.mode, options.privateHosts, options.dnsResolver),
        ...(isStreamBody(request.body) ? { duplex: 'half' as const } : {}),
      });
      const location = response.headers.get('location');
      if (response.status < 300 || response.status >= 400 || !location)
        return await toResponse(response, method);

      await response.body?.cancel().catch(() => undefined);
      if (!canFollow) {
        throw new SafeFetchError('redirect_rejected', 'A redirect of a request with a body is not followed', {
          hop: current.index,
          phase: 'response',
        });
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
    throw rewriteError(error, hop?.index ?? 0, hop ? hostOf(hop.url) : '');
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
        },
      );
    }
    return safeFetch(input, init, options);
  };
  return guarded as typeof fetch;
}
