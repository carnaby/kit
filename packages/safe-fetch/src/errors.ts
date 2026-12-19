export const SAFE_FETCH_ERROR_CODES = [
  'invalid_url',
  'plain_http_not_allowed',
  'port_not_allowed',
  'blocked_address',
  'redirect_rejected',
  'too_many_redirects',
  'too_large',
  'timeout',
  'aborted',
  'connect_failed',
  'connection_lost',
  'unsupported_encoding',
  'failed',
] as const;
export type SafeFetchErrorCode = (typeof SAFE_FETCH_ERROR_CODES)[number];

/**
 * Where a request stopped: `url` the checks on an address before any connection, `dns` the DNS answer inside the
 * socket lookup, `connect` opening the connection, `response` the answer. For `timeout` and `aborted`, `response`
 * means the headers had arrived (the body was being read) and `connect` anything before them.
 */
export const SAFE_FETCH_PHASES = ['url', 'dns', 'connect', 'response'] as const;
export type SafeFetchPhase = (typeof SAFE_FETCH_PHASES)[number];

/**
 * Why an `invalid_url` or `redirect_rejected` request was refused: `malformed` an address that does not parse,
 * `scheme` one that is not http(s), `credentials` one with a user name or password, `request_object` a `Request`
 * given instead of a URL; on a redirect, `bad_location` a `Location` that does not parse, `downgrade` a redirect
 * from https:// to http://, `method` a redirect of a request that is not GET or HEAD.
 */
export const SAFE_FETCH_ERROR_REASONS = [
  'malformed',
  'scheme',
  'credentials',
  'request_object',
  'bad_location',
  'downgrade',
  'method',
] as const;
export type SafeFetchErrorReason = (typeof SAFE_FETCH_ERROR_REASONS)[number];

export interface SafeFetchErrorDetails {
  hop: number;
  phase: SafeFetchPhase;
  host?: string;
  reason?: SafeFetchErrorReason;
}

/**
 * A refused or failed request, safe to log: a generic English message and never a `cause`, a URL or a value.
 * `hop` is 0 for the address the caller gave and counts the redirects after it. `host` (a name or an IP, without
 * path or query) is set for `blocked_address`, `plain_http_not_allowed` and `port_not_allowed`; on a redirect hop, a
 * credential value sent on an earlier hop is redacted from it. `reason` is set for `invalid_url` and
 * `redirect_rejected` only.
 */
export class SafeFetchError extends Error {
  readonly code: SafeFetchErrorCode;
  readonly hop: number;
  readonly phase: SafeFetchPhase;
  declare readonly host?: string;
  declare readonly reason?: SafeFetchErrorReason;

  constructor(code: SafeFetchErrorCode, message: string, details: SafeFetchErrorDetails) {
    super(message);
    this.name = 'SafeFetchError';
    this.code = code;
    this.hop = details.hop;
    this.phase = details.phase;
    if (details.host !== undefined) this.host = details.host;
    if (details.reason !== undefined) this.reason = details.reason;
  }
}

export const BLOCKED_ADDRESS_MESSAGE = 'Address is in a private or local network';
export const PLAIN_HTTP_MESSAGE = 'Plain http:// is allowed only for listed private hosts';
/** The code of the error the agent's interceptor aborts a response with when its body is deflate-encoded. */
export const UNSUPPORTED_ENCODING_CODE = 'ECARNABY_UNSUPPORTED_ENCODING';
export const UNSUPPORTED_ENCODING_MESSAGE =
  'The response uses a content encoding that is not accepted (deflate)';
export const PORT_MESSAGE =
  'Only the default HTTPS port is allowed, other ports only for hosts listed with them';

/** Codes that mean no connection was opened, so nothing reached the server. */
const CONNECT_PHASE_CODES = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
]);
/** A connection that opened and then broke: the request may or may not have reached the server. */
const CONNECTION_LOST_CODES = new Set([
  'ECONNRESET',
  'EPIPE',
  'ETIMEDOUT',
  'UND_ERR_SOCKET',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);

/** What stopped a request through its signal: the caller's abort or our own timeout. */
export type StopReason = 'aborted' | 'timeout';

const STOP_MESSAGES: Readonly<Record<StopReason, string>> = {
  aborted: 'Request aborted',
  timeout: 'Request timed out',
};

/** Every string `code` on an error, its `cause` chain and its aggregated `errors`, a few levels deep. */
function collectErrorCodes(error: unknown, depth = 0): string[] {
  if (depth > 4 || typeof error !== 'object' || error === null) return [];
  const record = error as { code?: unknown; cause?: unknown; errors?: unknown };
  const own = typeof record.code === 'string' ? [record.code] : [];
  const nested = Array.isArray(record.errors) ? record.errors : [];
  return [
    ...own,
    ...collectErrorCodes(record.cause, depth + 1),
    ...nested.flatMap((item: unknown) => collectErrorCodes(item, depth + 1)),
  ];
}

/** The lookup error that refused an answer (code `EBLOCKED`), found in an error's `cause` chain or aggregated errors. */
function findBlocked(error: unknown, depth = 0): { onlyPublic?: unknown } | undefined {
  if (depth > 4 || typeof error !== 'object' || error === null) return undefined;
  const record = error as { code?: unknown; cause?: unknown; errors?: unknown; onlyPublic?: unknown };
  if (record.code === 'EBLOCKED') return record;
  const nested = Array.isArray(record.errors) ? record.errors : [];
  for (const next of [record.cause, ...nested]) {
    const found = findBlocked(next, depth + 1);
    if (found) return found;
  }
  return undefined;
}

/**
 * The error of a failed request as a `SafeFetchError` that says only what kind of failure it was: client errors can
 * describe the request (its URL, a query secret, a header value), so none of their text, and no `cause`, is kept.
 * `hop` is the hop the failure happened on and `host` its host name (kept only for `blocked_address`, `plain_http_not_allowed` and `port_not_allowed`). `stopped`
 * says the request's signal had fired, so the failure is that abort or timeout, whatever the client threw (the
 * caller's abort reason is never kept either). `url` is the URL of the hop: when the lookup refused an answer of
 * public addresses only (`onlyPublic`), the scheme or port of that URL is what kept them out, so the error is
 * `plain_http_not_allowed` or `port_not_allowed` instead of `blocked_address`. A `SafeFetchError` is returned as
 * it is.
 */
export function rewriteError(
  error: unknown,
  hop: number,
  host: string,
  stopped?: { reason: StopReason; phase: SafeFetchPhase },
  url?: URL,
): SafeFetchError {
  if (error instanceof SafeFetchError) return error;
  if (stopped)
    return new SafeFetchError(stopped.reason, STOP_MESSAGES[stopped.reason], { hop, phase: stopped.phase });
  const codes = collectErrorCodes(error);
  if (codes.includes('EBLOCKED')) {
    if (url && findBlocked(error)?.onlyPublic === true) {
      return url.protocol === 'http:'
        ? new SafeFetchError('plain_http_not_allowed', PLAIN_HTTP_MESSAGE, { hop, phase: 'dns', host })
        : new SafeFetchError('port_not_allowed', PORT_MESSAGE, { hop, phase: 'dns', host });
    }
    return new SafeFetchError('blocked_address', BLOCKED_ADDRESS_MESSAGE, { hop, phase: 'dns', host });
  }
  if (codes.includes(UNSUPPORTED_ENCODING_CODE)) {
    return new SafeFetchError('unsupported_encoding', UNSUPPORTED_ENCODING_MESSAGE, {
      hop,
      phase: 'response',
    });
  }
  if (codes.length > 0 && codes.every((code) => CONNECT_PHASE_CODES.has(code))) {
    return new SafeFetchError('connect_failed', 'Request failed', { hop, phase: 'connect' });
  }
  if (codes.some((code) => CONNECTION_LOST_CODES.has(code))) {
    return new SafeFetchError('connection_lost', 'Request failed', { hop, phase: 'response' });
  }
  return new SafeFetchError('failed', 'Request failed', { hop, phase: 'response' });
}
