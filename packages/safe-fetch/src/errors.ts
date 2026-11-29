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
 * from https:// to http://, `body` a redirect of a request with a body.
 */
export const SAFE_FETCH_ERROR_REASONS = [
  'malformed',
  'scheme',
  'credentials',
  'request_object',
  'bad_location',
  'downgrade',
  'body',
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

/**
 * The error of a failed request as a `SafeFetchError` that says only what kind of failure it was: client errors can
 * describe the request (its URL, a query secret, a header value), so none of their text, and no `cause`, is kept.
 * `hop` is the hop the failure happened on and `host` its host name (kept only for `blocked_address`). `stopped`
 * says the request's signal had fired, so the failure is that abort or timeout, whatever the client threw (the
 * caller's abort reason is never kept either). A `SafeFetchError` is returned as it is.
 */
export function rewriteError(
  error: unknown,
  hop: number,
  host: string,
  stopped?: { reason: StopReason; phase: SafeFetchPhase },
): SafeFetchError {
  if (error instanceof SafeFetchError) return error;
  if (stopped)
    return new SafeFetchError(stopped.reason, STOP_MESSAGES[stopped.reason], { hop, phase: stopped.phase });
  const codes = collectErrorCodes(error);
  if (codes.includes('EBLOCKED')) {
    return new SafeFetchError('blocked_address', BLOCKED_ADDRESS_MESSAGE, { hop, phase: 'dns', host });
  }
  if (codes.length > 0 && codes.every((code) => CONNECT_PHASE_CODES.has(code))) {
    return new SafeFetchError('connect_failed', 'Request failed', { hop, phase: 'connect' });
  }
  if (codes.some((code) => CONNECTION_LOST_CODES.has(code))) {
    return new SafeFetchError('connection_lost', 'Request failed', { hop, phase: 'response' });
  }
  return new SafeFetchError('failed', 'Request failed', { hop, phase: 'response' });
}
