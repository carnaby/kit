export type SafeFetchErrorCode =
  | 'invalid_url'
  | 'plain_http_not_allowed'
  | 'port_not_allowed'
  | 'blocked_address'
  | 'redirect_rejected'
  | 'too_many_redirects'
  | 'too_large'
  | 'timeout'
  | 'aborted'
  | 'connect_failed'
  | 'connection_lost'
  | 'failed';

/**
 * Where a request stopped: `url` the checks on an address before any connection, `dns` the DNS answer inside the
 * socket lookup, `connect` opening the connection, `response` the answer.
 */
export type SafeFetchPhase = 'url' | 'dns' | 'connect' | 'response';

export interface SafeFetchErrorDetails {
  hop: number;
  phase: SafeFetchPhase;
  host?: string;
}

/**
 * A refused or failed request, safe to log: a generic English message and never a `cause`, a URL or a value.
 * `hop` is 0 for the address the caller gave and counts the redirects after it. `host` (a name or an IP, without
 * path or query) is set for `blocked_address`, `plain_http_not_allowed` and `port_not_allowed`.
 */
export class SafeFetchError extends Error {
  readonly code: SafeFetchErrorCode;
  readonly hop: number;
  readonly phase: SafeFetchPhase;
  declare readonly host?: string;

  constructor(code: SafeFetchErrorCode, message: string, details: SafeFetchErrorDetails) {
    super(message);
    this.name = 'SafeFetchError';
    this.code = code;
    this.hop = details.hop;
    this.phase = details.phase;
    if (details.host !== undefined) this.host = details.host;
  }
}
