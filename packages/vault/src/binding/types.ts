/** How an HTTP secret is attached to a request. Same literal as in `@carnaby/safe-fetch`, repeated here so this
 * module stays free of imports and runs in a browser. */
export type SecretPlacement = 'bearer' | 'header' | 'query';

/** Where an HTTP secret may be sent and how. Immutable after creation. */
export interface HttpSecretBinding {
  readonly kind: 'http';
  readonly origin: string;
  readonly pathPrefix: string;
  readonly placement: SecretPlacement;
  readonly paramName: string | null;
}

/** The only SMTP server and user an SMTP password may be sent to. */
export interface SmtpSecretBinding {
  readonly kind: 'smtp';
  readonly host: string;
  readonly port: number;
  readonly user: string;
}

export type SecretBinding = HttpSecretBinding | SmtpSecretBinding;

export const SECRET_VALUE_MAX = 4096;
/** Shortest value accepted for an HTTP secret. SMTP passwords are user-chosen and only need to be non-empty. */
export const SECRET_VALUE_MIN_HTTP = 8;
export const SECRET_PATH_PREFIX_MAX = 200;

/** Every code of a binding address that cannot be used. */
export const BINDING_INPUT_ISSUES = [
  'url_invalid',
  'scheme_not_allowed',
  'credentials_in_url',
  'query_or_fragment',
  'plain_http_not_allowed',
  'path_unsafe',
  'path_too_long',
] as const;
export type BindingInputIssue = (typeof BINDING_INPUT_ISSUES)[number];

const MESSAGES: Record<BindingInputIssue, string> = {
  url_invalid: 'The address is not a valid URL.',
  scheme_not_allowed: 'Only https addresses are allowed.',
  credentials_in_url: 'The address must not contain a user name or password.',
  query_or_fragment: 'The address must not contain a query or a fragment.',
  plain_http_not_allowed: 'Plain http is not allowed for this host.',
  path_unsafe: 'The path contains characters that a server could read differently.',
  path_too_long: 'The path is too long.',
};

/** Thrown for a binding address that cannot be used. The message is generic and never quotes the input. */
export class SecretBindingInputError extends Error {
  readonly code: BindingInputIssue;

  constructor(code: BindingInputIssue) {
    super(MESSAGES[code]);
    this.name = 'SecretBindingInputError';
    this.code = code;
  }
}
