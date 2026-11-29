import { unsafePath } from './path.ts';
import { type HttpSecretBinding, SECRET_PATH_PREFIX_MAX, SecretBindingInputError } from './types.ts';

export function parseUrl(raw: string): URL | null {
  try {
    return new globalThis.URL(raw);
  } catch {
    return null;
  }
}

export interface ParseHttpBindingOptions {
  /** Whether a plain `http://` binding to this host and port may be created. Absent means never. */
  allowPlainHttp?: (host: string, port: number) => boolean;
}

/** Parses the address a secret is bound to into the immutable origin and a path prefix ending in "/". */
export function parseHttpBindingUrl(
  input: string,
  options: ParseHttpBindingOptions = {},
): { origin: string; pathPrefix: string } {
  const raw = input.trim();
  const url = parseUrl(raw);
  if (!url) {
    throw new SecretBindingInputError('url_invalid');
  }
  const plain = url.protocol === 'http:';
  if (url.protocol !== 'https:' && !plain) {
    throw new SecretBindingInputError('scheme_not_allowed');
  }
  if (url.username || url.password) {
    throw new SecretBindingInputError('credentials_in_url');
  }
  // An empty "?" or "#" leaves search and hash empty, so look at the input as well.
  if (url.search || url.hash || /[?#]/.test(raw)) {
    throw new SecretBindingInputError('query_or_fragment');
  }
  if (plain) {
    const port = url.port ? Number(url.port) : 80;
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (!options.allowPlainHttp?.(host, port)) {
      throw new SecretBindingInputError('plain_http_not_allowed');
    }
  }
  if (unsafePath(url.pathname)) {
    throw new SecretBindingInputError('path_unsafe');
  }
  const pathPrefix = url.pathname.endsWith('/') ? url.pathname : `${url.pathname}/`;
  if (pathPrefix.length > SECRET_PATH_PREFIX_MAX) {
    throw new SecretBindingInputError('path_too_long');
  }
  return { origin: url.origin, pathPrefix };
}

/** Every reason `httpBindingMatches` can refuse a URL. */
export const HTTP_BINDING_MISMATCHES = ['origin', 'path', 'encoding', 'param'] as const;
export type HttpBindingMismatch = (typeof HTTP_BINDING_MISMATCHES)[number];

/** Whether a request to `url` may carry a secret with this binding. Checked on every hop. */
export function httpBindingMatches(
  binding: Pick<HttpSecretBinding, 'origin' | 'pathPrefix' | 'placement' | 'paramName'>,
  url: string,
): { ok: true } | { ok: false; reason: HttpBindingMismatch } {
  const parsed = parseUrl(url);
  if (!parsed) {
    return { ok: false, reason: 'origin' };
  }
  // Comparing parsed origins normalizes case and IDN; a trailing-dot host differs and therefore fails closed.
  if (parsed.origin !== binding.origin || parsed.username || parsed.password) {
    return { ok: false, reason: 'origin' };
  }
  const path = parsed.pathname;
  if (binding.pathPrefix !== '/' && unsafePath(path)) {
    return { ok: false, reason: 'encoding' };
  }
  // The exact path the prefix was made from ("/v1/orders" for "/v1/orders/") is the address the user typed.
  if (!path.startsWith(binding.pathPrefix) && `${path}/` !== binding.pathPrefix) {
    return { ok: false, reason: 'path' };
  }
  if (binding.placement === 'query' && binding.paramName) {
    // A request must not shadow or duplicate the secret's parameter. Servers differ on case, so ignore it.
    const name = binding.paramName.toLowerCase();
    for (const key of parsed.searchParams.keys()) {
      if (key.toLowerCase() === name) {
        return { ok: false, reason: 'param' };
      }
    }
  }
  return { ok: true };
}

/** Origin and path without query or fragment: safe to log and to show in errors. */
export function describeRequestTarget(url: string): string {
  const parsed = parseUrl(url);
  return parsed ? `${parsed.origin}${parsed.pathname}` : '(invalid URL)';
}
