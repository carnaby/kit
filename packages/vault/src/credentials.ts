import type { CredentialProvider, HopGuard } from '@carnaby/safe-fetch';
import { describeRequestTarget, httpBindingMatches } from './binding/http.ts';
import { describeSecretBinding } from './binding/smtp.ts';
import type { HttpSecretBinding } from './binding/types.ts';
import { SecretBindingError } from './errors.ts';
import { rememberSecretValue } from './redaction.ts';
import type { SecretResolver } from './resolver.ts';

/**
 * A vault secret for `safeFetch`: resolved and checked against its binding on every hop, never cached. A refused
 * target is redacted with the hop's redactor only (nothing without a hop).
 */
export function vaultHttpCredential<U>(options: {
  resolver: Pick<SecretResolver<U>, 'resolveForHttp'>;
  ref: string;
  use: U;
}): CredentialProvider {
  return (url, hop) =>
    options.resolver.resolveForHttp(options.ref, url.href, options.use, { redact: hop?.redact });
}

/**
 * A value that lives outside the vault (an environment variable, a legacy settings column) sent only inside
 * `binding`: checked on every hop like a vault secret, so a redirect never carries it to another target. Once it
 * matched, it joins the process redaction set like a decrypted value.
 */
export function staticHttpCredential(options: {
  ref: string;
  value: string;
  binding: HttpSecretBinding;
}): CredentialProvider {
  return async (url, hop) => {
    if (!httpBindingMatches(options.binding, url.href).ok) {
      // A redirect target can echo a value sent on an earlier hop of this request: the hop's redactor knows those.
      const target = describeRequestTarget(url.href);
      throw new SecretBindingError(
        options.ref,
        hop?.redact ? hop.redact(target) : target,
        describeSecretBinding(options.binding),
      );
    }
    rememberSecretValue(options.value);
    return {
      placement: options.binding.placement,
      paramName: options.binding.paramName,
      value: options.value,
    };
  };
}

/**
 * For clients that attach the credential themselves (an LLM SDK): checks the binding on every hop. The key the client
 * attaches is unknown to the hop's redactor unless the caller names it in `SafeFetchOptions.redactValues`.
 */
export function vaultBindingGuard<U>(options: {
  resolver: Pick<SecretResolver<U>, 'checkHttpUse'>;
  ref: string;
  use: U;
}): HopGuard {
  return (url, hop) =>
    options.resolver.checkHttpUse(options.ref, url.href, options.use, { redact: hop?.redact });
}
