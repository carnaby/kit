import type { CredentialProvider, HopGuard } from '@carnaby/safe-fetch';
import { describeRequestTarget, httpBindingMatches } from './binding/http.ts';
import { describeSecretBinding } from './binding/smtp.ts';
import type { HttpSecretBinding } from './binding/types.ts';
import { SecretBindingError } from './errors.ts';
import { rememberSecretValue, sanitize } from './redaction.ts';
import type { SecretResolver } from './resolver.ts';

/** A vault secret for `safeFetch`: resolved and checked against its binding on every hop, never cached. */
export function vaultHttpCredential<U>(options: {
  resolver: Pick<SecretResolver<U>, 'resolveForHttp'>;
  ref: string;
  use: U;
}): CredentialProvider {
  return (url) => options.resolver.resolveForHttp(options.ref, url.href, options.use);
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
  return async (url) => {
    if (!httpBindingMatches(options.binding, url.href).ok) {
      // A redirect target can echo the value sent on an earlier hop, which is remembered by then.
      throw new SecretBindingError(
        options.ref,
        sanitize(describeRequestTarget(url.href)),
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

/** For clients that attach the credential themselves (an LLM SDK): checks the binding on every hop. */
export function vaultBindingGuard<U>(options: {
  resolver: Pick<SecretResolver<U>, 'checkHttpUse'>;
  ref: string;
  use: U;
}): HopGuard {
  return (url) => options.resolver.checkHttpUse(options.ref, url.href, options.use);
}
