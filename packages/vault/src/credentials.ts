import type { CredentialProvider, HopContext, HopGuard } from '@carnaby/safe-fetch';
import { describeRequestTarget, httpBindingMatches } from './binding/http.ts';
import { describeSecretBinding } from './binding/smtp.ts';
import type { HttpSecretBinding } from './binding/types.ts';
import { SecretBindingError } from './errors.ts';
import { rememberSecretValue } from './redaction.ts';
import type { SecretResolver } from './resolver.ts';

/**
 * A vault secret for `safeFetch`: resolved and checked against its binding on every hop, never cached. A refused
 * target is redacted with the hop's redactor only (nothing without a hop). A wrapper given as `resolver` must pass the
 * fourth argument (`options`, with that redactor) on: TypeScript accepts one that drops it, and nothing fails then.
 */
export function vaultHttpCredential<U>(options: {
  resolver: Pick<SecretResolver<U>, 'resolveForHttp'>;
  ref: string;
  use: U;
}): CredentialProvider {
  return (url, hop) =>
    options.resolver.resolveForHttp(options.ref, url.href, options.use, { redact: hopRedactor(hop) });
}

/**
 * A value that lives outside the vault (an environment variable, a legacy settings column) sent only inside
 * `binding`: checked on every hop like a vault secret, so a redirect never carries it to another target. Once it
 * matched, it joins the process redaction set like a decrypted value, unless `rememberValue` is false.
 */
export function staticHttpCredential(options: {
  ref: string;
  value: string;
  binding: HttpSecretBinding;
  /** Add the value to the process redaction set once it matched; default true (see `rememberValues` of the resolver). */
  rememberValue?: boolean;
}): CredentialProvider {
  return async (url, hop) => {
    if (!httpBindingMatches(options.binding, url.href).ok) {
      // A redirect target can echo a value sent on an earlier hop of this request: the hop's redactor knows those.
      const target = describeRequestTarget(url.href);
      const redact = hopRedactor(hop);
      throw new SecretBindingError(
        options.ref,
        redact ? redact(target) : target,
        describeSecretBinding(options.binding),
      );
    }
    if (options.rememberValue !== false) {
      rememberSecretValue(options.value);
    }
    return {
      placement: options.binding.placement,
      paramName: options.binding.paramName,
      value: options.value,
    };
  };
}

/**
 * For clients that attach the credential themselves (an LLM SDK): checks the binding on every hop. The key the client
 * attaches is unknown to the hop's redactor unless the caller names it in `SafeFetchOptions.redactValues`;
 * `vaultSdkCredential` returns this guard together with that list. A wrapper given as `resolver` must pass the fourth
 * argument of `checkHttpUse` (`options`) on.
 */
export function vaultBindingGuard<U>(options: {
  resolver: Pick<SecretResolver<U>, 'checkHttpUse'>;
  ref: string;
  use: U;
}): HopGuard {
  return (url, hop) =>
    options.resolver.checkHttpUse(options.ref, url.href, options.use, { redact: hopRedactor(hop) });
}

/**
 * A key that a client attaches itself (an LLM SDK), resolved once for `url`, the address the client will call: the
 * binding is checked and the use recorded there, and the target of a refusal is not redacted (it is the caller's
 * own URL). It comes with what `createSafeFetch` needs so the redaction cannot be forgotten: `beforeHop` checks the
 * binding on every hop, and `redactValues` names the key, so an echo of it is redacted from the response and from
 * a redirect hop's errors and audit.
 */
export async function vaultSdkCredential<U>(options: {
  resolver: Pick<SecretResolver<U>, 'resolveForHttp' | 'checkHttpUse'>;
  ref: string;
  use: U;
  /** The address the SDK will call; the key is resolved for it (binding check, recordUse). */
  url: string;
}): Promise<{ value: string; beforeHop: HopGuard; redactValues: readonly string[] }> {
  const { resolver, ref, use, url } = options;
  const { value } = await resolver.resolveForHttp(ref, url, use);
  return { value, beforeHop: vaultBindingGuard({ resolver, ref, use }), redactValues: [value] };
}

/** The hop's redactor called on its context, so a `redact` that needs its `this` keeps it; none without a hop. */
function hopRedactor(hop: HopContext | undefined): ((text: string) => string) | undefined {
  return hop ? (text) => hop.redact(text) : undefined;
}
