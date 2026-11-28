import type { SecretBinding, SmtpSecretBinding } from './types.ts';

function normalizeSmtpHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, '');
}

/** Host is compared case-insensitively and without a trailing dot; port and user exactly. */
export function smtpBindingMatches(
  binding: SmtpSecretBinding,
  target: { host: string; port: number; user: string | undefined },
): boolean {
  return (
    normalizeSmtpHost(binding.host) === normalizeSmtpHost(target.host) &&
    binding.port === target.port &&
    binding.user === (target.user?.trim() ?? '')
  );
}

/** "http · https://api.example.com/v1/ · bearer" or "smtp · user@host:587". */
export function describeSecretBinding(binding: SecretBinding): string {
  if (binding.kind === 'smtp') {
    return `smtp · ${binding.user}@${binding.host}:${binding.port}`;
  }
  const how =
    binding.placement === 'bearer' ? 'bearer' : `${binding.placement} ${binding.paramName ?? ''}`.trim();
  return `http · ${binding.origin}${binding.pathPrefix} · ${how}`;
}
