import type { SecretBinding } from './binding/types.ts';

export interface SecretRowAadFields {
  /** Domain label of the application's secret rows; keep it stable, every sealed value depends on it. */
  label: string;
  /** Row id. */
  id: string;
  /** The reference the application looks the secret up by. */
  ref: string;
  /** Owner of the row when one table holds secrets of several users. */
  owner?: string;
  binding: SecretBinding;
}

function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * AAD of a vault row: copying a sealed value to another row or binding makes it unreadable. Fields are joined with
 * `\n`: label, id, [owner], ref, kind, origin, pathPrefix, placement, paramName, smtpHost, smtpPort, smtpUser; the
 * other kind's fields are empty. Without an owner the layout matches the reference implementation byte for byte.
 * A field with a control character or a lone surrogate is refused, so no value can shift or alias the others.
 */
export function secretRowAad({ label, id, ref, owner, binding }: SecretRowAadFields): string {
  let bindingFields: string[];
  if (binding.kind === 'http') {
    bindingFields = [
      binding.origin,
      binding.pathPrefix,
      binding.placement,
      binding.paramName ?? '',
      '',
      '',
      '',
    ];
  } else if (binding.kind === 'smtp') {
    bindingFields = ['', '', '', '', binding.host, String(binding.port), binding.user];
  } else {
    throw new TypeError('Unknown secret binding kind');
  }
  const fields = [label, id, ...(owner === undefined ? [] : [owner]), ref, binding.kind, ...bindingFields];
  for (const field of fields) {
    if (hasControlCharacter(field)) {
      throw new TypeError('AAD field contains a control character');
    }
    // A lone surrogate is encoded as U+FFFD, so two different fields could give the same AAD bytes.
    if (!field.isWellFormed()) {
      throw new TypeError('AAD field is not well-formed Unicode');
    }
  }
  return fields.join('\n');
}
