import { hasControlCharacter } from './path.ts';
import { SECRET_VALUE_MAX, SECRET_VALUE_MIN_HTTP, type SecretPlacement } from './types.ts';

/** Every code `secretParamIssue` can return. */
export const SECRET_PARAM_ISSUES = [
  'param_not_allowed',
  'param_missing',
  'header_name_invalid',
  'header_reserved',
  'query_name_invalid',
] as const;
export type ParamIssue = (typeof SECRET_PARAM_ISSUES)[number];

/** Every code `secretValueIssue` can return. */
export const SECRET_VALUE_ISSUES = [
  'value_empty',
  'value_too_long',
  'value_too_short',
  'value_control_chars',
  'value_not_printable_ascii',
  'value_bearer_prefix',
] as const;
export type ValueIssue = (typeof SECRET_VALUE_ISSUES)[number];

const HEADER_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
const QUERY_NAME = /^[A-Za-z0-9_.~-]{1,64}$/;
const RESERVED_HEADERS: ReadonlySet<string> = new Set([
  'host',
  'connection',
  'content-length',
  'content-type',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'keep-alive',
  'accept',
  'user-agent',
  'cookie',
  'set-cookie',
  'authorization',
]);

/** Checks the header or query parameter name for a placement; returns a code, or null when valid. */
export function secretParamIssue(
  placement: SecretPlacement,
  paramName: string | null | undefined,
): ParamIssue | null {
  if (placement === 'bearer') {
    return paramName ? 'param_not_allowed' : null;
  }
  if (!paramName) {
    return 'param_missing';
  }
  if (placement === 'header') {
    if (!HEADER_TOKEN.test(paramName)) {
      return 'header_name_invalid';
    }
    const lower = paramName.toLowerCase();
    if (RESERVED_HEADERS.has(lower) || lower.startsWith('proxy-') || lower.startsWith('sec-')) {
      return 'header_reserved';
    }
    return null;
  }
  return QUERY_NAME.test(paramName) ? null : 'query_name_invalid';
}

function isPrintableAscii(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) {
      return false;
    }
  }
  return true;
}

/** Validates a secret value. The result is a code; the value is never repeated. */
export function secretValueIssue(
  value: string,
  target: { kind: 'smtp' } | { kind: 'http'; placement: SecretPlacement },
): ValueIssue | null {
  if (value.length === 0) {
    return 'value_empty';
  }
  if (value.length > SECRET_VALUE_MAX) {
    return 'value_too_long';
  }
  if (target.kind === 'http' && value.length < SECRET_VALUE_MIN_HTTP) {
    return 'value_too_short';
  }
  if (hasControlCharacter(value)) {
    return 'value_control_chars';
  }
  if (target.kind === 'http') {
    if (!isPrintableAscii(value)) {
      return 'value_not_printable_ascii';
    }
    if (target.placement === 'bearer' && /^bearer\s/i.test(value)) {
      return 'value_bearer_prefix';
    }
  }
  return null;
}
