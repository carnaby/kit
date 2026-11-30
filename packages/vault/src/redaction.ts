import { redactEcho } from '@carnaby/safe-fetch';

/** Shorter values would redact ordinary words and numbers. */
const MIN_REDACTION_LENGTH = 4;
const REDACTION_SET = Symbol.for('carnaby.vault.redaction-set.v1');

/**
 * One set per process, kept on `globalThis` under a registered symbol, so every copy of this module (bundled chunks,
 * duplicate installs) adds to and reads the same set. The property is not enumerable and cannot be replaced.
 */
function redactionSet(): Set<string> {
  const existing = (globalThis as Record<PropertyKey, unknown>)[REDACTION_SET];
  if (existing instanceof Set) {
    return existing as Set<string>;
  }
  const created = new Set<string>();
  Object.defineProperty(globalThis, REDACTION_SET, {
    value: created,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return created;
}

/**
 * Adds a value to the process redaction set; it is never removed (also after replace). The resolver and
 * `staticHttpCredential` call it for every value they decrypt or send, unless created with `rememberValues: false`.
 */
export function rememberSecretValue(value: string): void {
  if (value.length >= MIN_REDACTION_LENGTH) {
    redactionSet().add(value);
  }
}

/**
 * A copy of the values remembered so far in this process. A value kept out with `rememberValues: false` (a resolver or
 * `staticHttpCredential`) is not in it, unless something else added it.
 */
export function getResolvedSecretValues(): readonly string[] {
  return [...redactionSet()];
}

/**
 * Replaces every remembered value in `text`, in every spelling `redactEcho` knows. For the operator's own logs only,
 * never for text shown to a user of a multi-user app: it would confirm a guess of another user's value. A value kept
 * out with `rememberValues: false` (a resolver or `staticHttpCredential`) is left in `text`, unless something else
 * added it to the set.
 */
export function sanitize(text: string): string {
  return redactEcho(text, getResolvedSecretValues());
}
