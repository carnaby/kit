import type { Keyring } from '../cipher.ts';

/**
 * Seals `plaintext` under `aad` and checks that it opens under `aad` and under none of `otherAads` (a row with
 * another id, reference, owner or binding field). Throws a plain `Error` naming the index of the AAD that opened it,
 * never the plaintext. An empty list, or one that repeats `aad`, would prove nothing and throws too.
 */
export function assertAadBound(
  keyring: Keyring,
  plaintext: string,
  aad: string,
  otherAads: readonly string[],
): void {
  if (otherAads.length === 0) {
    throw new Error('assertAadBound needs at least one other AAD');
  }
  const { keyId, sealed } = keyring.seal(plaintext, aad);
  if (keyring.open(keyId, sealed, aad) !== plaintext) {
    throw new Error('The sealed value does not open under its own AAD');
  }
  otherAads.forEach((other, index) => {
    if (other === aad) {
      throw new Error(`other AAD ${index} is the same as the original AAD, so it proves nothing`);
    }
    if (keyring.open(keyId, sealed, other) !== null || keyring.openAny(sealed, other) !== null) {
      throw new Error(`The sealed value opens under other AAD ${index}`);
    }
  });
}
