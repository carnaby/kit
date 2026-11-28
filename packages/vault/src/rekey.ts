import type { Keyring } from './cipher.ts';
import type { SecretRow } from './resolver.ts';

export interface RekeyResult {
  /** Rows resealed under the current key; write `keyId` and `sealed` back to the row with this `id`. */
  updated: { id: string; keyId: string; sealed: string }[];
  /** Ids of rows that could not be opened (unknown key, damaged ciphertext or changed AAD); left untouched. */
  unreadable: string[];
}

/**
 * Reseals rows sealed under a previous key with the current one, keeping each row's AAD. Pure: the application reads
 * the rows, writes `updated` back in one transaction and decides what to do about `unreadable`. Rows already under
 * the current key are skipped. An error from `aadFor` propagates (a malformed row is not "unreadable").
 */
export function rekeyRows(
  rows: readonly SecretRow[],
  keyring: Keyring,
  aadFor: (row: SecretRow) => string,
): RekeyResult {
  const updated: RekeyResult['updated'] = [];
  const unreadable: string[] = [];
  for (const row of rows) {
    if (row.keyId === keyring.currentKeyId) {
      continue;
    }
    const aad = aadFor(row);
    const value = keyring.open(row.keyId, row.sealed, aad);
    if (value === null) {
      unreadable.push(row.id);
      continue;
    }
    const { keyId, sealed } = keyring.seal(value, aad);
    updated.push({ id: row.id, keyId, sealed });
  }
  return { updated, unreadable };
}
