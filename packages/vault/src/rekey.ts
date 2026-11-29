import type { Keyring } from './cipher.ts';
import type { SecretRow } from './resolver.ts';

/** Why a row could not be resealed: its key is not in the keyring, the ciphertext does not open, or its AAD cannot be built. */
export const REKEY_UNREADABLE_REASONS = ['unknown_key', 'not_openable', 'bad_row'] as const;
export type RekeyUnreadableReason = (typeof REKEY_UNREADABLE_REASONS)[number];

export interface RekeyResult {
  /** Rows resealed under the current key; write `keyId` and `sealed` back to the row with this `id`. */
  updated: { id: string; fromKeyId: string; keyId: string; sealed: string }[];
  /** Rows that could not be resealed, each with its key and the reason; left untouched. */
  unreadable: { id: string; keyId: string; reason: RekeyUnreadableReason }[];
}

/**
 * Reseals rows sealed under a previous key with the current one, keeping each row's AAD. Pure: the application reads
 * the rows, writes `updated` back in one transaction and decides what to do about `unreadable`. Rows already under
 * the current key are skipped. A row is `unknown_key` when its key is not in the keyring (its AAD is not built),
 * `bad_row` when `aadFor` throws anything (the exception is dropped, it may quote the row) and `not_openable` when
 * the ciphertext does not open under the AAD.
 */
export function rekeyRows(
  rows: readonly SecretRow[],
  keyring: Keyring,
  aadFor: (row: SecretRow) => string,
): RekeyResult {
  const updated: RekeyResult['updated'] = [];
  const unreadable: RekeyResult['unreadable'] = [];
  for (const row of rows) {
    if (row.keyId === keyring.currentKeyId) {
      continue;
    }
    const fail = (reason: RekeyUnreadableReason): void => {
      unreadable.push({ id: row.id, keyId: row.keyId, reason });
    };
    if (!keyring.knows(row.keyId)) {
      fail('unknown_key');
      continue;
    }
    let aad: string;
    try {
      aad = aadFor(row);
    } catch {
      fail('bad_row');
      continue;
    }
    const value = keyring.open(row.keyId, row.sealed, aad);
    if (value === null) {
      fail('not_openable');
      continue;
    }
    const { keyId, sealed } = keyring.seal(value, aad);
    updated.push({ id: row.id, fromKeyId: row.keyId, keyId, sealed });
  }
  return { updated, unreadable };
}
