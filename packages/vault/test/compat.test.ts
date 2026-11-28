import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { Keyring, type SecretBinding, secretRowAad, secretsKeyId } from '../src/index.ts';

/**
 * `fixtures/sealed-v2.json` was sealed by the reference implementation this package was ported from, with its two
 * label strings replaced by `example-*` and two freshly generated test keys (never real ones). Opening every case
 * proves the same key ids, AAD layout and `v2.<iv>.<tag>.<ct>` format, byte for byte.
 */
interface Fixture {
  keyIdLabel: string;
  aadLabel: string;
  currentKey: string;
  previousKey: string;
  currentKeyId: string;
  previousKeyId: string;
  cases: {
    id: string;
    ref: string;
    binding: SecretBinding;
    keyId: string;
    sealed: string;
    plaintext: string;
  }[];
}

const fx = JSON.parse(readFileSync(new URL('./fixtures/sealed-v2.json', import.meta.url), 'utf8')) as Fixture;
const b64 = (text: string): Buffer => Buffer.from(text, 'base64');

describe('format compatibility with the reference implementation', () => {
  it('covers http (bearer, header, query) and smtp under the current key and http under the previous one', () => {
    const current = fx.cases.filter((c) => c.keyId === fx.currentKeyId);
    expect(
      current.map((c) => (c.binding.kind === 'http' ? c.binding.placement : c.binding.kind)).sort(),
    ).toEqual(['bearer', 'header', 'query', 'smtp']);
    expect(fx.cases.filter((c) => c.keyId === fx.previousKeyId).map((c) => c.binding.kind)).toEqual(['http']);
  });

  it('computes the same key ids', () => {
    expect(secretsKeyId(b64(fx.currentKey), fx.keyIdLabel)).toBe(fx.currentKeyId);
    expect(secretsKeyId(b64(fx.previousKey), fx.keyIdLabel)).toBe(fx.previousKeyId);
  });

  it('opens every case sealed by the reference implementation', () => {
    const kr = new Keyring({
      current: b64(fx.currentKey),
      previous: [b64(fx.previousKey)],
      keyIdLabel: fx.keyIdLabel,
    });
    expect(kr.currentKeyId).toBe(fx.currentKeyId);
    expect(kr.previousKeyIds).toEqual([fx.previousKeyId]);
    for (const c of fx.cases) {
      expect(
        kr.open(
          c.keyId,
          c.sealed,
          secretRowAad({ label: fx.aadLabel, id: c.id, ref: c.ref, binding: c.binding }),
        ),
      ).toBe(c.plaintext);
    }
  });

  it('opens nothing with an owner in the AAD or another label', () => {
    const kr = new Keyring({
      current: b64(fx.currentKey),
      previous: [b64(fx.previousKey)],
      keyIdLabel: fx.keyIdLabel,
    });
    for (const c of fx.cases) {
      const row = { label: fx.aadLabel, id: c.id, ref: c.ref, binding: c.binding };
      expect(kr.open(c.keyId, c.sealed, secretRowAad({ ...row, owner: 'u1' }))).toBeNull();
      expect(kr.open(c.keyId, c.sealed, secretRowAad({ ...row, label: 'app-secret-v1' }))).toBeNull();
    }
  });
});
