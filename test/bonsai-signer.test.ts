import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { bonsaiVerify } from '../src/bonsai.ts';
import { regularSigner } from '../tools/bonsai-signer.ts';

// The test-only signer must reproduce Bonsai 0.4.0's own regular-mode signatures byte for byte (signing is deterministic).
const KAT = JSON.parse(readFileSync(new URL('../vectors/bonsai_kat.json', import.meta.url), 'utf8')) as {
  cases: Array<{ name: string; valid: boolean; mode: string | null; secret?: string; pk_seed?: string; public_key: string; message: string; context: string; signature: string }>;
};

test('the test signer reproduces every regular-mode known-answer signature and public key exactly', () => {
  const regular = KAT.cases.filter((c) => c.valid && c.mode === 'regular' && c.secret && c.pk_seed);
  assert.ok(regular.length >= 7, `${regular.length} regular cases`);
  const keys = new Map<string, ReturnType<typeof regularSigner>>();
  for (const c of regular) {
    const k = `${c.secret}/${c.pk_seed}`;
    if (!keys.has(k)) keys.set(k, regularSigner(fromHex(c.secret!), fromHex(c.pk_seed!)));
    const signer = keys.get(k)!;
    assert.equal(toHex(signer.publicKey), c.public_key, c.name);
    const sig = signer.sign(fromHex(c.message), fromHex(c.context));
    assert.equal(toHex(sig), c.signature, c.name);
    assert.equal(bonsaiVerify(signer.publicKey, fromHex(c.message), fromHex(c.context), sig), true, c.name);
  }
});

test('a signature made over a 256-byte context is refused, though it is otherwise consistent', () => {
  const signer = regularSigner(fromHex('31'.repeat(40)), fromHex('13'.repeat(20)));
  const msg = fromHex('ab'.repeat(32));
  const ctx = new Uint8Array(256).fill(9);
  const sig = signer.sign(msg, ctx, true);
  assert.equal(bonsaiVerify(signer.publicKey, msg, ctx, sig), false);
  // The same construction at 255 bytes verifies, so the refusal is the length rule alone.
  assert.equal(bonsaiVerify(signer.publicKey, msg, ctx.subarray(0, 255), signer.sign(msg, ctx.subarray(0, 255))), true);
});
