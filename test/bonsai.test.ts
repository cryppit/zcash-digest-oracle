import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { blake2b } from '@noble/hashes/blake2b';
import { fromHex, toHex } from '../src/bytes.ts';
import { bonsaiVerify, bonsaiTrace, PARAM_HASH, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from '../src/bonsai.ts';

// Bonsai (ZIP 274) verification, written from the ZIP text. The vectors are vectors/kat.json of valargroup/bonsai at tag
// zpq-blake2-160-v0.4.0 (the version Zakura 1.10.x uses), copied unchanged to vectors/bonsai_kat.json.
interface Case {
  name: string; valid: boolean; public_key: string; message: string; context: string; signature: string; mode: string | null;
  fors_leaves: number[] | null; hypertree_index: string | number | null; fors_public_key: string | null; layer_roots: string[] | null;
}
const KAT = JSON.parse(readFileSync(new URL('../vectors/bonsai_kat.json', import.meta.url), 'utf8')) as {
  public_key_bytes: number; signature_bytes: number; parameter_block: string; parameter_block_blake2b: string; cases: Case[];
};
const args = (c: Case) => [fromHex(c.public_key), fromHex(c.message), fromHex(c.context), fromHex(c.signature)] as const;

test('sizes and the parameter hash match the vector file and ZIP 274', () => {
  assert.equal(PUBLIC_KEY_BYTES, KAT.public_key_bytes);
  assert.equal(SIGNATURE_BYTES, KAT.signature_bytes);
  assert.equal(toHex(blake2b(fromHex(KAT.parameter_block))), KAT.parameter_block_blake2b);
  assert.equal(toHex(PARAM_HASH), KAT.parameter_block_blake2b);
});

test('all 36 Bonsai 0.4.0 known-answer cases give the expected verdict', () => {
  assert.equal(KAT.cases.length, 36);
  for (const c of KAT.cases) assert.equal(bonsaiVerify(...args(c)), c.valid, c.name);
  assert.equal(KAT.cases.filter((c) => c.valid).length, 11);
});

test('every valid case reproduces the recorded FORS leaves, position, FORS public key and layer roots', () => {
  let n = 0;
  for (const c of KAT.cases) {
    if (!c.valid || !c.fors_leaves) continue;
    const t = bonsaiTrace(...args(c));
    assert.ok(t, c.name);
    assert.deepEqual(t.forsLeaves, c.fors_leaves, c.name);
    assert.equal(t.position, Number(c.hypertree_index), c.name);
    assert.equal(toHex(t.forsPublicKey), c.fors_public_key, c.name);
    assert.deepEqual(t.layerRoots.map(toHex), c.layer_roots, c.name);
    n++;
  }
  assert.ok(n >= 10, `checked ${n} traces`);
});

test('the Zcash cases sign a 32-byte digest under the context ZcashT (ZIP 273)', () => {
  for (const name of ['zcash-digest-regular', 'zcash-digest-custody']) {
    const c = KAT.cases.find((x) => x.name === name)!;
    assert.equal(new TextDecoder().decode(fromHex(c.context)), 'ZcashT');
    assert.equal(fromHex(c.message).length, 32);
    assert.equal(bonsaiVerify(...args(c)), true);
  }
});

test('changing any one byte of a valid signature, key or message makes it invalid', () => {
  const c = KAT.cases.find((x) => x.name === 'zcash-digest-regular')!;
  const [pk, msg, ctx, sig] = args(c);
  for (let i = 0; i < sig.length; i++) {
    const s = sig.slice(); s[i] ^= 1 << (i % 8);
    assert.equal(bonsaiVerify(pk, msg, ctx, s), false, `signature byte ${i}`);
  }
  for (let i = 0; i < pk.length; i++) {
    const k = pk.slice(); k[i] ^= 1 << (i % 8);
    assert.equal(bonsaiVerify(k, msg, ctx, sig), false, `key byte ${i}`);
  }
  for (let i = 0; i < msg.length; i++) {
    const m = msg.slice(); m[i] ^= 1 << (i % 8);
    assert.equal(bonsaiVerify(pk, m, ctx, sig), false, `message byte ${i}`);
  }
});

test('wrong lengths and a context over 255 bytes are rejected', () => {
  const c = KAT.cases.find((x) => x.name === 'zcash-digest-regular')!;
  const [pk, msg, ctx, sig] = args(c);
  for (const n of [0, 1, 39, 41]) assert.equal(bonsaiVerify(new Uint8Array(n).map((_, i) => pk[i] ?? 0), msg, ctx, sig), false);
  for (const n of [0, 1, 7811, 7813]) assert.equal(bonsaiVerify(pk, msg, ctx, new Uint8Array(n).map((_, i) => sig[i] ?? 0)), false);
  assert.equal(bonsaiVerify(pk, msg, new Uint8Array(256), sig), false);
});
