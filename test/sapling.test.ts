import { test } from 'node:test';
import assert from 'node:assert/strict';
import { jubjub, jubjub_findGroupHash } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import { redJubjubVerify } from '../src/sapling.ts';

const enc = new TextEncoder();
const r = jubjub.CURVE.n;
const R_BASE = jubjub_findGroupHash(enc.encode('r'), enc.encode('Zcash_cv'));
const le = (x: bigint, n = 32) => { const b = new Uint8Array(n); for (let i = 0; i < n; i++, x >>= 8n) b[i] = Number(x & 0xffn); return b; };
const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);

/** Sign as RedJubjub with an explicit nonce point offset (to build edge cases). */
function sign(sk: bigint, msg: Uint8Array, nonce: bigint, offset = jubjub.Point.ZERO) {
  const vk = R_BASE.multiply(sk);
  const Rsig = R_BASE.multiply(nonce).add(offset);
  const rBar = Rsig.toBytes();
  const c = leInt(blake2b(new Uint8Array([...rBar, ...vk.toBytes(), ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedJubjubH') })) % r;
  const S = (nonce + c * sk) % r;
  return { vk, sig: new Uint8Array([...rBar, ...le(S)]) };
}
const MSG = new Uint8Array(32).fill(7);

test('RedJubjub: a signature made with our own key verifies; a different message does not', () => {
  const { vk, sig } = sign(12345n, MSG, 999n);
  assert.equal(redJubjubVerify(R_BASE, vk, sig, MSG), true);
  assert.equal(redJubjubVerify(R_BASE, vk, sig, new Uint8Array(32)), false);
});

test('RedJubjub: validation is cofactored, so a small-order component in R is accepted (protocol spec § 5.4.7)', () => {
  const T = jubjub.Point.fromAffine({ x: 0n, y: jubjub.CURVE.Fp.ORDER - 1n }); // the point of order 2
  assert.ok(T.multiplyUnsafe(2n).equals(jubjub.Point.ZERO) && !T.equals(jubjub.Point.ZERO));
  const { vk, sig } = sign(12345n, MSG, 999n, T);
  assert.equal(redJubjubVerify(R_BASE, vk, sig, MSG), true);
});

test('RedJubjub: an undecodable R or a wrong-length signature is invalid', () => {
  const { vk, sig } = sign(12345n, MSG, 999n);
  const bad = sig.slice(); bad.set(new Uint8Array(32).fill(0xff), 0);
  assert.equal(redJubjubVerify(R_BASE, vk, bad, MSG), false);
  assert.equal(redJubjubVerify(R_BASE, vk, sig.subarray(0, 63), MSG), false);
});
