import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pallas } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import { toHex } from '../src/bytes.ts';
import {
  groupHashPallas, orchardGenerators, pallasFromBytes, pallasToBytes, redPallasVerify, verifyOrchardBinding, verifyOrchardSpendAuth,
} from '../src/orchard.ts';

const enc = new TextEncoder();
const P = pallas.Point.Fp.ORDER;
const Q = pallas.CURVE.n;
const le = (x: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) b[i] = Number(x & 0xffn); return b; };
const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);

interface Gen { name: string; domain: string; message: string; x: string; y: string }
const gens = (JSON.parse(readFileSync(new URL('../vectors/orchard_generators.json', import.meta.url), 'utf8')) as { generators: Gen[] }).generators;

for (const g of gens) {
  test(`GroupHash^P("${g.domain}", "${g.message}") equals the Orchard crate's hard-coded ${g.name}`, () => {
    const a = groupHashPallas(g.domain, enc.encode(g.message)).toAffine();
    assert.equal(toHex(le(a.x)), g.x);
    assert.equal(toHex(le(a.y)), g.y);
  });
}

test('orchardGenerators() are G, V and R', () => {
  const { G, V, R } = orchardGenerators();
  for (const [pt, g] of [[G, gens[0]], [V, gens[1]], [R, gens[2]]] as const) assert.equal(toHex(le(pt.toAffine().x)), g.x);
});

test('Pallas encoding: x little-endian with the parity of y in bit 255; round trip', () => {
  const { G } = orchardGenerators();
  const a = G.toAffine();
  const b = pallasToBytes(G);
  const x = le(a.x); x[31] |= Number(a.y & 1n) << 7;
  assert.equal(toHex(b), toHex(x));
  assert.ok(pallasFromBytes(b)!.equals(G));
  const neg = b.slice(); neg[31] ^= 0x80;
  assert.ok(pallasFromBytes(neg)!.equals(G.negate()));
});

test('Pallas encoding: all-zero bytes are the identity, and the identity encodes as zeros', () => {
  assert.ok(pallasFromBytes(new Uint8Array(32))!.equals(pallas.Point.ZERO));
  assert.equal(toHex(pallasToBytes(pallas.Point.ZERO)), '00'.repeat(32));
});

test('Pallas encoding: a non-canonical x (x + p) and an x not on the curve are rejected', () => {
  const { G } = orchardGenerators();
  const a = G.toAffine();
  const nc = le(a.x + P); nc[31] |= Number(a.y & 1n) << 7;
  assert.ok(a.x + P < 1n << 255n);
  assert.equal(pallasFromBytes(nc), null);
  let x = 1n;
  while (pallas.Point.Fp.isValid(x) && isSquare(x ** 3n + 5n)) x++;
  assert.equal(pallasFromBytes(le(x)), null);
});

function isSquare(v: bigint): boolean { const Fp = pallas.Point.Fp; return Fp.eql(Fp.pow(Fp.create(v), (P - 1n) / 2n), Fp.ONE); }

// RedPallas signing (protocol spec § 5.4.7) for tests: c = BLAKE2b-512("Zcash_RedPallasH", Rbar || vk || M) mod q.
function sign(base: typeof pallas.Point.BASE, sk: bigint, msg: Uint8Array, nonce = 0x1234567n): Uint8Array {
  const vk = pallasToBytes(base.multiply(sk));
  const rBar = pallasToBytes(base.multiply(nonce));
  const c = leInt(blake2b(new Uint8Array([...rBar, ...vk, ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedPallasH') })) % Q;
  return new Uint8Array([...rBar, ...le((nonce + c * sk) % Q)]);
}

const MSG = blake2b(enc.encode('test sighash'), { dkLen: 32 });

test('RedPallas: a valid signature verifies; another message, another key, or a wrong base does not', () => {
  const { G, R } = orchardGenerators();
  const sig = sign(G, 777n, MSG);
  const vk = pallasToBytes(G.multiply(777n));
  assert.equal(redPallasVerify(G, vk, sig, MSG), true);
  assert.equal(redPallasVerify(G, vk, sig, new Uint8Array(32)), false);
  assert.equal(redPallasVerify(G, pallasToBytes(G.multiply(778n)), sig, MSG), false);
  assert.equal(redPallasVerify(R, vk, sig, MSG), false);
});

test('RedPallas: S >= q, a non-canonical R, an undecodable R or vk, or a wrong length are rejected', () => {
  const { G } = orchardGenerators();
  const sig = sign(G, 777n, MSG);
  const vk = pallasToBytes(G.multiply(777n));
  const sPlus = sig.slice(); sPlus.set(le(leInt(sig.subarray(32)) + Q), 32);
  assert.equal(redPallasVerify(G, vk, sPlus, MSG), false);
  const rNc = sig.slice(); const ra = pallasFromBytes(sig.subarray(0, 32))!.toAffine();
  if (ra.x + P < 1n << 255n) { const b = le(ra.x + P); b[31] |= Number(ra.y & 1n) << 7; rNc.set(b, 0); assert.equal(redPallasVerify(G, vk, rNc, MSG), false); }
  const bad = sig.slice(); bad.set(new Uint8Array(32).fill(0xff), 0);
  assert.equal(redPallasVerify(G, vk, bad, MSG), false);
  assert.equal(redPallasVerify(G, new Uint8Array(32).fill(0xff), sig, MSG), false);
  assert.equal(redPallasVerify(G, vk, sig.subarray(0, 63), MSG), false);
});

test('Orchard binding: cv = [v]V + [rcv]R over actions balance against valueBalance under bsk = sum(rcv)', () => {
  const { V, R } = orchardGenerators();
  const cv = (v: bigint, rcv: bigint) => pallasToBytes(V.multiply(((v % Q) + Q) % Q || Q).add(R.multiply(rcv)));
  // Two actions with net values 5000 and -1200: valueBalance 3800 (value leaving the pool).
  const cvs = [cv(5000n, 11n), cv(-1200n, 22n)];
  const sig = sign(R, 33n, MSG);
  assert.equal(verifyOrchardBinding(cvs, 3800n, sig, MSG), true);
  assert.equal(verifyOrchardBinding(cvs, 3801n, sig, MSG), false);
  assert.equal(verifyOrchardBinding([cvs[0], new Uint8Array(32).fill(0xff)], 3800n, sig, MSG), false);
});

test('Orchard spend authorization: RedPallas by rk with base G', () => {
  const { G } = orchardGenerators();
  const rk = pallasToBytes(G.multiply(4242n));
  assert.equal(verifyOrchardSpendAuth(rk, sign(G, 4242n, MSG), MSG), true);
  assert.equal(verifyOrchardSpendAuth(rk, sign(G, 4243n, MSG), MSG), false);
});
