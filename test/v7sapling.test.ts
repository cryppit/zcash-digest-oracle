import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { jubjub, jubjub_findGroupHash } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseV7, sighashV7, type SpentCoins } from '../src/v7.ts';
import { checkConsensusV7, verdictV7 } from '../src/consensus.ts';

// The official v7 vectors carry random value commitments and signatures. Here we take sapling_1spend_2out, put in
// real value commitments that balance against its Sapling value pool delta, sign the binding signature over our
// variant 0 digest, and check it through the consensus layer.
const enc = new TextEncoder();
const r = jubjub.CURVE.n;
const V = jubjub_findGroupHash(enc.encode('v'), enc.encode('Zcash_cv'));
const R = jubjub_findGroupHash(enc.encode('r'), enc.encode('Zcash_cv'));
const G = jubjub_findGroupHash(new Uint8Array(), enc.encode('Zcash_G_'));
const ASK = 424242n; // spend authorizing key (randomized: rk = [ASK] G)
const le = (x: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) b[i] = Number(x & 0xffn); return b; };
const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const mod = (x: bigint) => ((x % r) + r) % r;
const cv = (v: bigint, rcv: bigint) => V.multiplyUnsafe(mod(v)).add(R.multiply(rcv)).toBytes();

function signRedJubjub(base: typeof R, sk: bigint, msg: Uint8Array): Uint8Array {
  const vk = base.multiply(sk);
  const nonce = 0x1234567n;
  const rBar = base.multiply(nonce).toBytes();
  const c = leInt(blake2b(new Uint8Array([...rBar, ...vk.toBytes(), ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedJubjubH') })) % r;
  return new Uint8Array([...rBar, ...le((nonce + c * sk) % r)]);
}

const rows = JSON.parse(readFileSync(new URL('../vectors/zip_0248_tx.json', import.meta.url), 'utf8')) as unknown[][];
const cols = (rows[1][0] as string).split(', ');
const vec = rows.slice(2).map((x) => Object.fromEntries(cols.map((c, i) => [c, x[i]]))).find((x) => x.scenario === 'sapling_1spend_2out')!;
const NO_COINS: SpentCoins = { legacy: [], pq: [] };

function signed(opts: { balanceOff?: bigint; spendKey?: bigint } = {}): string {
  let hex = vec.tx as string;
  const tx0 = parseV7(fromHex(hex));
  const delta = tx0.valuePoolDeltas.find((d) => d.bundleType === 2)!.value; // 10000
  const outs = [3000n, 4000n];
  const spendV = delta + outs[0] + outs[1] + (opts.balanceOff ?? 0n);
  const rcvS = 111n, rcvO = [222n, 333n];
  hex = hex.replace(toHex(tx0.sapling!.spends[0].cv), toHex(cv(spendV, rcvS)));
  hex = hex.replace(toHex(tx0.sapling!.spends[0].rk), toHex(G.multiply(ASK).toBytes()));
  tx0.sapling!.outputs.forEach((o, i) => { hex = hex.replace(toHex(o.cv), toHex(cv(outs[i], rcvO[i]))); });
  const tx1 = parseV7(fromHex(hex));
  const digest = sighashV7(tx1, NO_COINS, { kind: 'binding', bundleType: 2 }).digest;
  const sig = signRedJubjub(R, mod(rcvS - rcvO[0] - rcvO[1]), digest);
  const spendDigest = sighashV7(tx1, NO_COINS, { kind: 'spend', bundleType: 2, index: 0 }).digest;
  const spendSig = signRedJubjub(G, opts.spendKey ?? ASK, spendDigest);
  return hex.replace(toHex(tx1.sapling!.auth!.bindingSig.signature), toHex(sig))
    .replace(toHex(tx1.sapling!.auth!.spendAuthSigs[0].signature), toHex(spendSig));
}

test('v7 Sapling: binding and spend authorization signatures verify when signatures are checked', () => {
  const tx = parseV7(fromHex(signed()));
  assert.deepEqual(checkConsensusV7(tx, { spent: NO_COINS }).map((v) => v.rule), []);
  assert.ok(!verdictV7(fromHex(signed()), { spent: NO_COINS }).unchecked.some((u) => u.includes('binding')));
});

test('v7 Sapling: commitments that do not balance against the value pool delta fail the binding signature', () => {
  const tx = parseV7(fromHex(signed({ balanceOff: 1n })));
  assert.ok(checkConsensusV7(tx, { spent: NO_COINS }).some((v) => v.rule === 'sapling-binding-signature'));
});

test('v7 Sapling: the binding signature is not checked without spent coins, and the verdict says so', () => {
  const bad = fromHex(signed({ balanceOff: 1n }));
  assert.deepEqual(checkConsensusV7(parseV7(bad)).map((v) => v.rule), []);
  assert.ok(verdictV7(bad).unchecked.some((u) => u.includes('Sapling binding')));
});

test('v7 Sapling: the official vector random binding signature is rejected once signatures are checked', () => {
  assert.ok(checkConsensusV7(parseV7(fromHex(vec.tx as string)), { spent: NO_COINS }).some((v) => v.rule === 'sapling-binding-signature'));
});

test('v7 Sapling: a spend authorization signature by a key other than rk is rejected', () => {
  const tx = parseV7(fromHex(signed({ spendKey: ASK + 1n })));
  assert.deepEqual(checkConsensusV7(tx, { spent: NO_COINS }).map((v) => v.rule), ['sapling-spend-auth-signature']);
});

test('v7 Sapling: the spend signature commits to its own spend context, not the binding one', () => {
  const tx = parseV7(fromHex(signed()));
  const spend = sighashV7(tx, NO_COINS, { kind: 'spend', bundleType: 2, index: 0 }).digest;
  const binding = sighashV7(tx, NO_COINS, { kind: 'binding', bundleType: 2 }).digest;
  assert.notDeepEqual(spend, binding);
});
