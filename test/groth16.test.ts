import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { verifySaplingSpendProof, verifySaplingOutputProof, saplingSpendInputs, multipack, checkSaplingProofsV5 } from '../src/groth16.ts';

// Sapling zk-SNARKs (Groth16 over BLS12-381, protocol spec §5.4.10.1 and the Spend/Output statements §4.17.2-3).
// The verifying keys come from the official parameter files (vectors/sapling_vk.json); the proofs are real Mainnet
// transactions (vectors/mainnet_v5.json: 21 spends, 14 outputs).
const rows = (JSON.parse(readFileSync(new URL('../vectors/mainnet_v5.json', import.meta.url), 'utf8')) as { rows: Array<{ txid: string; tx: string }> }).rows;
const txs = rows.map((r) => parseTx(fromHex(r.tx))).filter((t) => t.sapling);

test('groth16: every real Mainnet Sapling spend proof verifies', () => {
  let n = 0;
  for (const t of txs) for (const s of t.sapling!.spends) { assert.equal(verifySaplingSpendProof(s, t.sapling!.anchor!), true); n++; }
  assert.equal(n, 21);
});

test('groth16: every real Mainnet Sapling output proof verifies', () => {
  let n = 0;
  for (const t of txs) for (const o of t.sapling!.outputs) { assert.equal(verifySaplingOutputProof(o), true); n++; }
  assert.equal(n, 14);
});

test('groth16: a proof checked against another public input fails (nullifier, rk, anchor, cv; cmu, epk)', () => {
  const t = txs.find((x) => x.sapling!.spends.length > 1 && x.sapling!.outputs.length > 0)!;
  const [s0, s1] = t.sapling!.spends;
  const a = t.sapling!.anchor!;
  assert.equal(verifySaplingSpendProof({ ...s0, nullifier: s1.nullifier }, a), false);
  assert.equal(verifySaplingSpendProof({ ...s0, rk: s1.rk }, a), false);
  assert.equal(verifySaplingSpendProof({ ...s0, cv: s1.cv }, a), false);
  const otherAnchor = a.slice(); otherAnchor[0] ^= 1;
  assert.equal(verifySaplingSpendProof(s0, otherAnchor), false);
  const outs = txs.flatMap((x) => x.sapling!.outputs);
  assert.equal(verifySaplingOutputProof({ ...outs[0], cmu: outs[1].cmu }), false);
  assert.equal(verifySaplingOutputProof({ ...outs[0], ephemeralKey: outs[1].ephemeralKey }), false);
  assert.equal(verifySaplingOutputProof({ ...outs[0], cv: outs[1].cv }), false);
});

test('groth16: a spend proof is not an output proof, and a changed proof byte fails or does not decode', () => {
  const s = txs[0].sapling!.spends[0];
  const bad = s.zkproof.slice(); bad[150] ^= 1; // inside C
  assert.equal(verifySaplingSpendProof({ ...s, zkproof: bad }, txs[0].sapling!.anchor!), false);
  const o = txs.flatMap((x) => x.sapling!.outputs)[0];
  assert.equal(verifySaplingOutputProof({ ...o, zkproof: s.zkproof }), false);
});

test('multipack: the nullifier bits, least significant first, in chunks of 254 bits (Fr capacity)', () => {
  const nf = new Uint8Array(32); nf[0] = 0b101; nf[31] = 0x80; // bits 0, 2 and 255
  const [lo, hi] = multipack(nf);
  assert.equal(lo, 5n);
  assert.equal(hi, 2n); // bit 255 is bit 1 of the second chunk
  assert.equal(saplingSpendInputs(txs[0].sapling!.spends[0], txs[0].sapling!.anchor!).length, 7);
});

test('checkSaplingProofsV5: a whole transaction, with counts and failures', () => {
  const r = checkSaplingProofsV5(txs[0]);
  assert.deepEqual(r.violations, []);
  assert.equal(r.verified, txs[0].sapling!.spends.length + txs[0].sapling!.outputs.length);
});
