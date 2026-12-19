import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseV7, txidV7, type SpentCoins } from '../src/v7.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree } from '../src/zip244.ts';
import { verdictV7 } from '../src/consensus.ts';
import { checkTransparentSignaturesV7 } from '../src/transparent.ts';

// Real Zcash Mainnet v7 transactions from the first blocks after NU8 activated (height 3,685,000, 17 Dec 2026): the
// first 8 with PQ (Bonsai) inputs and 10 others, with the earlier transactions they spend (vectors/mainnet_nu8.json).
const V = JSON.parse(readFileSync(new URL('../vectors/mainnet_nu8.json', import.meta.url), 'utf8')) as {
  transactions: Array<{ txid: string; height: string; hex: string }>; prevouts: Array<{ txid: string; hex: string }>;
};
const isV7 = (hex: string) => hex.startsWith('07000080');
const display = (d: Uint8Array) => toHex(d.slice().reverse());
const le32 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true);

// Outputs of every transaction in the file, by txid: legacy outputs, then PQ outputs (ZIP 248: one outpoint space).
const outputs = new Map<string, { legacy: Array<{ value: Uint8Array; scriptPubKey: Uint8Array }>; pq: SpentCoins['pq'] }>();
for (const x of [...V.prevouts, ...V.transactions]) {
  if (isV7(x.hex)) {
    const t = parseV7(fromHex(x.hex)).transparent;
    outputs.set(x.txid, { legacy: t?.outputs ?? [], pq: t?.pqOutputs ?? [] });
  } else {
    outputs.set(x.txid, { legacy: parseTx(fromHex(x.hex)).vout, pq: [] });
  }
}

function spentFor(tx: ReturnType<typeof parseV7>): SpentCoins {
  const t = tx.transparent;
  if (!t) return { legacy: [], pq: [] };
  const coin = (prevout: Uint8Array) => ({ src: outputs.get(display(prevout.subarray(0, 32)))!, idx: le32(prevout.subarray(32)) });
  return {
    legacy: t.inputs.map((i) => {
      const { src, idx } = coin(i.prevout);
      const o = src.legacy[idx];
      return { value: le64(o.value), scriptPubKey: o.scriptPubKey.subarray(1) };
    }),
    pq: t.pqInputs.map((i) => { const { src, idx } = coin(i.prevout); return { ...src.pq[idx - src.legacy.length] }; }),
  };
}

test('the Mainnet NU8 fixture is what it claims: 18 v7 transactions from blocks 3,685,000-3,685,028, every txid matches', () => {
  assert.equal(V.transactions.length, 18);
  for (const x of V.transactions) {
    assert.ok(isV7(x.hex), x.txid);
    assert.ok(Number(x.height) >= 3685000 && Number(x.height) <= 3685028, x.txid);
    assert.equal(display(txidV7(parseV7(fromHex(x.hex))).digest), x.txid);
  }
  for (const p of V.prevouts) {
    const id = isV7(p.hex) ? txidV7(parseV7(fromHex(p.hex))).digest : txidTree(parseTx(fromHex(p.hex))).digest;
    assert.equal(display(id), p.txid);
  }
});

test('all 10 PQ inputs of the first 8 Mainnet Bonsai spends verify, and the one legacy input too', () => {
  let pq = 0, legacy = 0, withPq = 0;
  for (const x of V.transactions) {
    const tx = parseV7(fromHex(x.hex));
    const spent = spentFor(tx);
    const r = checkTransparentSignaturesV7(tx, spent);
    assert.deepEqual(r.violations, [], x.txid);
    assert.equal(r.verified, spent.legacy.length + spent.pq.length, x.txid);
    pq += spent.pq.length; legacy += spent.legacy.length; if (spent.pq.length) withPq++;
  }
  assert.deepEqual({ pq, legacy, withPq }, { pq: 10, legacy: 1, withPq: 8 });
});

test('every verdict is accepted with no violations; only proofs and the UTXO set are left unchecked', () => {
  for (const x of V.transactions) {
    const tx = parseV7(fromHex(x.hex));
    const v = verdictV7(fromHex(x.hex), { spent: spentFor(tx) });
    assert.deepEqual(v.violations, [], x.txid);
    assert.equal(v.accepted, true, x.txid);
    for (const u of v.unchecked) assert.ok(u === 'proofs' || u === 'that the spent coins exist and are unspent', `${x.txid}: ${u}`);
  }
});

test('a spent PQ coin one zatoshi different makes every PQ input of that Mainnet transaction fail', () => {
  const x = V.transactions.find((t) => t.txid.startsWith('309b61c5'))!; // two PQ inputs
  const tx = parseV7(fromHex(x.hex));
  const spent = spentFor(tx);
  const bumped: SpentCoins = { legacy: spent.legacy, pq: spent.pq.map((c, i) => (i === 0 ? { ...c, value: c.value + 1n } : c)) };
  assert.equal(checkTransparentSignaturesV7(tx, bumped).violations.length, 2);
  const v = verdictV7(fromHex(x.hex), { spent: bumped });
  assert.equal(v.accepted, false);
  assert.equal(v.violations.filter((w) => w.rule === 'pq-spend-failed').length, 2);
});
