import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseV7, txidV7, type SpentCoins } from '../src/v7.ts';
import { verdictV7 } from '../src/consensus.ts';
import { checkTransparentSignaturesV7 } from '../src/transparent.ts';

// Real Bonsai spends from the public Zcash Testnet (NU8 active since block 4,726,000), made by wallets we do not control,
// with the raw transactions whose outputs they spend (vectors/testnet_pq.json).
const V = JSON.parse(readFileSync(new URL('../vectors/testnet_pq.json', import.meta.url), 'utf8')) as {
  transactions: Array<{ txid: string; hex: string }>; prevouts: Array<{ txid: string; hex: string }>;
};
const display = (tx: ReturnType<typeof parseV7>) => toHex(txidV7(tx).digest.slice().reverse());
const prev = new Map([...V.transactions, ...V.prevouts].map((p) => [p.txid, parseV7(fromHex(p.hex))]));
const le32 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);

function spentFor(tx: ReturnType<typeof parseV7>): SpentCoins {
  const t = tx.transparent!;
  const coin = (prevout: Uint8Array) => {
    const src = prev.get(toHex(prevout.subarray(0, 32).slice().reverse()))!;
    const st = src.transparent!;
    return { st, idx: le32(prevout.subarray(32)) };
  };
  return {
    legacy: t.inputs.map((i) => {
      const { st, idx } = coin(i.prevout);
      const o = st.outputs[idx];
      return { value: new DataView(o.value.buffer, o.value.byteOffset, 8).getBigInt64(0, true), scriptPubKey: o.scriptPubKey.subarray(1) };
    }),
    // ZIP 248: legacy and PQ outputs share one outpoint space, legacy first.
    pq: t.pqInputs.map((i) => { const { st, idx } = coin(i.prevout); const o = st.pqOutputs[idx - st.outputs.length]; return { ...o }; }),
  };
}

test('the Testnet fixture is what it claims: every transaction hashes to its txid', () => {
  for (const x of [...V.transactions, ...V.prevouts]) assert.equal(display(parseV7(fromHex(x.hex))), x.txid);
  assert.equal(V.transactions.length, 8);
});

test('all 28 PQ inputs of 8 real Testnet transactions verify (Bonsai signatures by other wallets), with no violations', () => {
  let pq = 0;
  for (const x of V.transactions) {
    const tx = parseV7(fromHex(x.hex));
    const spent = spentFor(tx);
    const r = checkTransparentSignaturesV7(tx, spent);
    assert.deepEqual(r.violations, [], x.txid);
    assert.equal(r.verified, spent.legacy.length + spent.pq.length, x.txid);
    const v = verdictV7(fromHex(x.hex), { spent });
    assert.deepEqual(v.violations, [], x.txid);
    assert.ok(!v.unchecked.some((u) => /PQ|signature/.test(u)), `${x.txid}: ${v.unchecked.join('; ')}`);
    pq += spent.pq.length;
  }
  assert.equal(pq, 28);
});

test('a spent PQ coin one zatoshi different, or one flipped signature byte, makes that input invalid', () => {
  const x = V.transactions.find((t) => t.txid.startsWith('addb1ac0'))!; // three PQ inputs
  const tx = parseV7(fromHex(x.hex));
  const spent = spentFor(tx);
  const bumped: SpentCoins = { legacy: spent.legacy, pq: spent.pq.map((c, i) => (i === 1 ? { ...c, value: c.value + 1n } : c)) };
  // Every PQ input's digest commits to all spent PQ coins, so all three fail.
  const r = checkTransparentSignaturesV7(tx, bumped);
  assert.equal(r.verified, 0);
  assert.equal(r.violations.length, 3);
  // The full verdict reports them too (the transaction has no legacy inputs).
  const v = verdictV7(fromHex(x.hex), { spent: bumped });
  assert.equal(v.accepted, false);
  assert.equal(v.violations.filter((w) => w.rule === 'pq-spend-failed').length, 3);
  // Find the last PQ input's script in the raw bytes, and flip a byte 1,000 bytes into its first argument (its signature).
  const raw = fromHex(x.hex);
  const script = tx.transparent!.auth!.pqInputs[2].scriptSig;
  const hex = toHex(raw);
  const start = hex.indexOf(toHex(script)) / 2;
  assert.ok(start > 0 && hex.indexOf(toHex(script), start * 2 + 2) === -1, 'script found once');
  raw[start + 1000] ^= 0x01;
  const flipped = checkTransparentSignaturesV7(parseV7(raw), spent);
  assert.equal(flipped.verified, 2);
  assert.match(flipped.violations[0].detail, /PQ input 2: pq-null-fail/);
});
