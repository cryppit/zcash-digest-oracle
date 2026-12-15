import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree, signatureDigest } from '../src/zip244.ts';
import { checkOrchardV5, verifyOrchardBinding, verifyOrchardSpendAuth } from '../src/orchard.ts';
import { checkSaplingBindingV5, checkSaplingSpendAuthV5 } from '../src/sapling.ts';
import { checkTransparentSignaturesV5 } from '../src/transparent.ts';

// Real Mainnet transactions with Orchard-protocol bundles (vectors/mainnet_orchard.json): v5 Orchard from blocks
// 3300002-3300004, and v6 Ironwood (ZIP 229) from blocks 3680005-3680009, with the coins their transparent inputs spend.
interface Row { txid: string; block: number; tx: string; spent: Array<{ value: string; scriptPubKey: string }> }
const rows = (JSON.parse(readFileSync(new URL('../vectors/mainnet_orchard.json', import.meta.url), 'utf8')) as { rows: Row[] }).rows;
const coins = (r: Row) => r.spent.map((s) => ({ value: BigInt(s.value), scriptPubKey: fromHex(s.scriptPubKey) }));
const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true);
const pools = (r: Row) => (['orchard', 'ironwood'] as const).filter((p) => parseTx(fromHex(r.tx))[p] !== null);

test('the fixture has v5 Orchard and v6 Ironwood bundles, with and without transparent inputs', () => {
  const txs = rows.map((r) => parseTx(fromHex(r.tx)));
  assert.ok(txs.filter((t) => t.version === 5 && t.orchard).length >= 5);
  assert.ok(txs.filter((t) => t.version === 6 && t.ironwood).length >= 4);
  assert.ok(rows.some((r) => r.spent.length > 0 && parseTx(fromHex(r.tx)).version === 6));
  assert.ok(txs.some((t) => t.sapling && t.orchard));
});

for (const r of rows) {
  const id = `mainnet ${r.txid.slice(0, 16)} (block ${r.block})`;

  test(`${id}: txid matches; transparent, Sapling and Orchard-protocol signatures all verify`, () => {
    const tx = parseTx(fromHex(r.tx), { strictProofSize: true });
    assert.equal(toHex(txidTree(tx).digest.slice().reverse()), r.txid);
    assert.deepEqual(checkTransparentSignaturesV5(tx, coins(r)).violations, []);
    if (tx.sapling) {
      assert.equal(checkSaplingBindingV5(tx, coins(r)).status, 'verified');
      assert.deepEqual(checkSaplingSpendAuthV5(tx, coins(r)).violations, []);
    }
    for (const p of pools(r)) {
      assert.deepEqual(checkOrchardV5(tx, coins(r), p), { violations: [], verified: tx[p]!.actions.length + 1, unchecked: [] });
    }
  });

  test(`${id}: a balance one zatoshi off, another message, or a non-canonical S breaks the Orchard-protocol signatures`, () => {
    const tx = parseTx(fromHex(r.tx));
    const sighash = signatureDigest(tx, coins(r), null).digest;
    for (const p of pools(r)) {
      const b = tx[p]!;
      const cvs = b.actions.map((a) => a.cv);
      const vb = le64(b.valueBalance);
      assert.equal(verifyOrchardBinding(cvs, vb, b.bindingSig, sighash), true);
      assert.equal(verifyOrchardBinding(cvs, vb + 1n, b.bindingSig, sighash), false);
      assert.equal(verifyOrchardBinding(cvs, vb, b.bindingSig, new Uint8Array(32)), false);
      const q = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001n;
      const S = b.bindingSig.subarray(32).reduceRight((a, x) => (a << 8n) | BigInt(x), 0n) + q;
      const sPlus = b.bindingSig.slice();
      for (let i = 0, x = S; i < 32; i++, x >>= 8n) sPlus[32 + i] = Number(x & 0xffn);
      assert.equal(verifyOrchardBinding(cvs, vb, sPlus, sighash), false);
      const a0 = b.actions[0];
      assert.equal(verifyOrchardSpendAuth(a0.rk, a0.spendAuthSig, new Uint8Array(32)), false);
      // Swapping two actions' signatures breaks both.
      if (b.actions.length > 1) assert.equal(verifyOrchardSpendAuth(a0.rk, b.actions[1].spendAuthSig, sighash), false);
    }
  });

  if (r.spent.length > 0) {
    test(`${id}: one zatoshi more on a spent coin breaks the Orchard-protocol signatures (the sighash commits to it)`, () => {
      const tx = parseTx(fromHex(r.tx));
      const changed = coins(r).map((c, j) => (j === 0 ? { ...c, value: c.value + 1n } : c));
      for (const p of pools(r)) {
        const rep = checkOrchardV5(tx, changed, p);
        assert.equal(rep.verified, 0);
        assert.equal(rep.violations.length, tx[p]!.actions.length + 1);
      }
    });
  }
}

test('without the spent coins, a transaction with transparent inputs is reported unchecked, not invalid', () => {
  const r = rows.find((x) => x.spent.length > 0)!;
  const rep = checkOrchardV5(parseTx(fromHex(r.tx)), [], pools(r)[0]);
  assert.equal(rep.violations.length, 0);
  assert.equal(rep.unchecked.length, 1);
});
