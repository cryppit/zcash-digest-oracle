import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree, signatureDigest } from '../src/zip244.ts';
import { checkSaplingBindingV5, checkSaplingSpendAuthV5, verifySaplingBinding, verifySaplingSpendAuth } from '../src/sapling.ts';
import { checkTransparentSignaturesV5 } from '../src/transparent.ts';

// Real Mainnet v5 transactions with P2PKH inputs, and the coins they spent (vectors/mainnet_v5.json).
// Their signatures were made by real wallets, so verifying them checks our ZIP 244 sighash end to end.
interface Row { txid: string; block: number; tx: string; spent: Array<{ value: string; scriptPubKey: string }> }
const rows = (JSON.parse(readFileSync(new URL('../vectors/mainnet_v5.json', import.meta.url), 'utf8')) as { rows: Row[] }).rows;
const coins = (r: Row) => r.spent.map((s) => ({ value: BigInt(s.value), scriptPubKey: fromHex(s.scriptPubKey) }));

for (const r of rows) {
  test(`mainnet ${r.txid.slice(0, 16)} (block ${r.block}): txid matches and every signature verifies`, () => {
    const tx = parseTx(fromHex(r.tx));
    assert.equal(toHex(txidTree(tx).digest.slice().reverse()), r.txid);
    assert.deepEqual(checkTransparentSignaturesV5(tx, coins(r)), { violations: [], verified: tx.vin.length, unchecked: [] });
  });

  test(`mainnet ${r.txid.slice(0, 16)}: one zatoshi more on any spent coin breaks every signature`, () => {
    const tx = parseTx(fromHex(r.tx));
    for (let i = 0; i < tx.vin.length; i++) {
      const changed = coins(r).map((c, j) => (j === i ? { ...c, value: c.value + 1n } : c));
      const rep = checkTransparentSignaturesV5(tx, changed);
      assert.equal(rep.verified, 0);
      assert.ok(rep.violations.every((v) => v.rule === 'signature-invalid'));
    }
  });
}

// Sapling binding signatures (RedJubjub over the ZIP 244 shielded sighash), on the rows that have a Sapling bundle.
const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true);
const withSapling = rows.filter((r) => parseTx(fromHex(r.tx)).sapling !== null);

test('the Mainnet fixture includes Sapling bundles', () => {
  assert.ok(withSapling.length >= 4);
});

for (const r of withSapling) {
  test(`mainnet ${r.txid.slice(0, 16)}: the Sapling binding signature verifies`, () => {
    assert.deepEqual(checkSaplingBindingV5(parseTx(fromHex(r.tx)), coins(r)), { status: 'verified' });
  });

  test(`mainnet ${r.txid.slice(0, 16)}: a value balance one zatoshi off, or another message, breaks the binding signature`, () => {
    const tx = parseTx(fromHex(r.tx));
    const s = tx.sapling!;
    const sighash = signatureDigest(tx, coins(r), null).digest;
    const cvS = s.spends.map((x) => x.cv);
    const cvO = s.outputs.map((x) => x.cv);
    const vb = le64(s.valueBalance);
    assert.equal(verifySaplingBinding(cvS, cvO, vb, s.bindingSig, sighash), true);
    assert.equal(verifySaplingBinding(cvS, cvO, vb + 1n, s.bindingSig, sighash), false);
    assert.equal(verifySaplingBinding(cvS, cvO, vb, s.bindingSig, new Uint8Array(32)), false);
    // A non-canonical S (S + r, same value mod r) is rejected: signatures must not be malleable.
    const S = s.bindingSig.subarray(32).reduceRight((a, x) => (a << 8n) | BigInt(x), 0n) + 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;
    const sPlus = new Uint8Array(64); sPlus.set(s.bindingSig.subarray(0, 32));
    for (let i = 0, x = S; i < 32; i++, x >>= 8n) sPlus[32 + i] = Number(x & 0xffn);
    assert.equal(verifySaplingBinding(cvS, cvO, vb, sPlus, sighash), false);
    // With transparent inputs the shielded sighash commits to the spent coins: one zatoshi more breaks it too.
    if (r.spent.length > 0) {
      const changed = coins(r).map((c, j) => (j === 0 ? { ...c, value: c.value + 1n } : c));
      assert.equal(checkSaplingBindingV5(tx, changed).status, 'invalid');
    }
  });
}

// Sapling spend authorization signatures (RedJubjub by rk, generator G = FindGroupHash^J*("Zcash_G_", "")).
const withSpends = rows.filter((r) => (parseTx(fromHex(r.tx)).sapling?.spends.length ?? 0) > 0);

test('the Mainnet fixture includes Sapling spends', () => {
  assert.ok(withSpends.length >= 3);
});

for (const r of withSpends) {
  test(`mainnet ${r.txid.slice(0, 16)}: every Sapling spend authorization signature verifies; another message does not`, () => {
    const tx = parseTx(fromHex(r.tx));
    const rep = checkSaplingSpendAuthV5(tx, coins(r));
    assert.deepEqual(rep, { violations: [], verified: tx.sapling!.spends.length, unchecked: [] });
    const sp = tx.sapling!.spends[0];
    assert.equal(verifySaplingSpendAuth(sp.rk, sp.spendAuthSig, new Uint8Array(32)), false);
    // With no transparent inputs, the ZIP 244 shielded sighash is the txid digest itself.
    if (r.spent.length === 0) assert.deepEqual(signatureDigest(tx, [], null).digest, txidTree(tx).digest);
  });
}
