import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex, Reader } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree } from '../src/zip244.ts';
import { checkTransparentSignaturesV5, parseMultisig } from '../src/transparent.ts';

// Real Mainnet spends of P2SH outputs (vectors/mainnet_p2sh.json): four 2-of-3 multisig transactions (v5 and v6, 97
// inputs), plus an HTLC and an inscription-style redeem script, which must be reported unchecked, never valid or invalid.
interface Row { txid: string; block: number; tx: string; spent: Array<{ value: string; scriptPubKey: string }> }
const rows = (JSON.parse(readFileSync(new URL('../vectors/mainnet_p2sh.json', import.meta.url), 'utf8')) as { rows: Row[] }).rows;
const coins = (r: Row) => r.spent.map((s) => ({ value: BigInt(s.value), scriptPubKey: fromHex(s.scriptPubKey) }));
const redeemOf = (scriptSig: Uint8Array) => {
  const r = new Reader(scriptSig); const body = r.bytes(r.compactSize());
  // The redeem script is the last push; every row here ends with a PUSHDATA1 or direct push of it.
  let i = 0, last: Uint8Array = new Uint8Array();
  while (i < body.length) { const op = body[i++]; const n = op <= 0x4b ? op : op === 0x4c ? body[i++] : 0; last = body.subarray(i, i + n); i += n; }
  return last;
};
const isMultisig = (r: Row) => parseTx(fromHex(r.tx)).vin.every((v) => parseMultisig(redeemOf(v.scriptSig)) !== null);
const multi = rows.filter(isMultisig);
const other = rows.filter((r) => !isMultisig(r));

test('the fixture has v5 and v6 multisig spends with 97 inputs, and two other redeem scripts', () => {
  assert.equal(multi.reduce((a, r) => a + r.spent.length, 0), 97);
  assert.ok(multi.some((r) => parseTx(fromHex(r.tx)).version === 6));
  assert.equal(other.length, 2);
});

for (const r of multi) {
  test(`mainnet ${r.txid.slice(0, 16)} (block ${r.block}): txid matches and every 2-of-3 multisig input verifies`, () => {
    const tx = parseTx(fromHex(r.tx));
    assert.equal(toHex(txidTree(tx).digest.slice().reverse()), r.txid);
    for (const v of tx.vin) { const ms = parseMultisig(redeemOf(v.scriptSig))!; assert.equal(ms.m, 2); assert.equal(ms.keys.length, 3); }
    assert.deepEqual(checkTransparentSignaturesV5(tx, coins(r)), { violations: [], verified: tx.vin.length, unchecked: [] });
  });

  test(`mainnet ${r.txid.slice(0, 16)}: one zatoshi more on a spent coin breaks every multisig input`, () => {
    const tx = parseTx(fromHex(r.tx));
    const changed = coins(r).map((c, j) => (j === 0 ? { ...c, value: c.value + 1n } : c));
    const rep = checkTransparentSignaturesV5(tx, changed);
    assert.equal(rep.verified, 0);
    assert.ok(rep.violations.length === tx.vin.length && rep.violations.every((v) => v.rule === 'signature-invalid'));
  });
}

for (const r of other) {
  test(`mainnet ${r.txid.slice(0, 16)}: a non-multisig redeem script is reported unchecked, with no violation`, () => {
    const rep = checkTransparentSignaturesV5(parseTx(fromHex(r.tx)), coins(r));
    assert.deepEqual(rep.violations, []);
    assert.equal(rep.verified, 0);
    assert.ok(rep.unchecked.every((u) => u.includes('not m-of-n multisig')) && rep.unchecked.length === r.spent.length);
  });
}
