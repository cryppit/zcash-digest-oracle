import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree } from '../src/zip244.ts';
import { checkTransparentSignaturesV5 } from '../src/transparent.ts';

// Real Mainnet v5 transactions with P2PKH inputs, and the coins they spent (vectors/mainnet_v5_p2pkh.json).
// Their signatures were made by real wallets, so verifying them checks our ZIP 244 sighash end to end.
interface Row { txid: string; block: number; tx: string; spent: Array<{ value: string; scriptPubKey: string }> }
const rows = (JSON.parse(readFileSync(new URL('../vectors/mainnet_v5_p2pkh.json', import.meta.url), 'utf8')) as { rows: Row[] }).rows;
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
