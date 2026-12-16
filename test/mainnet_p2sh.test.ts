import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex, Reader } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree } from '../src/zip244.ts';
import { checkTransparentSignaturesV5, parseMultisig } from '../src/transparent.ts';
import { verifyScript } from '../src/script.ts';
import { signatureDigest } from '../src/zip244.ts';

// Real Mainnet spends of P2SH outputs (vectors/mainnet_p2sh.json): 2-of-3 multisig (v5 and v6, 97 inputs) and 2-of-2
// multisig (7 inputs), which take the multisig path, plus an HTLC claim and two inscription envelopes, which run
// through the general interpreter.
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

test('the fixture has v5 and v6 multisig spends (104 inputs), and three other redeem scripts', () => {
  assert.equal(multi.reduce((a, r) => a + r.spent.length, 0), 104);
  assert.ok(multi.some((r) => parseTx(fromHex(r.tx)).version === 6));
  assert.ok(multi.some((r) => parseTx(fromHex(r.tx)).vin.some((v) => parseMultisig(redeemOf(v.scriptSig))!.keys.length === 2)));
  assert.equal(other.length, 3);
});

for (const r of multi) {
  test(`mainnet ${r.txid.slice(0, 16)} (block ${r.block}): txid matches and every multisig input verifies`, () => {
    const tx = parseTx(fromHex(r.tx));
    assert.equal(toHex(txidTree(tx).digest.slice().reverse()), r.txid);
    for (const v of tx.vin) { const ms = parseMultisig(redeemOf(v.scriptSig))!; assert.equal(ms.m, 2); assert.ok(ms.keys.length === 2 || ms.keys.length === 3); }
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
  test(`mainnet ${r.txid.slice(0, 16)} (block ${r.block}): a non-multisig redeem script verifies through the general interpreter`, () => {
    const tx = parseTx(fromHex(r.tx));
    assert.equal(toHex(txidTree(tx).digest.slice().reverse()), r.txid);
    assert.deepEqual(checkTransparentSignaturesV5(tx, coins(r)), { violations: [], verified: tx.vin.length, unchecked: [] });
    const changed = coins(r).map((c, j) => (j === 0 ? { ...c, value: c.value + 1n } : c));
    const rep = checkTransparentSignaturesV5(tx, changed);
    assert.equal(rep.verified, 0);
    assert.ok(rep.violations.every((v) => v.rule === 'script-failed'));
  });
}

test('the HTLC takes the hash-lock branch: a wrong preimage fails it', () => {
  const r = other.find((x) => toHex(redeemOf(parseTx(fromHex(x.tx)).vin[0].scriptSig)).startsWith('63'))!;
  const tx = parseTx(fromHex(r.tx));
  const rd = new Reader(tx.vin[0].scriptSig); const body = rd.bytes(rd.compactSize()).slice();
  // scriptSig: <sig> <32-byte preimage> OP_0 <redeem>; flip one byte of the preimage.
  const at = 1 + body[0];
  assert.equal(body[at], 0x20);
  body[at + 1] ^= 1;
  const env = { sighash: (ht: number) => signatureDigest(tx, coins(r), { index: 0, hashType: ht }).digest, sigHashAllOnly: false, lockTime: 0, isFinal: false };
  assert.deepEqual(verifyScript(body, coins(r)[0].scriptPubKey, env), { status: 'invalid', error: 'verify' });
});

// Differential: the general interpreter and the P2PKH/multisig paths agree on every real input we hold.
test('the general interpreter agrees with the P2PKH and multisig paths on every Mainnet input in the fixtures', () => {
  let n = 0;
  for (const file of ['mainnet_v5.json', 'mainnet_orchard.json', 'mainnet_p2sh.json']) {
    const fx = (JSON.parse(readFileSync(new URL(`../vectors/${file}`, import.meta.url), 'utf8')) as { rows: Row[] }).rows;
    for (const r of fx) {
      const tx = parseTx(fromHex(r.tx));
      tx.vin.forEach((v, i) => {
        const rd = new Reader(v.scriptSig); const ss = rd.bytes(rd.compactSize());
        for (const delta of [0n, 1n]) {
          const cs = coins(r).map((c, j) => (j === 0 ? { ...c, value: c.value + delta } : c));
          const env = { sighash: (ht: number) => signatureDigest(tx, cs, { index: i, hashType: ht }).digest, sigHashAllOnly: false, lockTime: 0, isFinal: false };
          assert.equal(verifyScript(ss, cs[i].scriptPubKey, env).status, delta === 0n ? 'valid' : 'invalid', `${r.txid} input ${i}`);
          n++;
        }
      });
    }
  }
  assert.equal(n, 404);
});

// CLTV through checkTransparentSignaturesV5: a real v5 transaction whose one input is not final (nSequence
// 0xfffffffe) and whose lock time is 0, with its spent coin's script replaced by <n> CHECKLOCKTIMEVERIFY DROP OP_1.
test('v5: the transaction lock time and input finality reach CHECKLOCKTIMEVERIFY', () => {
  const fx = (JSON.parse(readFileSync(new URL('../vectors/mainnet_v5.json', import.meta.url), 'utf8')) as { rows: Row[] }).rows;
  const r = fx.find((x) => x.txid.startsWith('9c2dd575'))!;
  const tx = parseTx(fromHex(r.tx));
  const at = (lock: Uint8Array) => [{ value: BigInt(r.spent[0].value), scriptPubKey: Uint8Array.from([...lock, 0xb1, 0x75, 0x51]) }];
  assert.deepEqual(checkTransparentSignaturesV5(tx, at(Uint8Array.of(0x00))), { violations: [], verified: 1, unchecked: [] });
  const late = checkTransparentSignaturesV5(tx, at(Uint8Array.of(0x01, 0x01)));
  assert.equal(late.violations.length, 1);
  assert.match(late.violations[0].detail, /unsatisfied-locktime/);
});
