import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree, authTree, signatureDigest } from '../src/zip244.ts';

const rows = JSON.parse(readFileSync(new URL('../vectors/ironwood_v6_tx_hash.json', import.meta.url), 'utf8')) as unknown[][];
const cols = (rows[1][0] as string).split(', ');
const vectors = rows.slice(2).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])) as Record<string, unknown>);

const TYPES: Array<[string, number]> = [
  ['sighash_all', 0x01], ['sighash_none', 0x02], ['sighash_single', 0x03],
  ['sighash_all_anyone', 0x81], ['sighash_none_anyone', 0x82], ['sighash_single_anyone', 0x83],
];

for (const v of vectors) {
  test(`v6 ${v.scenario}: txid, auth digest and per-pool digests`, () => {
    const tx = parseTx(fromHex(v.tx as string));
    assert.equal(tx.version, 6);
    const id = txidTree(tx);
    const au = authTree(tx);
    assert.equal(toHex(id.digest), v.txid, 'txid');
    assert.equal(toHex(au.digest), v.auth_digest, 'auth');
    assert.equal(id.nodes.sapling_digest, v.sapling_digest, 'sapling_digest');
    assert.equal(id.nodes.orchard_digest, v.orchard_digest, 'orchard_digest');
    assert.equal(id.nodes.ironwood_digest, v.ironwood_digest, 'ironwood_digest');
    assert.equal(au.nodes.sapling_auth_digest, v.sapling_auth_digest, 'sapling_auth_digest');
    assert.equal(au.nodes.orchard_auth_digest, v.orchard_auth_digest, 'orchard_auth_digest');
    assert.equal(au.nodes.ironwood_auth_digest, v.ironwood_auth_digest, 'ironwood_auth_digest');
  });

  test(`v6 ${v.scenario}: signature digests`, () => {
    const tx = parseTx(fromHex(v.tx as string));
    const spent = (v.amounts as number[]).map((a, j) => ({ value: BigInt(a), scriptPubKey: fromHex((v.script_pubkeys as string[])[j]) }));
    assert.equal(toHex(signatureDigest(tx, spent, null).digest), v.sighash_shielded, 'shielded');
    const input = v.transparent_input as number | null;
    if (input === null) return;
    for (const [col, hashType] of TYPES) {
      if (v[col] === null) assert.throws(() => signatureDigest(tx, spent, { index: input, hashType }), /SIGHASH_SINGLE/, col);
      else assert.equal(toHex(signatureDigest(tx, spent, { index: input, hashType }).digest), v[col], col);
    }
  });
}

test('a v6 transaction with the v5 version group id is rejected', () => {
  const hex = vectors[0].tx as string;
  assert.throws(() => parseTx(fromHex(hex.slice(0, 8) + '0a27a726' + hex.slice(16))), /version group/);
});
