import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { signatureDigest, txidTree } from '../src/zip244.ts';

const rows = JSON.parse(readFileSync(new URL('../vectors/zip_0244.json', import.meta.url), 'utf8')) as unknown[][];
const cols = (rows[1][0] as string).split(', ');
const vectors = rows.slice(2).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])) as Record<string, unknown>);

const TYPES: Array<[string, number]> = [
  ['sighash_all', 0x01], ['sighash_none', 0x02], ['sighash_single', 0x03],
  ['sighash_all_anyone', 0x81], ['sighash_none_anyone', 0x82], ['sighash_single_anyone', 0x83],
];

vectors.forEach((v, i) => {
  const tx = parseTx(fromHex(v.tx as string));
  const spent = (v.amounts as number[]).map((a, j) => ({
    value: BigInt(a), scriptPubKey: fromHex((v.script_pubkeys as string[])[j]),
  }));

  test(`vector ${i}: shielded sighash matches`, () => {
    assert.equal(toHex(signatureDigest(tx, spent, null).digest), v.sighash_shielded);
  });

  const input = v.transparent_input as number | null;
  if (input === null) return;
  for (const [col, hashType] of TYPES) {
    test(`vector ${i}: ${col} for input ${input}`, () => {
      if (v[col] === null) {
        assert.throws(() => signatureDigest(tx, spent, { index: input, hashType }), /SIGHASH_SINGLE/);
      } else {
        assert.equal(toHex(signatureDigest(tx, spent, { index: input, hashType }).digest), v[col]);
      }
    });
  }
});

test('without transparent inputs the shielded sighash equals the txid', () => {
  const v = vectors.find((x) => (x.amounts as number[]).length === 0)!;
  const tx = parseTx(fromHex(v.tx as string));
  assert.deepEqual(signatureDigest(tx, [], null).digest, txidTree(tx).digest);
});

test('undefined hash types are rejected', () => {
  const v = vectors.find((x) => x.transparent_input !== null)!;
  const tx = parseTx(fromHex(v.tx as string));
  const spent = (v.amounts as number[]).map((a, j) => ({ value: BigInt(a), scriptPubKey: fromHex((v.script_pubkeys as string[])[j]) }));
  for (const bad of [0x00, 0x04, 0x80, 0x84, 0xc1]) {
    assert.throws(() => signatureDigest(tx, spent, { index: v.transparent_input as number, hashType: bad }), /hash_type/);
  }
});

test('spent outputs must match the transparent inputs', () => {
  const v = vectors.find((x) => x.transparent_input !== null)!;
  const tx = parseTx(fromHex(v.tx as string));
  assert.throws(() => signatureDigest(tx, [], null), /spent outputs/);
});
