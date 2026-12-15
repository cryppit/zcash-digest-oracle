import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree, authTree } from '../src/zip244.ts';

// zcash-test-vectors/test-vectors/json/zip_0244.json: row 0 = source, row 1 = column names.
const rows = JSON.parse(readFileSync(new URL('../vectors/zip_0244.json', import.meta.url), 'utf8')) as unknown[][];
const cols = (rows[1][0] as string).split(', ');
const vectors = rows.slice(2).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])) as Record<string, unknown>);

test('there are ZIP 244 vectors to check', () => {
  assert.ok(vectors.length >= 10);
});

vectors.forEach((v, i) => {
  test(`vector ${i}: txid matches`, () => {
    const tx = parseTx(fromHex(v.tx as string));
    assert.equal(toHex(txidTree(tx).digest), v.txid);
  });
  test(`vector ${i}: auth digest matches`, () => {
    const tx = parseTx(fromHex(v.tx as string));
    assert.equal(toHex(authTree(tx).digest), v.auth_digest);
  });
});

test('txidTree exposes every named intermediate node', () => {
  const tree = txidTree(parseTx(fromHex(vectors[0].tx as string)));
  for (const k of [
    'header_digest', 'transparent_digest', 'prevouts_digest', 'sequence_digest', 'outputs_digest',
    'sapling_digest', 'sapling_spends_digest', 'sapling_spends_compact_digest',
    'sapling_spends_noncompact_digest', 'sapling_outputs_digest', 'sapling_outputs_compact_digest',
    'sapling_outputs_memos_digest', 'sapling_outputs_noncompact_digest', 'orchard_digest',
    'orchard_actions_compact_digest', 'orchard_actions_memos_digest', 'orchard_actions_noncompact_digest',
  ]) assert.ok(k in tree.nodes, `missing ${k}`);
});

test('strict mode enforces the Orchard proof size the synthetic vectors ignore', () => {
  const withOrchard = vectors.map((v) => parseTx(fromHex(v.tx as string))).findIndex((t) => t.orchard !== null);
  assert.ok(withOrchard >= 0);
  assert.throws(() => parseTx(fromHex(vectors[withOrchard].tx as string), { strictProofSize: true }), /sizeProofsOrchard/);
});

test('parseTx rejects trailing bytes and truncation', () => {
  const hex = vectors[0].tx as string;
  assert.throws(() => parseTx(fromHex(hex + '00')), /trailing/);
  assert.throws(() => parseTx(fromHex(hex.slice(0, -2))), /truncated/);
});
