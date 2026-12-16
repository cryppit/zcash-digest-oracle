import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { report, type Source } from '../tools/check-block.ts';

// tools/check-block.ts: one raw block from one source, its hash, merkle root and txids compared with a second source,
// the whole-block verdict and each v7 transaction's verdict. Sources are injected here, so no network is used.
const V = JSON.parse(readFileSync(new URL('../vectors/mainnet_blocks.json', import.meta.url), 'utf8')) as {
  blocks: Array<{ height: number; raw: string; hash: string; merkle_root: string; txids: string[] }>;
};
const b = V.blocks[1];
const raw: Source['raw'] = async () => b.raw;
const second: Source['summary'] = async () => ({ hash: b.hash, merkleRoot: b.merkle_root, txids: b.txids });

test('report: a real block agrees with the second source and has no violation', async () => {
  const r = await report(b.height, { raw, summary: second });
  assert.equal(r.hash, b.hash);
  assert.deepEqual(r.secondSource, { hash: true, merkleRoot: true, txids: true });
  assert.deepEqual(r.violations, []);
  assert.equal(r.txCount, 14);
  assert.deepEqual(r.v7, []);
});

test('report: a second source that disagrees on one txid is reported, not hidden', async () => {
  const lying: Source['summary'] = async () => ({ hash: b.hash, merkleRoot: b.merkle_root, txids: [...b.txids.slice(0, -1), '00'.repeat(32)] });
  const r = await report(b.height, { raw, summary: lying });
  assert.deepEqual(r.secondSource, { hash: true, merkleRoot: true, txids: false });
});

test('report: without a second source, the comparison is listed as unchecked', async () => {
  const r = await report(b.height, { raw });
  assert.equal(r.secondSource, null);
  assert.ok(r.unchecked.some((u) => /second source/.test(u)));
});

import { reportFromTxs } from '../tools/check-block.ts';
import { parseBlock } from '../src/block.ts';
import { fromHex, toHex } from '../src/bytes.ts';

// When no explorer has the raw block yet: each raw transaction from the second source, our txids and merkle root
// compared with that source's, each v7 verdict; the header rules are listed as unchecked.
const txHex = new Map(parseBlock(fromHex(b.raw)).txs.map((t) => [t.txid, toHex(t.bytes)]));
const rawTx = async (txid: string) => txHex.get(txid)!;

test('reportFromTxs: our txids and merkle root agree with the source, and the header rules are listed as unchecked', async () => {
  const r = await reportFromTxs(b.height, { summary: second, rawTx });
  assert.deepEqual(r.secondSource, { hash: null, merkleRoot: true, txids: true });
  assert.equal(r.txCount, 14);
  assert.deepEqual(r.violations, []);
  assert.ok(r.unchecked.some((u) => /raw block/.test(u)));
});

test('reportFromTxs: a transaction whose bytes do not give the listed txid is caught', async () => {
  const swapped = async (txid: string) => txHex.get(txid === b.txids[3] ? b.txids[4] : txid)!;
  const r = await reportFromTxs(b.height, { summary: second, rawTx: swapped });
  assert.equal(r.secondSource!.txids, false);
  assert.equal(r.secondSource!.merkleRoot, false);
});
