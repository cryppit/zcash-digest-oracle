import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { blake2b } from '@noble/hashes/blake2b';
import { fromHex, toHex, concat } from '../src/bytes.ts';
import { parseBlock, merkleRoot, authDataRoot, checkBlock } from '../src/block.ts';

// Three real Mainnet blocks (2, 14 and 7 transactions). The raw bytes come from one explorer (Blockchair); the expected
// hash, previous hash, merkle root, bits and txids come from a second (Zecblock), so the check is against values this
// code did not produce.
const V = JSON.parse(readFileSync(new URL('../vectors/mainnet_blocks.json', import.meta.url), 'utf8')) as {
  blocks: Array<{ height: number; raw: string; hash: string; previous_hash: string; merkle_root: string; bits: string; txids: string[] }>;
};
const rev = (h: string) => toHex(fromHex(h).reverse());

for (const b of V.blocks) {
  test(`block ${b.height}: header, block hash and every txid match a second explorer`, () => {
    const blk = parseBlock(fromHex(b.raw));
    assert.equal(blk.header.raw.length, 1487);
    assert.equal(blk.hash, b.hash);
    assert.equal(rev(toHex(blk.header.prevHash)), b.previous_hash);
    assert.equal(blk.header.bits.toString(16).padStart(8, '0'), b.bits);
    assert.deepEqual(blk.txs.map((t) => t.txid), b.txids);
  });

  test(`block ${b.height}: the merkle root of our txids is the header's and the explorer's`, () => {
    const blk = parseBlock(fromHex(b.raw));
    const root = merkleRoot(blk.txs.map((t) => fromHex(t.txid).reverse()));
    assert.equal(toHex(root), toHex(blk.header.merkleRoot));
    assert.equal(rev(toHex(root)), b.merkle_root);
  });

  test(`block ${b.height}: checkBlock finds no violation and lists what it could not check`, () => {
    const v = checkBlock(fromHex(b.raw), { height: b.height });
    assert.deepEqual(v.violations, []);
    assert.ok(v.unchecked.some((u) => /history/i.test(u)), 'the chain history root is not available, so says so');
  });
}

test('merkleRoot: one leaf is its own root; an odd level repeats its last node (as Bitcoin does)', () => {
  const a = new Uint8Array(32).fill(1), b2 = new Uint8Array(32).fill(2), c = new Uint8Array(32).fill(3);
  assert.deepEqual(merkleRoot([a]), a);
  const sha256d = (x: Uint8Array) => new Uint8Array(require_sha256(require_sha256(x)));
  const ab = sha256d(concat(a, b2)), cc = sha256d(concat(c, c));
  assert.deepEqual(merkleRoot([a, b2, c]), sha256d(concat(ab, cc)));
});

test('authDataRoot: ZIP 244 tree of height ceil(log2 n), padded with zero leaves, nodes personalised ZcashAuthDatHash', () => {
  const H = (l: Uint8Array, r: Uint8Array) => blake2b(concat(l, r), { dkLen: 32, personalization: new TextEncoder().encode('ZcashAuthDatHash') });
  const a = new Uint8Array(32).fill(1), b2 = new Uint8Array(32).fill(2), c = new Uint8Array(32).fill(3), z = new Uint8Array(32);
  assert.deepEqual(authDataRoot([a]), a);
  assert.deepEqual(authDataRoot([a, b2]), H(a, b2));
  assert.deepEqual(authDataRoot([a, b2, c]), H(H(a, b2), H(c, z)));
});

test('checkBlock: a changed output value breaks the merkle root', () => {
  const b = V.blocks[0];
  const raw = fromHex(b.raw);
  const value = (parseBlock(raw).txs[0].tx as { vout: Array<{ value: Uint8Array }> }).vout[0].value;
  const at = value.byteOffset - raw.byteOffset;
  const bad = raw.slice(); bad[at] ^= 1;
  assert.deepEqual(checkBlock(bad, { height: b.height }).violations.map((x) => x.rule), ['merkle-root']);
});

test('checkBlock: a changed coinbase script keeps the txids (scripts are authorizing data, ZIP 244) but moves the auth data root', () => {
  const b = V.blocks[0];
  const raw = fromHex(b.raw);
  const at = toHex(raw).indexOf(toHex(new TextEncoder().encode('Foundry'))) / 2;
  assert.ok(at > 1487);
  const bad = raw.slice(); bad[at] ^= 0x20;
  const good = checkBlock(raw, { height: b.height }), changed = checkBlock(bad, { height: b.height });
  assert.deepEqual(changed.violations, []);
  assert.notEqual(changed.authDataRoot, good.authDataRoot);
  assert.deepEqual(parseBlock(bad).txs.map((t) => t.txid), b.txids);
});

test('checkBlock: the coinbase must be first and only first', () => {
  const b = V.blocks[1];
  const blk = parseBlock(fromHex(b.raw));
  const swapped = concat(blk.header.raw, new Uint8Array([blk.txs.length]), blk.txs[1].bytes, blk.txs[0].bytes, ...blk.txs.slice(2).map((t) => t.bytes));
  const v = checkBlock(swapped, { height: b.height });
  assert.ok(v.violations.some((x) => x.rule === 'coinbase-position'), JSON.stringify(v.violations));
});

test('checkBlock: a coinbase whose height does not match the block is a violation', () => {
  const b = V.blocks[0];
  const v = checkBlock(fromHex(b.raw), { height: b.height + 1 });
  assert.ok(v.violations.some((x) => x.rule === 'coinbase-height'), JSON.stringify(v.violations));
});

import { sha256 } from '@noble/hashes/sha256';
function require_sha256(x: Uint8Array): Uint8Array { return sha256(x); }

test('checkBlock: every transaction carries the branch ID of its height (NU7 here; NU8 from 3,685,000)', () => {
  const b = V.blocks[1];
  assert.deepEqual(checkBlock(fromHex(b.raw), { height: b.height }).violations, []);
  const v = checkBlock(fromHex(b.raw), { height: 3_685_000 }); // the same NU7 transactions in the first NU8 block
  const ids = v.violations.filter((x) => x.rule === 'branch-id');
  assert.equal(ids.length, b.txids.length);
  assert.match(ids[0].detail, /0x77190ad9.*0x42e13092/);
});

test('checkBlock: below NU6.3 the branch ID is not checked and says so', () => {
  const b = V.blocks[0];
  const v = checkBlock(fromHex(b.raw), { height: 3_000_000 });
  assert.ok(!v.violations.some((x) => x.rule === 'branch-id'));
  assert.ok(v.unchecked.some((u) => /branch ID/.test(u)));
});

test('checkBlock: Sapling proofs are verified (block 3,679,804), and a broken one is a violation', () => {
  const b = V.blocks.find((x) => x.height === 3_679_804)!;
  const raw = fromHex(b.raw);
  const good = checkBlock(raw, { height: b.height });
  assert.deepEqual(good.violations, []);
  assert.ok(good.proofs.sapling > 0);
  assert.ok(good.unchecked.some((u) => /Orchard and Ironwood proofs/.test(u)));
  const blk = parseBlock(raw);
  const t = blk.txs.find((x) => x.tx.sapling && x.tx.sapling.spends.length > 0)!;
  const proof = (t.tx as { sapling: { spends: Array<{ zkproof: Uint8Array }> } }).sapling.spends[0].zkproof;
  const bad = raw.slice(); bad[proof.byteOffset - raw.byteOffset + 150] ^= 1; // inside C; proofs are authorizing data
  assert.ok(checkBlock(bad, { height: b.height }).violations.some((x) => x.rule === 'sapling-spend-proof'));
});
