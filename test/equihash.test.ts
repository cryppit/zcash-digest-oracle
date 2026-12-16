import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { equihashValid, equihashTree, compactToTarget, powHashBelowTarget, MAINNET_POW_LIMIT } from '../src/equihash.ts';
import { parseBlock, checkBlock } from '../src/block.ts';

// Equihash (n = 200, k = 9, protocol spec §7.6.1) and the target check (§7.7.4) on real Mainnet headers.
const V = JSON.parse(readFileSync(new URL('../vectors/mainnet_blocks.json', import.meta.url), 'utf8')) as {
  blocks: Array<{ height: number; raw: string }>;
};
const headers = V.blocks.map((b) => parseBlock(fromHex(b.raw)).header.raw.slice());

test('equihash: every real Mainnet header has a valid solution', () => {
  for (const h of headers) assert.equal(equihashValid(h), true);
});

test('equihash: one changed bit anywhere in the solution makes it invalid', () => {
  for (const at of [143, 144, 700, 1486]) {
    const h = headers[0].slice(); h[at] ^= 1;
    assert.equal(equihashValid(h), false, `byte ${at}`);
  }
});

test('equihash: a changed nonce or time makes the solution invalid', () => {
  for (const at of [100 /* time */, 120 /* nonce */]) {
    const h = headers[1].slice(); h[at] ^= 1;
    assert.equal(equihashValid(h), false, `byte ${at}`);
  }
});

test('equihash: swapping the two halves of the solution breaks the index order rule', () => {
  // Solution indices are 21 bits each; 256 indices are 5376 bits = 672 bytes, so the halves are whole bytes.
  const h = headers[2].slice();
  const sol = h.subarray(143);
  const swapped = new Uint8Array([...sol.subarray(672), ...sol.subarray(0, 672)]);
  h.set(swapped, 143);
  assert.equal(equihashValid(h), false);
});

test('equihash tree: leaves that collide at every level but leave the last 20 bits nonzero are invalid', () => {
  const idx = Array.from({ length: 512 }, (_, i) => i);
  const same = Array.from({ length: 512 }, () => new Uint8Array(25).fill(7));
  assert.equal(equihashTree(same, idx), true); // all equal: every XOR is zero
  const d = new Uint8Array(25); d[24] = 1; // bit 199: only the final all-zero check can see it
  const off = same.map((h) => h.slice()); off[1] = off[1].map((v, t) => v ^ d[t]);
  assert.equal(equihashTree(off, idx), false);
  const early = same.map((h) => h.slice()); early[1][0] ^= 0x80; // bit 0: the first level sees it
  assert.equal(equihashTree(early, idx), false);
  assert.equal(equihashTree(same, [1, 0, ...idx.slice(2)]), false); // order
  assert.equal(equihashTree(same, [0, 600, 1, 600, ...idx.slice(4)]), false); // distinct: order holds, 600 repeats
});

test('target: compact bits decode as in Bitcoin, and the Mainnet limit is 0x0007ffff…', () => {
  assert.equal(compactToTarget(0x1d00ffff), 0xffffn << 208n);
  assert.equal(compactToTarget(0x1f07ffff), 0x7ffffn << 224n); // compact form is lossy
  assert.ok(compactToTarget(0x1f07ffff) <= MAINNET_POW_LIMIT);
  assert.equal(MAINNET_POW_LIMIT, BigInt('0x0007' + 'f'.repeat(60)));
  assert.throws(() => compactToTarget(0x1d80ffff), /negative/);
});

test('target: real headers hash below their target; a much harder target fails', () => {
  for (const h of headers) assert.equal(powHashBelowTarget(h), true);
  const hard = headers[0].slice();
  new DataView(hard.buffer).setUint32(104, 0x1a000001, true); // bits field
  assert.equal(powHashBelowTarget(hard), false);
});

test('checkBlock: a broken solution is a pow violation', () => {
  const b = V.blocks[0];
  const raw = fromHex(b.raw); raw[800] ^= 1;
  const v = checkBlock(raw, { height: b.height });
  assert.ok(v.violations.some((x) => x.rule === 'equihash'), JSON.stringify(v.violations));
  assert.ok(!checkBlock(fromHex(b.raw), { height: b.height }).unchecked.some((u) => /Equihash/.test(u)));
});
