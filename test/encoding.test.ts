import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { parseBlockTx, parseBlock, type BlockTx } from '../src/block.ts';
import { encodingViolations, KNOWN_BRANCH_IDS } from '../src/encoding.ts';
import type { TxV5 } from '../src/tx.ts';
import type { TxV7 } from '../src/v7.ts';

// Encoding validity that Zebra 8.0.0 enforces while it parses a transaction (librustzcash zcash_primitives 0.32.0,
// orchard 0.17.0, zcash_protocol 0.12.0): a branch ID it knows, monetary ranges, and canonical, valid curve points and
// field elements in shielded bundles. Mutation fuzzing (32,964 mutants, 22 Dec 2026) found these 113 times where we
// accepted a transaction Zebra rejects.
const load = (f: string) => JSON.parse(readFileSync(new URL(`../vectors/${f}`, import.meta.url), 'utf8'));
const real: BlockTx[] = [
  ...load('mainnet_v5.json').rows.map((r: { tx: string }) => parseBlockTx(fromHex(r.tx))),
  ...load('mainnet_orchard.json').rows.map((r: { tx: string }) => parseBlockTx(fromHex(r.tx))),
  ...load('mainnet_nu8.json').transactions.map((r: { hex: string }) => parseBlockTx(fromHex(r.hex))),
  ...load('mainnet_nu8_coinbase.json').transactions.map((r: { hex: string }) => parseBlockTx(fromHex(r.hex))),
  ...load('mainnet_blocks.json').blocks.flatMap((b: { raw: string }) => parseBlock(fromHex(b.raw)).txs),
];
const rules = (t: BlockTx) => encodingViolations(t.tx).map((v) => v.rule);
const clone = <T>(x: T): T => structuredClone(x);
const filled = (n: number) => new Uint8Array(32).fill(n);
const le = (x: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++) b[i] = Number((x >> BigInt(8 * i)) & 0xffn); return b; };
const PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001n;
const BLS_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

test('every real Mainnet transaction in the vectors has no encoding violation', () => {
  assert.ok(real.length > 40);
  for (const t of real) assert.deepEqual(rules(t), [], t.txid);
});

test('branch ID: the 13 known IDs, and nothing else', () => {
  assert.equal(KNOWN_BRANCH_IDS.size, 13);
  for (const id of [0, 0x5ba81b19, 0x76b809bb, 0x2bb40e60, 0xf5b9230b, 0xe9ff75a6, 0xc2d6d0b4, 0xc8e71055, 0x4dec4df0, 0x5437f330, 0x37a5165b, 0x77190ad9, 0x42e13092]) assert.ok(KNOWN_BRANCH_IDS.has(id), id.toString(16));
  const v7 = clone(real.find((t) => t.version === 7)!.tx as TxV7);
  v7.consensusBranchId = 0x42e13093;
  assert.deepEqual(encodingViolations(v7).map((v) => v.rule), ['branch-id-unknown']);
  const v5 = clone(real.find((t) => t.version === 5)!.tx as TxV5);
  v5.consensusBranchId = Uint8Array.of(0x93, 0x30, 0xe1, 0x42);
  assert.deepEqual(encodingViolations(v5).map((v) => v.rule), ['branch-id-unknown']);
});

test('v7 coinbase: blockSubsidy above MAX_MONEY is rejected, MAX_MONEY itself is fine', () => {
  const cb = clone(real.find((t) => t.version === 7 && t.coinbase)!.tx as TxV7);
  cb.coinbase!.blockSubsidy = 2_100_000_000_000_000n;
  assert.deepEqual(encodingViolations(cb), []);
  cb.coinbase!.blockSubsidy = 2_100_000_000_000_001n;
  assert.deepEqual(encodingViolations(cb).map((v) => v.rule), ['coinbase-subsidy-range']);
});

test('v5/v6 transparent output values must be within 0..MAX_MONEY', () => {
  const t = clone(real.find((x) => x.version === 5 && (x.tx as TxV5).vout.length > 0)!.tx as TxV5);
  const set = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, v, true); t.vout[0].value = b; };
  set(2_100_000_000_000_000n); assert.deepEqual(encodingViolations(t), []);
  set(2_100_000_000_000_001n); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['output-value-range']);
  set(-1n); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['output-value-range']);
});

type Pool = 'orchard' | 'ironwood';
const withPool = (version: number, pool: Pool) => real.find((t) => t.version === version && (t.tx as unknown as Record<Pool, { actions: unknown[] } | null>)[pool]?.actions.length);
const bundle = (t: TxV5 | TxV7, pool: Pool) => (t as unknown as Record<Pool, { actions: Array<Record<'cv' | 'rk' | 'ephemeralKey' | 'nullifier' | 'cmx', Uint8Array>>; anchor?: Uint8Array; auth?: { anchor: Uint8Array } | null }>)[pool];

for (const [version, pool] of [[5, 'orchard'], [6, 'ironwood'], [7, 'ironwood']] as const) {
  test(`v${version} ${pool}: cv may be the identity; rk and epk may not; all must be valid points`, () => {
    const base = withPool(version, pool);
    assert.ok(base, `a v${version} ${pool} vector`);
    const mk = () => clone(base!.tx as TxV5 | TxV7);
    let t = mk(); bundle(t, pool).actions[0].cv = new Uint8Array(32); assert.deepEqual(encodingViolations(t), []);
    t = mk(); bundle(t, pool).actions[0].cv = filled(0xff); assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-cv-encoding`]);
    t = mk(); bundle(t, pool).actions[0].rk = new Uint8Array(32); assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-rk-encoding`]);
    t = mk(); bundle(t, pool).actions[0].ephemeralKey = new Uint8Array(32); assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-epk-encoding`]);
    t = mk(); bundle(t, pool).actions[0].ephemeralKey = le(PALLAS_P); assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-epk-encoding`]);
  });

  test(`v${version} ${pool}: nullifier, cmx and anchor must be canonical field elements (< p)`, () => {
    const base = withPool(version, pool);
    assert.ok(base, `a v${version} ${pool} vector`);
    const mk = () => clone(base!.tx as TxV5 | TxV7);
    for (const field of ['nullifier', 'cmx'] as const) {
      let t = mk(); bundle(t, pool).actions[0][field] = le(PALLAS_P - 1n); assert.deepEqual(encodingViolations(t), [], field);
      t = mk(); bundle(t, pool).actions[0][field] = le(PALLAS_P); assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-${field}-encoding`]);
    }
    const t = mk();
    const b = bundle(t, pool);
    if (version === 7) b.auth!.anchor = le(PALLAS_P); else b.anchor = le(PALLAS_P);
    assert.deepEqual(encodingViolations(t).map((v) => v.rule), [`${pool}-anchor-encoding`]);
  });
}

const withSapling = () => real.find((t) => t.version === 5 && (t.tx as TxV5).sapling && (t.tx as TxV5).sapling!.spends.length > 0 && (t.tx as TxV5).sapling!.outputs.length > 0);

test('Sapling: cv must be a valid point of large order; rk a valid point; cmu and anchor canonical (< r)', () => {
  const base = withSapling();
  assert.ok(base, 'a v5 vector with Sapling spends and outputs');
  const mk = () => clone(base!.tx as TxV5);
  const IDENTITY = (() => { const b = new Uint8Array(32); b[0] = 1; return b; })(); // (u, v) = (0, 1)
  let t = mk(); t.sapling!.outputs[0].cv = IDENTITY; assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['sapling-cv-encoding']);
  t = mk(); t.sapling!.spends[0].cv = filled(0xff); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['sapling-cv-encoding']);
  t = mk(); t.sapling!.spends[0].rk = filled(0xff); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['sapling-rk-encoding']);
  t = mk(); t.sapling!.spends[0].rk = IDENTITY; assert.deepEqual(encodingViolations(t), [], 'small-order rk is checked later, with the signature');
  t = mk(); t.sapling!.outputs[0].cmu = le(BLS_R - 1n); assert.deepEqual(encodingViolations(t), []);
  t = mk(); t.sapling!.outputs[0].cmu = le(BLS_R); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['sapling-cmu-encoding']);
  t = mk(); t.sapling!.anchor = le(BLS_R); assert.deepEqual(encodingViolations(t).map((v) => v.rule), ['sapling-anchor-encoding']);
});

// The checks run inside the transaction verdict (v7) and the whole-block check (every version).
import { verdictV7 } from '../src/consensus.ts';
import { checkBlock } from '../src/block.ts';

test('verdictV7 rejects a v7 transaction with an unknown branch ID, with the encoding rule', () => {
  const raw = fromHex(load('mainnet_nu8.json').transactions[0].hex);
  raw[8] ^= 0x01; // consensusBranchId is bytes 8..11 of a v7 header
  const v = verdictV7(raw, {});
  assert.equal(v.accepted, false);
  assert.ok(v.violations.some((x) => x.rule === 'branch-id-unknown'), JSON.stringify(v.violations));
});

test('checkBlock reports encoding violations of v5/v6 transactions', () => {
  const b = load('mainnet_blocks.json').blocks.find((x: { raw: string }) => parseBlock(fromHex(x.raw)).txs.some((t) => t.version !== 7));
  const blk = parseBlock(fromHex(b.raw));
  const i = blk.txs.findIndex((t) => t.version !== 7);
  const raw = fromHex(b.raw);
  const off = blk.txs[i].bytes.byteOffset - raw.byteOffset;
  const mutated = raw.slice();
  mutated[off + 8] ^= 0x01; // consensusBranchId of a v5/v6 transaction
  const v = checkBlock(mutated, { height: b.height, proofs: false });
  assert.ok(v.violations.some((x) => x.rule === 'branch-id-unknown'), JSON.stringify(v.violations.map((x) => x.rule)));
});
