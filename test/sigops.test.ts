import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { concat, fromHex } from '../src/bytes.ts';
import { legacySigOpCount, p2shSigOpCount, pqInputSigOpCount, txSigOps, MAX_BLOCK_SIGOPS } from '../src/sigops.ts';
import { parseBlockTx } from '../src/block.ts';
import type { TxV7 } from '../src/v7.ts';

// Signature operation counting for the block limit of 20,000: zcashd's GetLegacySigOpCount and GetP2SHSigOpCount as
// zcash_script 0.7.0 (src/script/iter.rs sig_op_count) and Zebra 8.0.0 (zebra-script Sigops, p2sh_sigops) count them,
// and ZIP 273 "Signature operation count" for PQ inputs (zcash_script src/pq.rs SpendingInput::sigop_count).
const b = (...xs: Array<number | Uint8Array>) => concat(...xs.map((x) => (typeof x === 'number' ? Uint8Array.of(x) : x)));
const z = (n: number) => new Uint8Array(n);
const CHECKSIG = 0xac, CHECKSIGVERIFY = 0xad, CHECKMULTISIG = 0xae, CHECKMULTISIGVERIFY = 0xaf;
const CHECKPQSIG = 0xba, CHECKPQSIGVERIFY = 0xbb, CHECKPQSIGADD = 0xbc;
const SIG = 7812;

test('the block limit is 20,000', () => assert.equal(MAX_BLOCK_SIGOPS, 20_000));

test('legacy: CHECKSIG and CHECKSIGVERIFY count 1 each', () => {
  const p2pkh = b(0x76, 0xa9, 0x14, z(20), 0x88, CHECKSIG);
  assert.equal(legacySigOpCount(p2pkh, false), 1);
  assert.equal(legacySigOpCount(b(CHECKSIGVERIFY, CHECKSIG), false), 2);
});

test('legacy: CHECKMULTISIG counts 20, or the key count after OP_1..OP_16 when accurate', () => {
  const twoOfThree = b(0x52, 0x21, z(33), 0x21, z(33), 0x21, z(33), 0x53, CHECKMULTISIG);
  assert.equal(legacySigOpCount(twoOfThree, false), 20);
  assert.equal(legacySigOpCount(twoOfThree, true), 3);
  assert.equal(legacySigOpCount(b(0x60, CHECKMULTISIGVERIFY), true), 16);
  assert.equal(legacySigOpCount(b(0x00, CHECKMULTISIG), true), 20, 'OP_0 is not OP_1..OP_16');
});

test('legacy: opcode bytes inside pushed data are not counted', () => {
  assert.equal(legacySigOpCount(b(0x02, CHECKSIG, CHECKSIG), false), 0);
});

test('legacy: a truncated push stops the count', () => {
  assert.equal(legacySigOpCount(b(CHECKSIG, 0x05, 0x01, CHECKSIG), false), 1);
  assert.equal(legacySigOpCount(b(CHECKSIG, 0x4d, 0x01), false), 1);
});

test('legacy: a push longer than 520 bytes and a disabled opcode do not stop the count', () => {
  assert.equal(legacySigOpCount(b(0x4d, 0x09, 0x02, z(521), CHECKSIG), false), 1);
  assert.equal(legacySigOpCount(b(0x7e, CHECKSIG), false), 1, 'OP_CAT is disabled');
  assert.equal(legacySigOpCount(b(0x53, 0x4d, 0x09, 0x02, z(521), CHECKMULTISIG), true), 20, 'the big push resets the last opcode');
});

test('legacy: PQ checking opcodes are unknown opcodes worth nothing', () => {
  assert.equal(legacySigOpCount(b(CHECKPQSIG, CHECKPQSIGVERIFY, CHECKPQSIGADD), false), 0);
});

test('P2SH: the redeem script (last push of a push-only scriptSig) is counted accurately', () => {
  const redeem = b(0x52, 0x21, z(33), 0x21, z(33), 0x21, z(33), 0x53, CHECKMULTISIG);
  const scriptSig = b(0x00, 0x47, z(71), 0x4c, redeem.length, redeem);
  assert.equal(p2shSigOpCount(scriptSig), 3);
});

test('P2SH: a scriptSig that is not push-only, empty or truncated counts 0', () => {
  const redeem = b(0x51, 0x21, z(33), 0x51, CHECKMULTISIG);
  assert.equal(p2shSigOpCount(b(0x76, 0x4c, redeem.length, redeem)), 0, 'OP_DUP is not a push');
  assert.equal(p2shSigOpCount(new Uint8Array()), 0);
  assert.equal(p2shSigOpCount(b(0x4c, redeem.length + 1, redeem)), 0);
});

/** The shortest push of `data`, as a PQ input script must encode it. */
function push(data: Uint8Array): Uint8Array {
  if (data.length === 0) return Uint8Array.of(0x00);
  if (data.length === 1 && data[0] >= 1 && data[0] <= 16) return Uint8Array.of(0x50 + data[0]);
  if (data.length === 1 && data[0] === 0x81) return Uint8Array.of(0x4f);
  if (data.length <= 75) return b(data.length, data);
  if (data.length <= 255) return b(0x4c, data.length, data);
  if (data.length <= 0xffff) return b(0x4d, data.length & 0xff, data.length >> 8, data);
  return b(0x4e, data.length & 0xff, (data.length >> 8) & 0xff, data.length >> 16, 0, data);
}

test('PQ: every PQ checking opcode in the body counts, executed or not', () => {
  const body = b(0x63, push(z(40)), CHECKPQSIG, 0x67, push(z(40)), CHECKPQSIGVERIFY, 0x51, 0x68);
  const input = b(push(z(SIG)), push(z(SIG)), push(Uint8Array.of(1)), push(body));
  assert.equal(pqInputSigOpCount(input), 2);
});

test('PQ: the count is capped by the check budget, floor(L / 7,812)', () => {
  const body = b(push(z(40)), CHECKPQSIG, push(z(40)), CHECKPQSIGADD, push(z(40)), CHECKPQSIGADD, 0x53, 0x9c);
  const input = b(push(z(SIG)), push(body));
  assert.equal(input.length < 2 * SIG, true);
  assert.equal(pqInputSigOpCount(input), 1);
  const longer = b(push(z(SIG)), push(z(SIG)), push(z(SIG)), push(body));
  assert.equal(pqInputSigOpCount(longer), 3);
});

test('PQ: the budget never exceeds 20 checks', () => {
  const body = b(...Array.from({ length: 25 }, () => b(push(z(40)), CHECKPQSIGVERIFY)), 0x51);
  const args = Array.from({ length: 22 }, () => push(z(SIG)));
  assert.equal(pqInputSigOpCount(b(...args, push(body))), 20);
});

test('PQ: opcode bytes inside the body\'s pushes are not counted, and a truncated push ends the count', () => {
  const body = b(0x02, CHECKPQSIG, CHECKPQSIG, CHECKPQSIG, 0x05, 0x01, CHECKPQSIG);
  const input = b(push(z(SIG)), push(z(SIG)), push(body));
  assert.equal(pqInputSigOpCount(input), 1);
});

test('PQ: legacy opcodes in the body are not counted', () => {
  const body = b(push(z(33)), CHECKSIG, push(z(40)), CHECKPQSIG);
  assert.equal(pqInputSigOpCount(b(push(z(SIG)), push(z(SIG)), push(body))), 1);
});

test('PQ: an input script that is not a PQ input script has no count', () => {
  assert.equal(pqInputSigOpCount(b(0x76, push(z(10)))), null, 'not push-only');
  assert.equal(pqInputSigOpCount(new Uint8Array()), null, 'no body');
  assert.equal(pqInputSigOpCount(b(0x4c, 0x05, z(5))), null, 'not the shortest push');
});

// The first Mainnet NU8 transactions (vectors/mainnet_nu8.json): each PQ input is charged from its body, the legacy count
// never reads a PQ input script, and PQ outputs add nothing.
const nu8 = JSON.parse(readFileSync(new URL('../vectors/mainnet_nu8.json', import.meta.url), 'utf8')) as {
  transactions: Array<{ txid: string; hex: string }>;
};

test('v7: legacy counts come from legacy scripts only, PQ counts from PQ bodies', () => {
  let withPq = 0;
  for (const v of nu8.transactions) {
    const t = parseBlockTx(fromHex(v.hex));
    if (t.version !== 7) continue;
    const tx = t.tx as TxV7;
    const s = txSigOps(t);
    const bundle = tx.transparent;
    const legacyScripts = [
      ...(bundle?.auth?.inputs ?? []).map((a) => a.scriptSig),
      ...(bundle?.outputs ?? []).map((o) => o.scriptPubKey),
    ];
    assert.equal(s.legacy, legacyScripts.reduce((n, f) => n + legacySigOpCount(f.subarray(f[0] < 0xfd ? 1 : f[0] === 0xfd ? 3 : 5), false), 0), v.txid);
    if (bundle && bundle.pqInputs.length > 0) {
      withPq++;
      assert.equal(s.pq >= bundle.pqInputs.length, true, `${v.txid}: each Bonsai spend runs at least one check`);
      assert.deepEqual(s.pqInvalid, [], v.txid);
    } else {
      assert.equal(s.pq, 0, v.txid);
    }
  }
  assert.equal(withPq > 0, true);
});

// The block total, and the block verdict that carries it.
import { checkBlock } from '../src/block.ts';
import { blockSigOps } from '../src/sigops.ts';
import { compactSize } from '../src/bytes.ts';

const BLOCKS = JSON.parse(readFileSync(new URL('../vectors/mainnet_blocks.json', import.meta.url), 'utf8')) as {
  blocks: Array<{ height: number; raw: string }>;
};

test('blockSigOps: over 20,000 is a violation; P2SH unknown leaves the total a lower bound', () => {
  const t = nu8.transactions.map((v) => parseBlockTx(fromHex(v.hex)))
    .find((x) => x.version === 7 && ((x.tx as TxV7).transparent?.outputs.length ?? 0) > 0)!;
  const heavy = structuredClone(t);
  const out = (heavy.tx as TxV7).transparent!.outputs[0];
  out.scriptPubKey = concat(compactSize(1001), new Uint8Array(1001).fill(CHECKMULTISIG)); // 1,001 x 20
  const r = blockSigOps([heavy]);
  assert.equal(r.total >= 20_020, true);
  assert.equal(r.overLimit, true);
  assert.equal(blockSigOps([t]).overLimit, false);
});

test('checkBlock: reports the block\'s signature operations and no longer lists the limit as unchecked when it is complete', () => {
  for (const b of BLOCKS.blocks) {
    const v = checkBlock(fromHex(b.raw), { height: b.height, proofs: false });
    assert.equal(typeof v.sigops.legacy, 'number');
    assert.equal(v.sigops.legacy > 0, true, `${b.height}: coinbase outputs pay to scripts with CHECKSIG`);
    if (v.sigops.p2sh === null) assert.ok(v.unchecked.some((u) => /P2SH/.test(u)), `${b.height}`);
    else assert.ok(!v.unchecked.some((u) => /signature-operation limit/.test(u)), `${b.height}`);
    assert.ok(!v.violations.some((x) => x.rule === 'block-sigops'));
  }
});
