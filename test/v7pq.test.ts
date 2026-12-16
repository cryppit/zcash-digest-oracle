import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fromHex, concat, compactSize, i64le } from '../src/bytes.ts';
import { parseV7, sighashV7, type SpentCoins } from '../src/v7.ts';
import { checkTransparentSignaturesV7 } from '../src/transparent.ts';
import { verdictV7 } from '../src/consensus.ts';
import { pqCommitment } from '../src/pq.ts';
import { regularSigner } from '../tools/bonsai-signer.ts';

// End to end: a v7 transaction with one PQ input spending a single-key Bonsai coin (ZIP 273), signed by the test signer
// over the input's ZIP 248 variant 0 digest with the context "ZcashT", then checked through the transaction checker.
const signer = regularSigner(fromHex('5a'.repeat(40)), fromHex('a5'.repeat(20)));
const other = regularSigner(fromHex('5b'.repeat(40)), fromHex('b5'.repeat(20)));
const body = (pk: Uint8Array) => concat(Uint8Array.of(0x28), pk, Uint8Array.of(0xba));
const pushBig = (b: Uint8Array) => (b.length <= 75 ? concat(Uint8Array.of(b.length), b) : concat(Uint8Array.of(0x4d, b.length & 0xff, b.length >> 8), b));
const CTX = new TextEncoder().encode('ZcashT');

const HEADER = fromHex('07000080' + '20a38787' + '9230e142' + '00000000');
const entry = (type: number, data: Uint8Array) => concat(Uint8Array.of(type, 0), compactSize(data.length), data);
function v7(inputScript: Uint8Array, lockTime = 0, sequence = 'ffffffff'): Uint8Array {
  const lt = new Uint8Array(4); new DataView(lt.buffer).setUint32(0, lockTime, true);
  const effects = concat(
    Uint8Array.of(0x00), // legacy inputs
    Uint8Array.of(0x01), i64le(900n), Uint8Array.of(0x00), // one legacy output, empty script
    Uint8Array.of(0x01), fromHex('07'.repeat(32) + '01000000'), fromHex(sequence), // one PQ input
    Uint8Array.of(0x00), // PQ outputs
    lt,
  );
  const auth = concat(Uint8Array.of(0x01, 0x00), compactSize(inputScript.length), inputScript);
  const deltas = concat(Uint8Array.of(0x02), Uint8Array.of(0, 0), i64le(100n), Uint8Array.of(5, 0), i64le(-100n));
  return concat(HEADER, deltas, Uint8Array.of(0x01), entry(0, effects), Uint8Array.of(0x01), entry(0, auth));
}
const coin = (pk: Uint8Array, value = 1000n) => ({ value, format: 0, scheme: 1, commitment: pqCommitment(body(pk)) });
const spentFor = (pk: Uint8Array, value = 1000n): SpentCoins => ({ legacy: [], pq: [coin(pk, value)] });

function signed(by = signer, spent = spentFor(signer.publicKey), lockTime = 0, sequence = 'ffffffff'): Uint8Array {
  const digest = sighashV7(parseV7(v7(Uint8Array.of(0x00), lockTime, sequence)), spent, { kind: 'pq', index: 0 }).digest;
  return v7(concat(pushBig(by.sign(digest, CTX)), pushBig(body(signer.publicKey))), lockTime, sequence);
}
const good = signed();

test('v7 PQ input: a Bonsai-signed single-key spend verifies through the transaction checker', () => {
  assert.equal(parseV7(good).transparent!.auth!.pqInputs[0].scriptSig.length, 3 + 7858);
  assert.deepEqual(checkTransparentSignaturesV7(parseV7(good), spentFor(signer.publicKey)), { violations: [], verified: 1, unchecked: [] });
  const v = verdictV7(good, { spent: spentFor(signer.publicKey) });
  assert.deepEqual(v.violations, []);
  assert.ok(!v.unchecked.some((u) => /PQ/.test(u)), v.unchecked.join('; '));
});

test('v7 PQ input: the input script is outside the txid, but the signature commits to the spent coin', () => {
  assert.equal(verdictV7(good).txid, verdictV7(v7(Uint8Array.of(0x00))).txid);
  assert.ok(verdictV7(good).txid);
  // The same signature with the coin one zatoshi different: the digest changes and the spend is invalid.
  const r = checkTransparentSignaturesV7(parseV7(good), spentFor(signer.publicKey, 1001n));
  assert.equal(r.verified, 0);
  assert.match(r.violations[0].detail, /pq-null-fail/);
});

test('v7 PQ input: another key\'s signature, or a coin committing to another body, is invalid', () => {
  const byOther = signed(other);
  assert.match(checkTransparentSignaturesV7(parseV7(byOther), spentFor(signer.publicKey)).violations[0].detail, /pq-null-fail/);
  assert.match(checkTransparentSignaturesV7(parseV7(good), spentFor(other.publicKey)).violations[0].detail, /pq-commitment/);
});

test('v7 PQ input: without spent coins the PQ signatures are listed as unchecked', () => {
  assert.ok(verdictV7(good).unchecked.some((u) => u.includes('PQ input signatures')));
});

test('v7 PQ input: the full verdict runs PQ signatures for a transaction with no legacy inputs', () => {
  // Regression: the consensus layer ran transparent signature checks only when legacy inputs existed, so a PQ-only
  // transaction with a bad signature was accepted by verdictV7 (found by test/describe.test.ts, 16 Dec).
  const byOther = verdictV7(signed(other), { spent: spentFor(signer.publicKey) });
  assert.ok(byOther.violations.some((v) => v.rule === 'pq-spend-failed' && /pq-null-fail/.test(v.detail)), JSON.stringify(byOther.violations));
  assert.equal(byOther.accepted, false);
  const ok = verdictV7(good, { spent: spentFor(signer.publicKey) });
  assert.equal(ok.accepted, true);
  assert.deepEqual(ok.violations, []);
});
