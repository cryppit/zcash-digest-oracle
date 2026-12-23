import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { bonsaiVerify } from '../src/bonsai.ts';
import { digitHashValid, isRegularPosition, keyHealth, signatureHealth, smallestQualifyingCounter, type SignatureRecord } from '../src/bonsai-health.ts';
import { regularSigner } from '../tools/bonsai-signer.ts';
import { signaturesFromFixture } from '../tools/bonsai-health.ts';

// ZIP 274 "Signing": a signer MUST use the smallest qualifying counter at every layer, but verifiers do not check it.
// Two signer builds that pick different counters for the same one-time key make it sign two different digit strings,
// which cheapens forgery. This health check recomputes, from public data only, what the verifier skips.

const KAT = JSON.parse(readFileSync(new URL('../vectors/bonsai_kat.json', import.meta.url), 'utf8')) as {
  cases: Array<{ name: string; valid: boolean; mode: string | null; public_key: string; message: string; context: string; signature: string }>;
};
const CONTEXT_T = new TextEncoder().encode('ZcashT');

test('the smallest qualifying counter is the first counter whose digit hash is valid', () => {
  const c = KAT.cases.find((x) => x.valid && x.mode === 'regular')!;
  const h = signatureHealth(fromHex(c.public_key), fromHex(c.message), fromHex(c.context), fromHex(c.signature));
  assert.ok(h.valid);
  const S = fromHex(c.public_key).subarray(0, 20);
  for (const l of h.layers) {
    assert.equal(smallestQualifyingCounter(S, l.layer, l.tree, l.leaf, l.signed), l.smallest);
    assert.equal(digitHashValid(S, l.layer, l.tree, l.leaf, l.signed, l.smallest), true);
    for (let c2 = 0; c2 < l.smallest; c2++) assert.equal(digitHashValid(S, l.layer, l.tree, l.leaf, l.signed, c2), false, `counter ${c2}`);
  }
  // A search bounded below the smallest finds nothing.
  const l0 = h.layers[0];
  if (l0.smallest > 0) assert.equal(smallestQualifyingCounter(S, 0, l0.tree, l0.leaf, l0.signed, l0.smallest), null);
});

test('every valid known-answer signature uses the smallest counter, except the one Bonsai made to break the rule', () => {
  const valid = KAT.cases.filter((c) => c.valid);
  assert.equal(valid.length, 11);
  for (const c of valid) {
    const h = signatureHealth(fromHex(c.public_key), fromHex(c.message), fromHex(c.context), fromHex(c.signature));
    assert.equal(h.valid, true, c.name);
    if (c.mode === 'regular') assert.equal(h.regularPosition, true, c.name);
    if (c.name === 'second-counter-in-layer-0') {
      // "the bottom layer uses the second qualifying counter instead of the smallest" (Bonsai 0.4.0's own comment)
      assert.equal(h.canonical, false);
      assert.deepEqual(h.layers.map((l) => l.canonical), [false, true, true]);
    } else {
      assert.equal(h.canonical, true, c.name);
      assert.deepEqual(h.layers.map((l) => l.counter), h.layers.map((l) => l.smallest), c.name);
    }
  }
});

test('Bonsai\'s own pair of vectors that "releases a second digit set from one one-time key" is flagged as signed twice', () => {
  const pair = KAT.cases.filter((c) => c.name === '32-byte-message' || c.name === 'second-counter-in-layer-0');
  assert.equal(pair.length, 2);
  const [k] = keyHealth(pair.map((c) => ({ publicKey: fromHex(c.public_key), message: fromHex(c.message), context: fromHex(c.context), signature: fromHex(c.signature) })));
  assert.equal(k.nonCanonical, 1);
  assert.deepEqual(k.signedTwice.map((p) => [p.layer, p.versions]), [[0, 2]]);
  // Every other valid vector, checked as one batch, raises nothing.
  const rest = KAT.cases.filter((c) => c.valid && c.name !== 'second-counter-in-layer-0');
  for (const h of keyHealth(rest.map((c) => ({ publicKey: fromHex(c.public_key), message: fromHex(c.message), context: fromHex(c.context), signature: fromHex(c.signature) })))) {
    assert.equal(h.nonCanonical, 0, h.publicKey);
    assert.deepEqual(h.signedTwice, [], h.publicKey);
  }
});

test('counter 0 is found when it qualifies', () => {
  // Search signed values until counter 0 qualifies (about 1 in 1,000 does), then the smallest must be 0.
  const S = fromHex('a5'.repeat(20));
  let V: Uint8Array | null = null;
  for (let i = 0; i < 1_000_000 && V === null; i++) {
    const v = fromHex(i.toString(16).padStart(40, '0'));
    if (digitHashValid(S, 1, 7, 3, v, 0)) V = v;
  }
  assert.ok(V);
  assert.equal(smallestQualifyingCounter(S, 1, 7, 3, V), 0);
});

test('regular positions are exactly those with bits 25-31, 15 and 7 clear', () => {
  assert.equal(isRegularPosition(0x01ff7f7f), true);
  assert.equal(isRegularPosition(0), true);
  for (const bit of [7, 15, 25, 26, 31]) assert.equal(isRegularPosition(0x01ff7f7f | (2 ** bit)), false, `bit ${bit}`);
});

test('an invalid signature never counts towards signed-twice, even when its one-time bytes differ', () => {
  const good = signer.sign(msg(6), CONTEXT_T);
  const bad = good.slice();
  bad[3980 + 4] ^= 1; // the first chain value of the bottom layer: the digit hash still passes, the root does not
  const [k] = keyHealth([good, bad].map((signature) => ({ publicKey: signer.publicKey, message: msg(6), context: CONTEXT_T, signature })));
  assert.equal(k.signatures, 2);
  assert.equal(k.invalid, 1);
  assert.deepEqual(k.signedTwice, []);
});

test('an invalid signature gets no counter verdict', () => {
  const c = KAT.cases.find((x) => x.valid && x.mode === 'regular')!;
  const sig = fromHex(c.signature);
  sig[sig.length - 1] ^= 1;
  const h = signatureHealth(fromHex(c.public_key), fromHex(c.message), fromHex(c.context), sig);
  assert.equal(h.valid, false);
  assert.deepEqual(h.layers, []);
  assert.equal(h.canonical, null);
});

const signer = regularSigner(fromHex('5a'.repeat(40)), fromHex('a5'.repeat(20)));
const msg = (i: number) => fromHex(i.toString(16).padStart(2, '0').repeat(32));

test('a signer that skips its first qualifying counter makes a signature verifiers accept and the health check flags', () => {
  const sig = signer.sign(msg(1), CONTEXT_T, false, { skipQualifying: [1, 0, 0] });
  assert.equal(bonsaiVerify(signer.publicKey, msg(1), CONTEXT_T, sig), true);
  const h = signatureHealth(signer.publicKey, msg(1), CONTEXT_T, sig);
  assert.equal(h.valid, true);
  assert.equal(h.canonical, false);
  assert.ok(h.layers[0].counter > h.layers[0].smallest);
  assert.equal(h.layers[1].counter, h.layers[1].smallest);
  assert.equal(h.layers[2].counter, h.layers[2].smallest);
});

test('two builds on one seed: the same message signed with different counters signs one one-time key twice', () => {
  const records: SignatureRecord[] = [
    { publicKey: signer.publicKey, message: msg(2), context: CONTEXT_T, signature: signer.sign(msg(2), CONTEXT_T) },
    { publicKey: signer.publicKey, message: msg(2), context: CONTEXT_T, signature: signer.sign(msg(2), CONTEXT_T, false, { skipQualifying: [1, 0, 0] }) },
  ];
  const [k] = keyHealth(records);
  assert.equal(k.signatures, 2);
  assert.equal(k.invalid, 0);
  assert.equal(k.nonCanonical, 1);
  // Only the bottom layer's one-time key signed two different values; the layers above signed the same root.
  assert.deepEqual(k.signedTwice.map((p) => p.layer), [0]);
});

test('an honest key that reaches a position again repeats its one-time signature byte for byte, which is not flagged', () => {
  // Signing is deterministic, so message 3 signed twice lands on the same positions with identical one-time signatures.
  const records: SignatureRecord[] = [3, 4, 5, 3].map((i) => ({ publicKey: signer.publicKey, message: msg(i), context: CONTEXT_T, signature: signer.sign(msg(i), CONTEXT_T) }));
  const [k] = keyHealth(records);
  assert.equal(k.signatures, 4);
  assert.equal(k.nonCanonical, 0);
  assert.deepEqual(k.signedTwice, []);
  assert.ok(k.positionsSeen <= 9, `${k.positionsSeen} distinct positions for 4 signatures of 3 layers: the repeat adds none`);
  assert.equal(k.regularBudget, 2 ** 21);
  assert.equal(k.highVolumeBudget, 2 ** 28);
});

// Real PQ spends, collected exactly as the consensus check sees them (tools/bonsai-health.ts).
const realSignatures = (file: string) => signaturesFromFixture(new URL(`../vectors/${file}`, import.meta.url));

test('every Bonsai signature in the first 8 Mainnet PQ spends uses the smallest counter, and no one-time key signed twice', () => {
  const records = realSignatures('mainnet_nu8.json');
  assert.equal(records.length, 10);
  for (const r of records) {
    const h = signatureHealth(r.publicKey, r.message, r.context, r.signature);
    assert.equal(h.valid, true);
    assert.equal(h.canonical, true);
  }
  for (const k of keyHealth(records)) {
    assert.equal(k.nonCanonical, 0);
    assert.deepEqual(k.signedTwice, []);
  }
});

test('the same holds for all 29 Bonsai signatures of the 28 Testnet PQ inputs (one input has two keys)', () => {
  const records = realSignatures('testnet_pq.json');
  assert.equal(records.length, 29); // b409d43e…: one PQ input whose script checks two keys
  // One key signed 19 inputs of one transaction (d42c785d…): the largest real test of signed-twice here.
  assert.ok(keyHealth(records).some((k) => k.signatures >= 19));
  for (const k of keyHealth(records)) {
    assert.equal(k.invalid, 0);
    assert.equal(k.nonCanonical, 0);
    assert.deepEqual(k.signedTwice, []);
  }
});
