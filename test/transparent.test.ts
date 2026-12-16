import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { fromHex, toHex, concat } from '../src/bytes.ts';
import { parseV7, sighashV7, type SpentCoins } from '../src/v7.ts';
import { checkP2PKH, checkTransparentSignaturesV7 } from '../src/transparent.ts';
import { checkConsensusV7, verdictV7 } from '../src/consensus.ts';

// Fixed test keys (never used anywhere else).
const PRIV = fromHex('11'.repeat(32));
const OTHER = fromHex('22'.repeat(32));
const pub = (k: Uint8Array) => secp256k1.getPublicKey(k, true);
const hash160 = (b: Uint8Array) => ripemd160(sha256(b));
const p2pkh = (pk: Uint8Array) => concat(fromHex('76a914'), hash160(pk), fromHex('88ac'));
const push = (b: Uint8Array) => concat(Uint8Array.of(b.length), b);
const der = (k: Uint8Array, msg: Uint8Array) => secp256k1.sign(msg, k, { lowS: true, prehash: false }).toDERRawBytes();
const scriptSig = (sig: Uint8Array, hashType: number, pk: Uint8Array) => concat(push(concat(sig, Uint8Array.of(hashType))), push(pk));
const MSG = sha256(new TextEncoder().encode('test sighash'));

test('P2PKH: a valid signature over the sighash verifies', () => {
  assert.deepEqual(checkP2PKH(scriptSig(der(PRIV, MSG), 0x01, pub(PRIV)), p2pkh(pub(PRIV)), MSG), { status: 'verified' });
});

test('P2PKH: a signature over a different digest, or by another key, is invalid', () => {
  const other = sha256(MSG);
  assert.equal(rule(checkP2PKH(scriptSig(der(PRIV, other), 0x01, pub(PRIV)), p2pkh(pub(PRIV)), MSG)), 'signature-invalid');
  assert.equal(rule(checkP2PKH(scriptSig(der(OTHER, MSG), 0x01, pub(PRIV)), p2pkh(pub(PRIV)), MSG)), 'signature-invalid');
});

test('P2PKH: a public key that does not hash to the script is rejected', () => {
  assert.equal(rule(checkP2PKH(scriptSig(der(OTHER, MSG), 0x01, pub(OTHER)), p2pkh(pub(PRIV)), MSG)), 'pubkey-hash-mismatch');
});

test('P2PKH: a hash_type other than SIGHASH_ALL is rejected even with a valid signature (ZIP 248 bundle-local rule)', () => {
  for (const ht of [0x02, 0x03, 0x81]) {
    assert.equal(rule(checkP2PKH(scriptSig(der(PRIV, MSG), ht, pub(PRIV)), p2pkh(pub(PRIV)), MSG)), 'hash-type-not-all');
  }
});

test('P2PKH: a non-strict DER signature is rejected (BIP 66)', () => {
  const sig = der(PRIV, MSG);
  // Re-encode r with an unnecessary leading zero byte.
  const lenR = sig[3];
  const r = sig.subarray(4, 4 + lenR);
  const rest = sig.subarray(4 + lenR);
  const padded = concat(Uint8Array.of(0x30, sig[1] + 1, 0x02, lenR + 1, 0x00), r, rest);
  assert.equal(rule(checkP2PKH(scriptSig(padded, 0x01, pub(PRIV)), p2pkh(pub(PRIV)), MSG)), 'signature-encoding');
});

test('P2PKH: a high-S signature verifies (low S is relay policy, not consensus)', () => {
  const s = secp256k1.sign(MSG, PRIV, { lowS: true, prehash: false });
  const high = new secp256k1.Signature(s.r, secp256k1.CURVE.n - s.s).toDERRawBytes();
  assert.deepEqual(checkP2PKH(scriptSig(high, 0x01, pub(PRIV)), p2pkh(pub(PRIV)), MSG), { status: 'verified' });
});

test('P2PKH: extra pushes below the signature and key are allowed; fewer than two pushes fail', () => {
  const ok = concat(push(fromHex('aa')), scriptSig(der(PRIV, MSG), 0x01, pub(PRIV)));
  assert.deepEqual(checkP2PKH(ok, p2pkh(pub(PRIV)), MSG), { status: 'verified' });
  assert.equal(rule(checkP2PKH(push(pub(PRIV)), p2pkh(pub(PRIV)), MSG)), 'script-failed');
});

test('P2PKH: an empty signature fails the script without an encoding error', () => {
  assert.equal(rule(checkP2PKH(concat(Uint8Array.of(0x00), push(pub(PRIV))), p2pkh(pub(PRIV)), MSG)), 'signature-invalid');
});

test('scripts other than P2PKH, and non-push scriptSigs, are reported as unsupported, not invalid', () => {
  const p2sh = concat(fromHex('a914'), new Uint8Array(20), fromHex('87'));
  assert.equal(checkP2PKH(scriptSig(der(PRIV, MSG), 0x01, pub(PRIV)), p2sh, MSG).status, 'unsupported');
  const nonPush = concat(scriptSig(der(PRIV, MSG), 0x01, pub(PRIV)), Uint8Array.of(0x75 /* OP_DROP */));
  assert.equal(checkP2PKH(nonPush, p2pkh(pub(PRIV)), MSG).status, 'unsupported');
});

test('v5 path: an undefined hash_type is rejected through the digest callback; a defined one is passed to it', () => {
  const seen: number[] = [];
  const digestFor = (ht: number) => { seen.push(ht); if (ht === 0x04) throw new Error('undefined hash_type 0x4'); return MSG; };
  assert.equal(rule(checkP2PKH(scriptSig(der(PRIV, MSG), 0x04, pub(PRIV)), p2pkh(pub(PRIV)), digestFor, false)), 'hash-type-undefined');
  assert.deepEqual(checkP2PKH(scriptSig(der(PRIV, MSG), 0x83, pub(PRIV)), p2pkh(pub(PRIV)), digestFor, false), { status: 'verified' });
  assert.deepEqual(seen, [0x04, 0x83]);
});

// End to end on a v7 transaction: sign the ZIP 248 variant 0 digest, then check through the consensus layer.
const cs = (n: number) => n.toString(16).padStart(2, '0');
const i64h = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, v, true); return toHex(b); };
const HEADER = '07000080' + '20a38787' + '9230e142' + '00000000';
const PREVOUT = '01'.repeat(32) + '00000000';
function v7(scriptSigHex: string): string {
  const effects = '01' + PREVOUT + 'ffffffff' + '01' + i64h(900n) + '00' + '00' + '00' + '00000000';
  const auth = '0100' + cs(scriptSigHex.length / 2) + scriptSigHex;
  const entry = (t: number, d: string) => cs(t) + '00' + cs(d.length / 2) + d;
  return HEADER + '02' + '00' + '00' + i64h(100n) + '05' + '00' + i64h(-100n) + '01' + entry(0, effects) + '01' + entry(0, auth);
}
const spent: SpentCoins = { legacy: [{ value: 1000n, scriptPubKey: p2pkh(pub(PRIV)) }], pq: [] };

function signedV7(hashType = 0x01, key = PRIV): string {
  const unsigned = parseV7(fromHex(v7('')));
  const digest = sighashV7(unsigned, spent, { kind: 'transparent', index: 0 }).digest;
  return v7(toHex(scriptSig(der(key, digest), hashType, pub(PRIV))));
}

test('v7: a correctly signed P2PKH input verifies against the variant 0 digest', () => {
  const r = checkTransparentSignaturesV7(parseV7(fromHex(signedV7())), spent);
  assert.deepEqual(r, { violations: [], verified: 1, unchecked: [] });
});

test('v7: the consensus layer runs signature checks when spent coins are supplied', () => {
  assert.deepEqual(checkConsensusV7(parseV7(fromHex(signedV7())), { spent }).map((v) => v.rule), []);
  assert.ok(checkConsensusV7(parseV7(fromHex(signedV7(0x01, OTHER))), { spent }).some((v) => v.rule === 'signature-invalid'));
  assert.ok(checkConsensusV7(parseV7(fromHex(signedV7(0x03))), { spent }).some((v) => v.rule === 'hash-type-not-all'));
  // Without spent coins the signatures cannot be checked, and the verdict says so.
  assert.deepEqual(checkConsensusV7(parseV7(fromHex(signedV7(0x01, OTHER)))).map((v) => v.rule), []);
});

test('v7: verdict lists what it could not check', () => {
  const noCoins = verdictV7(fromHex(signedV7()));
  assert.ok(noCoins.unchecked.some((u) => u.includes('transparent signatures')));
  const withCoins = verdictV7(fromHex(signedV7()), { spent });
  assert.ok(!withCoins.unchecked.some((u) => u.includes('transparent signatures')));
  // A P2SH coin is interpreted, and this scriptSig's last push does not hash to its script hash, so the spend is invalid.
  // A script with a hybrid key (OP_DROP <hybrid key> OP_CHECKSIG) is now checked: the signature is by the same key.
  const hybrid = secp256k1.getPublicKey(PRIV, false).slice(); hybrid[0] = 0x06 | (hybrid[64] & 1);
  const bare = { legacy: [{ value: 1000n, scriptPubKey: concat(Uint8Array.of(0x75, 65), hybrid, Uint8Array.of(0xac)) }], pq: [] };
  // The v7 digest commits to the spent coin's script, so sign over this coin.
  const d = sighashV7(parseV7(fromHex(v7(''))), bare, { kind: 'transparent', index: 0 }).digest;
  const hv = verdictV7(fromHex(v7(toHex(scriptSig(der(PRIV, d), 0x01, pub(PRIV))))), { spent: bare });
  assert.ok(!hv.unchecked.some((u) => u.includes('input 0')));
  assert.deepEqual(hv.violations, []);
  // Signed over the P2PKH coin instead, the same input is a real failure, not unchecked.
  const wrong = verdictV7(fromHex(signedV7()), { spent: bare });
  assert.ok(!wrong.unchecked.some((u) => u.includes('input 0')));
  assert.deepEqual(wrong.violations.map((v) => v.rule), ['script-failed']);
  // Any other script now runs through the interpreter: OP_1 leaves true, so the input is accepted.
  const one = { legacy: [{ value: 1000n, scriptPubKey: fromHex('51') }], pq: [] };
  assert.ok(!verdictV7(fromHex(signedV7()), { spent: one }).unchecked.some((u) => u.includes('input 0')));
  const p2sh = { legacy: [{ value: 1000n, scriptPubKey: concat(fromHex('a914'), new Uint8Array(20), fromHex('87')) }], pq: [] };
  assert.ok(verdictV7(fromHex(signedV7()), { spent: p2sh }).violations.some((v) => v.rule === 'script-hash-mismatch'));
});

function rule(r: ReturnType<typeof checkP2PKH>): string {
  return r.status === 'invalid' ? r.rule : r.status;
}

test('v7: the transparent bundle lock_time and input finality reach CHECKLOCKTIMEVERIFY', () => {
  // The test transaction's only input has nSequence 0xffffffff (final), so any CLTV that runs is unsatisfied.
  const cltv = { legacy: [{ value: 1000n, scriptPubKey: fromHex('00b17551') }], pq: [] };
  const r = checkTransparentSignaturesV7(parseV7(fromHex(signedV7())), cltv);
  assert.equal(r.violations.length, 1);
  assert.match(r.violations[0].detail, /unsatisfied-locktime/);
});
