import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { fromHex, concat } from '../src/bytes.ts';
import { checkTransparentInput, checkP2PKH, type InputResult } from '../src/transparent.ts';

// CHECKMULTISIG as zcash_script 0.7.0 runs it with Zebra's flags (P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly
// for v7): signatures must be in key order, the extra element it pops is not checked (NULLDUMMY is policy), strict DER
// is checked only on signatures the loop reaches, and under SigHashAllOnly every signature's hash_type is checked.
const KEYS = [0x11, 0x22, 0x33, 0x44].map((b) => fromHex(b.toString(16).padStart(2, '0').repeat(32)));
const pub = (k: Uint8Array) => secp256k1.getPublicKey(k, true);
const PUBS = KEYS.map(pub);
const hash160 = (b: Uint8Array) => ripemd160(sha256(b));
const push = (b: Uint8Array) => (b.length <= 75 ? concat(Uint8Array.of(b.length), b) : b.length <= 255 ? concat(Uint8Array.of(0x4c, b.length), b) : concat(Uint8Array.of(0x4d, b.length & 0xff, b.length >> 8), b));
const OP = (n: number) => Uint8Array.of(n === 0 ? 0x00 : 0x50 + n);
const multisig = (m: number, pks: Uint8Array[]) => concat(OP(m), ...pks.map(push), OP(pks.length), Uint8Array.of(0xae));
const p2sh = (redeem: Uint8Array) => concat(fromHex('a914'), hash160(redeem), fromHex('87'));
const MSG = sha256(new TextEncoder().encode('multisig sighash'));
const sig = (k: Uint8Array, hashType = 0x01, msg = MSG) => concat(secp256k1.sign(msg, k, { lowS: true, prehash: false }).toDERRawBytes(), Uint8Array.of(hashType));
const scriptSig = (...items: Uint8Array[]) => concat(...items.map((x) => (x.length === 0 ? Uint8Array.of(0) : push(x))));
const EMPTY = new Uint8Array();
const R23 = multisig(2, PUBS.slice(0, 3));
const rule = (r: InputResult) => (r.status === 'invalid' ? r.rule : r.status);

test('P2SH 2-of-3: signatures by keys 1 and 3, in key order, verify', () => {
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[2]), R23), p2sh(R23), MSG), { status: 'verified' });
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[1]), sig(KEYS[2]), R23), p2sh(R23), MSG), { status: 'verified' });
});

test('P2SH 2-of-3: signatures out of key order fail', () => {
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[2]), sig(KEYS[0]), R23), p2sh(R23), MSG)), 'signature-invalid');
});

test('P2SH 2-of-3: a signature by a key outside the set, or over another digest, fails', () => {
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[3]), R23), p2sh(R23), MSG)), 'signature-invalid');
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[1], 1, sha256(MSG)), R23), p2sh(R23), MSG)), 'signature-invalid');
});

test('P2SH 1-of-2: a signature by the first key verifies after the loop skips the second key', () => {
  const r = multisig(1, PUBS.slice(0, 2));
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), r), p2sh(r), MSG), { status: 'verified' });
});

test('the extra element CHECKMULTISIG pops is not checked (NULLDUMMY is relay policy), but it must exist', () => {
  assert.deepEqual(checkTransparentInput(scriptSig(Uint8Array.of(7), sig(KEYS[0]), sig(KEYS[1]), R23), p2sh(R23), MSG), { status: 'verified' });
  assert.equal(rule(checkTransparentInput(scriptSig(sig(KEYS[0]), sig(KEYS[1]), R23), p2sh(R23), MSG)), 'script-failed');
});

test('extra elements below the dummy are left on the stack (CLEANSTACK is not consensus)', () => {
  assert.deepEqual(checkTransparentInput(scriptSig(Uint8Array.of(9), EMPTY, sig(KEYS[0]), sig(KEYS[1]), R23), p2sh(R23), MSG), { status: 'verified' });
});

test('P2SH: a redeem script that does not hash to the script, an empty scriptSig, or a non-push scriptSig is invalid', () => {
  const other = multisig(2, [PUBS[0], PUBS[1], PUBS[3]]);
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[1]), other), p2sh(R23), MSG)), 'script-hash-mismatch');
  assert.equal(rule(checkTransparentInput(new Uint8Array(), p2sh(R23), MSG)), 'script-failed');
  const nonPush = concat(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[1])), Uint8Array.of(0x76 /* OP_DUP */), push(R23));
  assert.equal(rule(checkTransparentInput(nonPush, p2sh(R23), MSG)), 'script-failed');
});

test('P2SH: a push over 520 bytes fails the script', () => {
  assert.equal(rule(checkTransparentInput(concat(push(new Uint8Array(521)), scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[1]), R23)), p2sh(R23), MSG)), 'script-failed');
});

test('P2SH: other redeem scripts run through the general interpreter (inscription envelope: <key> CHECKSIGVERIFY DROP x5 OP_1)', () => {
  const inscription = concat(push(PUBS[0]), fromHex('ad757575757551'));
  const env = [fromHex('6f7264'), Uint8Array.of(1), new TextEncoder().encode('text/plain'), EMPTY, new TextEncoder().encode('hi')];
  assert.deepEqual(checkTransparentInput(scriptSig(...env, sig(KEYS[0]), inscription), p2sh(inscription), MSG), { status: 'verified' });
  assert.equal(rule(checkTransparentInput(scriptSig(...env, sig(KEYS[1]), inscription), p2sh(inscription), MSG)), 'script-failed');
  assert.equal(rule(checkTransparentInput(scriptSig(...env.slice(1), sig(KEYS[0]), inscription), p2sh(inscription), MSG)), 'script-failed');
});

test('a non-strict DER signature fails the script only when the loop reaches it', () => {
  const good = sig(KEYS[0]);
  const lenR = good[3];
  const padded = concat(Uint8Array.of(0x30, good[1] + 1, 0x02, lenR + 1, 0x00), good.subarray(4, 4 + lenR), good.subarray(4 + lenR));
  // Reached: 2-of-3 where the non-DER signature is the first one checked (the last pushed).
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), padded, R23), p2sh(R23), MSG)), 'signature-encoding');
  // Not reached: 2-of-2 where the last signature fails first, so more signatures remain than keys and the loop stops.
  const r22 = multisig(2, PUBS.slice(0, 2));
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, padded, sig(KEYS[3]), r22), p2sh(r22), MSG)), 'signature-invalid');
});

test('v7 (SigHashAllOnly): every signature must be SIGHASH_ALL, even one the loop never reaches; the dummy is not a signature', () => {
  const r22 = multisig(2, PUBS.slice(0, 2));
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0], 0x02), sig(KEYS[3]), r22), p2sh(r22), MSG)), 'hash-type-not-all');
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, EMPTY, EMPTY, r22), p2sh(r22), MSG)), 'signature-invalid');
  assert.deepEqual(checkTransparentInput(scriptSig(sig(KEYS[3], 0x02), sig(KEYS[0]), sig(KEYS[1]), R23), p2sh(R23), MSG), { status: 'verified' });
  // Without the v7 rule (v5), a non-ALL hash type is passed to the digest callback.
  const seen: number[] = [];
  const cb = (ht: number) => { seen.push(ht); return MSG; };
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0], 0x82), sig(KEYS[1], 0x81), R23), p2sh(R23), cb, false), { status: 'verified' });
  // The last signature is tried against key 3 (no match), then key 2; then the first signature against key 1.
  assert.deepEqual(seen, [0x81, 0x81, 0x82]);
});

test('v5: a signature whose hash type has no digest just fails to match (it does not abort)', () => {
  const r12 = multisig(1, PUBS.slice(0, 2));
  const cb = (ht: number) => { if (ht === 0x04) throw new Error('undefined hash_type 0x4'); return MSG; };
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0], 0x04), r12), p2sh(r12), cb, false)), 'signature-invalid');
});

test('m greater than n, and hybrid public keys, are handled', () => {
  const bad = concat(OP(3), push(PUBS[0]), push(PUBS[1]), OP(2), Uint8Array.of(0xae));
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), sig(KEYS[1]), sig(KEYS[1]), bad), p2sh(bad), MSG)), 'script-failed');
  const hybrid = secp256k1.getPublicKey(KEYS[0], false).slice(); hybrid[0] = 0x06 | Number(hybrid[64] & 1);
  const rh = multisig(1, [hybrid]);
  // A hybrid key parses (libsecp256k1 accepts 0x06/0x07 with matching y parity), so the 1-of-1 verifies.
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[0]), rh), p2sh(rh), MSG), { status: 'verified' });
});

test('0-of-n multisig needs only the extra element', () => {
  const r = multisig(0, PUBS.slice(0, 2));
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, r), p2sh(r), MSG), { status: 'verified' });
});

test('bare multisig scriptPubKey: 1-of-2 verifies; a non-push scriptSig is interpreted', () => {
  const spk = multisig(1, PUBS.slice(0, 2));
  assert.deepEqual(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[1])), spk, MSG), { status: 'verified' });
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[2])), spk, MSG)), 'signature-invalid');
  // A non-push scriptSig runs through the interpreter: OP_DROP removes the signature, leaving too few items.
  assert.equal(rule(checkTransparentInput(concat(scriptSig(EMPTY, sig(KEYS[1])), Uint8Array.of(0x75)), spk, MSG)), 'script-failed');
  assert.deepEqual(checkTransparentInput(concat(scriptSig(EMPTY, sig(KEYS[1])), Uint8Array.of(0x61)), spk, MSG), { status: 'verified' });
});

test('P2PKH through checkTransparentInput; under v7 the SIGHASH_ALL check comes before the DER check (as in zcash_script)', () => {
  const spk = concat(fromHex('76a914'), hash160(PUBS[0]), fromHex('88ac'));
  assert.deepEqual(checkTransparentInput(scriptSig(sig(KEYS[0]), PUBS[0]), spk, MSG), { status: 'verified' });
  const good = sig(KEYS[0], 0x02);
  const lenR = good[3];
  const padded = concat(Uint8Array.of(0x30, good[1] + 1, 0x02, lenR + 1, 0x00), good.subarray(4, 4 + lenR), good.subarray(4 + lenR));
  assert.equal(rule(checkP2PKH(scriptSig(padded, PUBS[0]), spk, MSG)), 'hash-type-not-all');
});

test('a script whose key count does not match its pushed keys is not treated as multisig', () => {
  // OP_1 <k1> <k2> OP_1 OP_CHECKMULTISIG: the interpreter takes only k2 as a key and reads k1 as the signature count,
  // a 33-byte number, so the script fails (a multisig parse would have wrongly verified it).
  const odd = concat(OP(1), push(PUBS[0]), push(PUBS[1]), OP(1), Uint8Array.of(0xae));
  assert.equal(rule(checkTransparentInput(scriptSig(EMPTY, sig(KEYS[1]), odd), p2sh(odd), MSG)), 'script-failed');
});
