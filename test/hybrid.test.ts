import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { fromHex, toHex, concat } from '../src/bytes.ts';
import { parsePubKey, verifyScript } from '../src/script.ts';
import { checkTransparentInput, type InputResult } from '../src/transparent.ts';

// Hybrid public keys (65 bytes, prefix 0x06 or 0x07) as Zebra 8.0.0 reads them: zcash_script 0.7.0 passes any nonempty
// key to secp256k1 0.33.1 PublicKey::from_slice, which hands the bytes unchanged to libsecp256k1's ec_pubkey_parse.
// That accepts 0x06/0x07 when x and y are below p, the point is on the curve, and y's parity matches the prefix
// (0x06 even, 0x07 odd). The vectors are that exact C library's answers (tools/libsecp-harness).
const V = JSON.parse(readFileSync(new URL('../vectors/libsecp_pubkey_parse.json', import.meta.url), 'utf8')) as {
  parse: Array<{ key: string; point: string | null }>;
  verify: Array<{ sig: string; msg: string; key: string; ok: boolean }>;
};

test('parsePubKey agrees with libsecp256k1 on all 717 recorded keys (compressed, uncompressed, hybrid, malformed)', () => {
  let hybridOk = 0;
  for (const { key, point } of V.parse) {
    const got = parsePubKey(fromHex(key));
    assert.equal(got === null ? null : toHex(got), point, key);
    if (point && (key.startsWith('06') || key.startsWith('07'))) hybridOk++;
  }
  assert.equal(V.parse.length, 717);
  assert.equal(hybridOk, 83);
});

const push = (b: Uint8Array) => concat(Uint8Array.of(b.length), b);
const derSig = (compactHex: string, hashType = 0x01) => concat(secp256k1.Signature.fromBytes(fromHex(compactHex), 'compact').toDERRawBytes(), Uint8Array.of(hashType));

test('OP_CHECKSIG with a hybrid key gives the same result as libsecp256k1 ecdsa_verify on all 160 recorded cases', () => {
  for (const { sig, msg, key, ok } of V.verify) {
    const r = verifyScript(push(derSig(sig)), concat(push(fromHex(key)), Uint8Array.of(0xac)), { sighash: fromHex(msg), sigHashAllOnly: true });
    assert.deepEqual(r, ok ? { status: 'valid' } : { status: 'invalid', error: 'eval-false' }, `${key.slice(0, 2)} ${msg.slice(0, 8)}`);
  }
});

// Through the transparent input checker: P2PKH, bare multisig and P2SH multisig with hybrid keys.
const PRIV = fromHex('11'.repeat(32));
const OTHER = fromHex('22'.repeat(32));
const MSG = sha256(new TextEncoder().encode('hybrid sighash'));
function hybrid(priv: Uint8Array, flip = false): Uint8Array {
  const u = secp256k1.getPublicKey(priv, false).slice();
  u[0] = 0x06 | (u[64] & 1);
  if (flip) u[0] ^= 1;
  return u;
}
const hash160 = (b: Uint8Array) => ripemd160(sha256(b));
const p2pkh = (pk: Uint8Array) => concat(fromHex('76a914'), hash160(pk), fromHex('88ac'));
const sign = (k: Uint8Array, msg = MSG) => concat(secp256k1.sign(msg, k, { lowS: true, prehash: false }).toDERRawBytes(), Uint8Array.of(0x01));
const rule = (r: InputResult) => (r.status === 'invalid' ? r.rule : r.status);

test('P2PKH to a hybrid key: a valid signature verifies; a wrong-parity prefix or another key fails', () => {
  const hk = hybrid(PRIV);
  assert.deepEqual(checkTransparentInput(concat(push(sign(PRIV)), push(hk)), p2pkh(hk), MSG), { status: 'verified' });
  const bad = hybrid(PRIV, true);
  assert.equal(rule(checkTransparentInput(concat(push(sign(PRIV)), push(bad)), p2pkh(bad), MSG)), 'signature-invalid');
  assert.equal(rule(checkTransparentInput(concat(push(sign(OTHER)), push(hk)), p2pkh(hk), MSG)), 'signature-invalid');
});

test('bare and P2SH 1-of-2 multisig with a hybrid key verify; a wrong-parity hybrid key never matches', () => {
  const ms = (pks: Uint8Array[]) => concat(Uint8Array.of(0x51), ...pks.map(push), Uint8Array.of(0x52, 0xae));
  const good = ms([secp256k1.getPublicKey(OTHER, true), hybrid(PRIV)]);
  assert.deepEqual(checkTransparentInput(concat(Uint8Array.of(0x00), push(sign(PRIV))), good, MSG), { status: 'verified' });
  const p2sh = concat(fromHex('a914'), hash160(good), fromHex('87'));
  assert.deepEqual(checkTransparentInput(concat(Uint8Array.of(0x00), push(sign(PRIV)), Uint8Array.of(0x4c, good.length), good), p2sh, MSG), { status: 'verified' });
  const bad = ms([secp256k1.getPublicKey(OTHER, true), hybrid(PRIV, true)]);
  assert.equal(rule(checkTransparentInput(concat(Uint8Array.of(0x00), push(sign(PRIV))), bad, MSG)), 'signature-invalid');
});

test('no transparent input is reported unsupported for a hybrid key any more', () => {
  const hk = hybrid(PRIV);
  const scripts = [p2pkh(hk), concat(Uint8Array.of(0x75), push(hk), Uint8Array.of(0xac))];
  for (const spk of scripts) {
    const r = checkTransparentInput(concat(push(sign(PRIV)), push(hk)), spk, MSG);
    assert.notEqual(r.status, 'unsupported');
  }
});
