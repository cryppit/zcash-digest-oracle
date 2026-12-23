// Transparent signature checks for pay-to-public-key-hash (P2PKH), pay-to-script-hash (P2SH) m-of-n multisig and bare
// m-of-n multisig inputs, run the way zcash_script 0.7.0 runs them with Zebra's flags (P2SH | CHECKLOCKTIMEVERIFY, plus
// SigHashAllOnly for v7). Anything pushed below the items a script consumes is left on the stack, which consensus
// allows (CLEANSTACK is policy). Rules applied:
// - BIP 66 strict DER for every nonempty signature the script examines (a failure aborts the script);
// - ZIP 248: in a v7 transaction the hash_type byte of every nonempty signature supplied to OP_CHECKSIG or
//   OP_CHECKMULTISIG must be SIGHASH_ALL (0x01), including multisig signatures the loop never reaches;
// - ECDSA over secp256k1 against the supplied sighash, high S allowed (low S is relay policy, not consensus);
// - P2SH (BIP 16): the scriptSig must be push-only, its last push must hash to the script hash, and that redeem script
//   is run on the remaining stack; every pushed item is at most 520 bytes;
// - OP_CHECKMULTISIG: signatures must be in key order (checked from the last key and signature backwards), the loop
//   stops once more signatures remain than keys, and it pops one extra element that is not checked (NULLDUMMY is
//   policy); a signature with no digest for its hash_type, or an invalid key, just fails to match.
// Every other script (other redeem scripts and bare scripts such as HTLCs, CLTV locks and inscription envelopes, and
// non-push scriptSigs) runs through the general interpreter in src/script.ts, written from the same source. Public keys,
// hybrid ones included, are read as libsecp256k1 reads them (parsePubKey). CLTV without the transaction lock time is
// reported as unsupported, never as valid or invalid.
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { Reader } from './bytes.ts';
import { isStrictDer, parsePubKey, verifyScript } from './script.ts';
import { verifyPqSpend } from './pq.ts';

export { isStrictDer };
import type { SpentCoins, TxV7 } from './v7.ts';
import { sighashV7 } from './v7.ts';
import type { TxV5 } from './tx.ts';
import { signatureDigest, type SpentOutput } from './zip244.ts';

export type InputResult =
  | { status: 'verified' }
  | { status: 'invalid'; rule: string; detail: string }
  | { status: 'unsupported'; detail: string };

const SIGHASH_ALL = 0x01;

const MAX_ELEMENT = 520;

/**
 * Push-only parse of a script: data pushes, OP_0, OP_1NEGATE and OP_1..OP_16. 'non-push' if it contains any other
 * opcode (or a truncated push); 'too-large' if a pushed item exceeds 520 bytes.
 */
function pushes(script: Uint8Array): Uint8Array[] | 'non-push' | 'too-large' {
  const out: Uint8Array[] = [];
  let i = 0;
  const take = (n: number) => {
    if (i + n > script.length) throw new Error('push past end of script');
    const b = script.subarray(i, i + n); i += n; return b;
  };
  try {
    while (i < script.length) {
      const op = script[i++];
      let item: Uint8Array;
      if (op === 0x00) item = new Uint8Array();
      else if (op <= 0x4b) item = take(op);
      else if (op === 0x4c) item = take(take(1)[0]);
      else if (op === 0x4d) { const l = take(2); item = take(l[0] | (l[1] << 8)); }
      else if (op === 0x4e) { const l = take(4); item = take(new DataView(l.buffer, l.byteOffset, 4).getUint32(0, true)); }
      else if (op === 0x4f) item = Uint8Array.of(0x81);
      else if (op >= 0x51 && op <= 0x60) item = Uint8Array.of(op - 0x50);
      else return 'non-push';
      if (item.length > MAX_ELEMENT) return 'too-large';
      out.push(item);
    }
  } catch {
    return 'non-push';
  }
  return out;
}

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

export function isP2PKH(spk: Uint8Array): boolean {
  return spk.length === 25 && spk[0] === 0x76 && spk[1] === 0xa9 && spk[2] === 0x14 && spk[23] === 0x88 && spk[24] === 0xac;
}

export function isP2SH(spk: Uint8Array): boolean {
  return spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87;
}

const hash160 = (b: Uint8Array) => ripemd160(sha256(b));
type Sighash = Uint8Array | ((hashType: number) => Uint8Array);

/** One OP_CHECKSIG-style check: 'abort' for a non-strict-DER signature, else whether it verifies. */
function checkSig(sig: Uint8Array, pk: Uint8Array, sighash: Sighash): boolean | 'abort' {
  if (sig.length === 0) return false;
  if (!isStrictDer(sig)) return 'abort';
  const key = parsePubKey(pk);
  if (!key) return false;
  let digest: Uint8Array;
  try {
    digest = typeof sighash === 'function' ? sighash(sig[sig.length - 1]) : sighash;
  } catch {
    return false;
  }
  try {
    const s = secp256k1.Signature.fromDER(sig.subarray(0, sig.length - 1));
    return secp256k1.verify(s.toBytes('compact'), digest, key, { lowS: false, prehash: false, format: 'compact' });
  } catch {
    return false;
  }
}

/** A standard m-of-n multisig script: OP_m <key>... OP_n OP_CHECKMULTISIG with n direct pushes; null otherwise. */
export function parseMultisig(script: Uint8Array): { m: number; keys: Uint8Array[] } | null {
  const small = (op: number) => (op === 0x00 ? 0 : op >= 0x51 && op <= 0x60 ? op - 0x50 : -1);
  if (script.length < 3 || script[script.length - 1] !== 0xae) return null;
  const m = small(script[0]);
  if (m < 0) return null;
  const keys: Uint8Array[] = [];
  let i = 1;
  while (i < script.length - 2) {
    const op = script[i++];
    if (op < 0x01 || op > 0x4b || i + op > script.length - 2) return null;
    keys.push(script.subarray(i, i + op)); i += op;
  }
  if (i !== script.length - 2 || small(script[i]) !== keys.length) return null;
  return { m, keys };
}

/** OP_CHECKMULTISIG on `stack` (bottom first), as zcash_script runs it; true on the stack means verified. */
function runMultisig(stack: Uint8Array[], ms: { m: number; keys: Uint8Array[] }, sighash: Sighash, requireSighashAll: boolean): InputResult {
  const { m, keys } = ms;
  const n = keys.length;
  if (m > n) return { status: 'invalid', rule: 'script-failed', detail: `multisig needs ${m} signatures but has ${n} keys` };
  if (stack.length < m + 1) return { status: 'invalid', rule: 'script-failed', detail: `multisig needs ${m} signatures and one extra element; the stack has ${stack.length}` };
  const sigs = stack.slice(stack.length - m);
  if (requireSighashAll) {
    const i = sigs.findIndex((x) => x.length > 0 && x[x.length - 1] !== SIGHASH_ALL);
    if (i >= 0) return { status: 'invalid', rule: 'hash-type-not-all', detail: `multisig signature ${i}: hash_type 0x${sigs[i][sigs[i].length - 1].toString(16).padStart(2, '0')} is not SIGHASH_ALL` };
  }
  let isig = m - 1, ikey = n - 1, sigsLeft = m, keysLeft = n, success = true;
  while (success && sigsLeft > 0) {
    const ok = checkSig(sigs[isig], keys[ikey], sighash);
    if (ok === 'abort') return { status: 'invalid', rule: 'signature-encoding', detail: `multisig signature ${isig} is not strict DER (BIP 66)` };
    if (ok) { isig--; sigsLeft--; }
    ikey--; keysLeft--;
    if (sigsLeft > keysLeft) success = false;
  }
  return success ? { status: 'verified' }
    : { status: 'invalid', rule: 'signature-invalid', detail: `${m}-of-${n} multisig: ${m - sigsLeft} signature(s) matched in key order before the check failed` };
}

/**
 * Check one transparent input against the script it spends. P2PKH and m-of-n multisig (P2SH or bare) take the pattern
 * paths, which give specific reasons; every other script runs through the general interpreter. `sighash` is the
 * digest, or (for v5) a function of the signature's hash_type that returns it (and throws when there is none).
 * `requireSighashAll` is the ZIP 248 v7 rule. `lock` (transaction lock time, input finality) is needed for CLTV.
 */
export function checkTransparentInput(
  scriptSig: Uint8Array, scriptPubKey: Uint8Array, sighash: Sighash, requireSighashAll = true, lock?: { lockTime: number; isFinal: boolean },
): InputResult {
  const fast = patternCheck(scriptSig, scriptPubKey, sighash, requireSighashAll);
  if (fast.status !== 'unsupported') return fast;
  const v = verifyScript(scriptSig, scriptPubKey, { sighash, sigHashAllOnly: requireSighashAll, ...lock });
  if (v.status === 'valid') return { status: 'verified' };
  if (v.status === 'unsupported') return { status: 'unsupported', detail: v.detail };
  const rule = v.error === 'signature-encoding' || v.error === 'hash-type-not-all' ? v.error : 'script-failed';
  return { status: 'invalid', rule, detail: `script interpreter: ${v.error}` };
}

/** The P2PKH and m-of-n multisig paths, with their specific reasons; 'unsupported' for anything else. */
function patternCheck(scriptSig: Uint8Array, scriptPubKey: Uint8Array, sighash: Sighash, requireSighashAll: boolean): InputResult {
  if (isP2PKH(scriptPubKey)) return checkP2PKH(scriptSig, scriptPubKey, sighash, requireSighashAll);
  if (isP2SH(scriptPubKey)) {
    const stack = pushes(scriptSig);
    if (stack === 'non-push') return { status: 'invalid', rule: 'script-failed', detail: 'P2SH scriptSig is not push-only' };
    if (stack === 'too-large') return { status: 'invalid', rule: 'script-failed', detail: 'a pushed item exceeds 520 bytes' };
    if (stack.length === 0) return { status: 'invalid', rule: 'script-failed', detail: 'P2SH scriptSig pushes no redeem script' };
    const redeem = stack[stack.length - 1];
    if (!eq(hash160(redeem), scriptPubKey.subarray(2, 22))) {
      return { status: 'invalid', rule: 'script-hash-mismatch', detail: 'HASH160(redeem script) != the script hash' };
    }
    const ms = parseMultisig(redeem);
    if (!ms) return { status: 'unsupported', detail: 'P2SH redeem script is not m-of-n multisig' };
    return runMultisig(stack.slice(0, -1), ms, sighash, requireSighashAll);
  }
  const ms = parseMultisig(scriptPubKey);
  if (ms) {
    const stack = pushes(scriptSig);
    if (stack === 'non-push') return { status: 'unsupported', detail: 'scriptSig is not push-only' };
    if (stack === 'too-large') return { status: 'invalid', rule: 'script-failed', detail: 'a pushed item exceeds 520 bytes' };
    return runMultisig(stack, ms, sighash, requireSighashAll);
  }
  return { status: 'unsupported', detail: 'scriptPubKey is not P2PKH, P2SH or bare multisig' };
}

/**
 * Check one P2PKH input. `sighash` is the digest, or (for v5) a function of the signature's hash_type that returns it
 * (and throws for an undefined hash_type). `requireSighashAll` is the ZIP 248 v7 rule.
 */
export function checkP2PKH(
  scriptSig: Uint8Array, scriptPubKey: Uint8Array, sighash: Uint8Array | ((hashType: number) => Uint8Array), requireSighashAll = true,
): InputResult {
  if (!isP2PKH(scriptPubKey)) return { status: 'unsupported', detail: 'scriptPubKey is not P2PKH' };
  const stack = pushes(scriptSig);
  if (stack === 'non-push') return { status: 'unsupported', detail: 'scriptSig is not push-only' };
  if (stack === 'too-large') return { status: 'invalid', rule: 'script-failed', detail: 'a pushed item exceeds 520 bytes' };
  if (stack.length < 2) return { status: 'invalid', rule: 'script-failed', detail: `scriptSig leaves ${stack.length} item(s); P2PKH needs 2` };
  const sig = stack[stack.length - 2];
  const pk = stack[stack.length - 1];
  if (!eq(hash160(pk), scriptPubKey.subarray(3, 23))) {
    return { status: 'invalid', rule: 'pubkey-hash-mismatch', detail: 'HASH160(public key) != the script\'s key hash' };
  }
  const hashType = sig[sig.length - 1];
  if (requireSighashAll && sig.length > 0 && hashType !== SIGHASH_ALL) {
    return { status: 'invalid', rule: 'hash-type-not-all', detail: `hash_type 0x${hashType.toString(16).padStart(2, '0')} is not SIGHASH_ALL` };
  }
  if (sig.length === 0) return { status: 'invalid', rule: 'signature-invalid', detail: 'empty signature' };
  if (!isStrictDer(sig)) return { status: 'invalid', rule: 'signature-encoding', detail: 'signature is not strict DER (BIP 66)' };
  const key = parsePubKey(pk);
  if (!key) {
    return { status: 'invalid', rule: 'signature-invalid', detail: `public key (length ${pk.length}, prefix 0x${(pk[0] ?? 0).toString(16)}) does not parse, so OP_CHECKSIG is false` };
  }
  let digest: Uint8Array;
  try {
    digest = typeof sighash === 'function' ? sighash(hashType) : sighash;
  } catch (e) {
    return { status: 'invalid', rule: 'hash-type-undefined', detail: (e as Error).message };
  }
  let ok = false;
  try {
    const s = secp256k1.Signature.fromDER(sig.subarray(0, sig.length - 1));
    ok = secp256k1.verify(s.toBytes('compact'), digest, key, { lowS: false, prehash: false, format: 'compact' });
  } catch {
    ok = false;
  }
  return ok ? { status: 'verified' } : { status: 'invalid', rule: 'signature-invalid', detail: 'ECDSA verification failed' };
}

export interface TransparentSigReport { violations: Array<{ rule: string; detail: string }>; verified: number; unchecked: string[] }

/**
 * Check every transparent input of a v7 transaction against its spent coin: legacy inputs through the script interpreter,
 * PQ inputs (ZIP 273) through src/pq.ts with Bonsai over each input's variant 0 digest.
 */
export function checkTransparentSignaturesV7(
  tx: TxV7,
  spent: SpentCoins,
  opts: { /** Replaces Bonsai verification of PQ signatures, e.g. to record them; defaults to src/bonsai.ts. */
    pqVerify?: (sig: Uint8Array, pk: Uint8Array, message: Uint8Array) => boolean } = {},
): TransparentSigReport {
  const out: TransparentSigReport = { violations: [], verified: 0, unchecked: [] };
  const t = tx.transparent;
  if (!t?.auth) return out;
  if (spent.legacy.length !== t.inputs.length) {
    out.unchecked.push(`transparent signatures: ${spent.legacy.length} spent coins supplied for ${t.inputs.length} inputs`);
    return out;
  }
  t.auth.inputs.forEach((a, i) => {
    const r = new Reader(a.scriptSig);
    const scriptSig = r.bytes(r.compactSize());
    let digest: Uint8Array;
    try {
      digest = sighashV7(tx, spent, { kind: 'transparent', index: i }).digest;
    } catch (e) {
      out.unchecked.push(`transparent input ${i}: ${(e as Error).message}`);
      return;
    }
    const lockTime = t.lockTime ? new DataView(t.lockTime.buffer, t.lockTime.byteOffset, 4).getUint32(0, true) : 0;
    const isFinal = t.inputs[i].sequence.every((b) => b === 0xff);
    const res = checkTransparentInput(scriptSig, spent.legacy[i].scriptPubKey, digest, true, { lockTime, isFinal });
    if (res.status === 'verified') out.verified++;
    else if (res.status === 'invalid') out.violations.push({ rule: res.rule, detail: `transparent input ${i}: ${res.detail}` });
    else out.unchecked.push(`transparent input ${i}: ${res.detail}`);
  });
  if (t.pqInputs.length === 0) return out;
  if (spent.pq.length !== t.pqInputs.length) {
    out.unchecked.push(`PQ input signatures: ${spent.pq.length} spent PQ coins supplied for ${t.pqInputs.length} PQ inputs`);
    return out;
  }
  const lockTime = t.lockTime ? new DataView(t.lockTime.buffer, t.lockTime.byteOffset, 4).getUint32(0, true) : 0;
  t.auth.pqInputs.forEach((a, i) => {
    const r = new Reader(a.scriptSig);
    const inputScript = r.bytes(r.compactSize());
    let digest: Uint8Array;
    try {
      digest = sighashV7(tx, spent, { kind: 'pq', index: i }).digest;
    } catch (e) {
      out.unchecked.push(`PQ input ${i}: ${(e as Error).message}`);
      return;
    }
    const isFinal = t.pqInputs[i].sequence.every((b) => b === 0xff);
    const v = verifyPqSpend(inputScript, spent.pq[i], { message: digest, lockTime, isFinal, verify: opts.pqVerify });
    if (v.status === 'valid') out.verified++;
    else if (v.status === 'invalid') out.violations.push({ rule: 'pq-spend-failed', detail: `PQ input ${i}: ${v.error}` });
    else out.unchecked.push(`PQ input ${i}: ${v.detail}`);
  });
  return out;
}

/** Check every transparent input of a v5/v6 transaction (ZIP 244 sighash, any defined hash_type). */
export function checkTransparentSignaturesV5(tx: TxV5, spent: SpentOutput[]): TransparentSigReport {
  const out: TransparentSigReport = { violations: [], verified: 0, unchecked: [] };
  const p = tx.vin[0]?.prevout;
  const cb = tx.vin.length === 1 && p.subarray(0, 32).every((b) => b === 0) && p.subarray(32).every((b) => b === 0xff);
  if (cb || tx.vin.length === 0) return out;
  if (spent.length !== tx.vin.length) {
    out.unchecked.push(`transparent signatures: ${spent.length} spent coins supplied for ${tx.vin.length} inputs`);
    return out;
  }
  tx.vin.forEach((vin, i) => {
    const r = new Reader(vin.scriptSig);
    const scriptSig = r.bytes(r.compactSize());
    const lock = { lockTime: new DataView(tx.lockTime.buffer, tx.lockTime.byteOffset, 4).getUint32(0, true), isFinal: vin.sequence.every((b) => b === 0xff) };
    const res = checkTransparentInput(scriptSig, spent[i].scriptPubKey, (hashType) => signatureDigest(tx, spent, { index: i, hashType }).digest, false, lock);
    if (res.status === 'verified') out.verified++;
    else if (res.status === 'invalid') out.violations.push({ rule: res.rule, detail: `transparent input ${i}: ${res.detail}` });
    else out.unchecked.push(`transparent input ${i}: ${res.detail}`);
  });
  return out;
}
