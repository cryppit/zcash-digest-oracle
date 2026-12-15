// Transparent signature checks for pay-to-public-key-hash (P2PKH) inputs.
// A P2PKH scriptSig is run against `OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG` the way the script
// interpreter would: the last two pushes are the signature and the public key; anything pushed below them is left on
// the stack, which consensus allows. Rules applied:
// - BIP 66 strict DER for every nonempty signature (protocol spec: BIP 66 applies to every Zcash transaction);
// - ZIP 248: in a v7 transaction the hash_type byte of every nonempty signature must be SIGHASH_ALL (0x01);
// - ECDSA over secp256k1 against the supplied sighash, high S allowed (low S is relay policy, not consensus).
// Scripts we do not interpret (P2SH, multisig, bare scripts, non-push scriptSigs, hybrid keys) are reported as
// unsupported, never as valid or invalid.
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { Reader } from './bytes.ts';
import type { SpentCoins, TxV7 } from './v7.ts';
import { sighashV7 } from './v7.ts';
import type { TxV5 } from './tx.ts';
import { signatureDigest, type SpentOutput } from './zip244.ts';

export type InputResult =
  | { status: 'verified' }
  | { status: 'invalid'; rule: string; detail: string }
  | { status: 'unsupported'; detail: string };

const SIGHASH_ALL = 0x01;

/** Push-only parse of a script. Returns null if it contains any opcode other than a data push. */
function pushes(script: Uint8Array): Uint8Array[] | null {
  const out: Uint8Array[] = [];
  let i = 0;
  const take = (n: number) => {
    if (i + n > script.length) throw new Error('push past end of script');
    const b = script.subarray(i, i + n); i += n; return b;
  };
  try {
    while (i < script.length) {
      const op = script[i++];
      if (op === 0x00) out.push(new Uint8Array());
      else if (op <= 0x4b) out.push(take(op));
      else if (op === 0x4c) out.push(take(take(1)[0]));
      else if (op === 0x4d) { const l = take(2); out.push(take(l[0] | (l[1] << 8))); }
      else if (op === 0x4e) { const l = take(4); out.push(take(new DataView(l.buffer, l.byteOffset, 4).getUint32(0, true))); }
      else return null;
    }
  } catch {
    return null;
  }
  return out;
}

/** BIP 66 IsValidSignatureEncoding, on the DER signature followed by its hash_type byte. */
export function isStrictDer(sig: Uint8Array): boolean {
  const n = sig.length;
  if (n < 9 || n > 73) return false;
  if (sig[0] !== 0x30 || sig[1] !== n - 3) return false;
  const lenR = sig[3];
  if (5 + lenR >= n) return false;
  const lenS = sig[5 + lenR];
  if (lenR + lenS + 7 !== n) return false;
  if (sig[2] !== 0x02 || lenR === 0 || (sig[4] & 0x80) !== 0) return false;
  if (lenR > 1 && sig[4] === 0x00 && (sig[5] & 0x80) === 0) return false;
  if (sig[lenR + 4] !== 0x02 || lenS === 0 || (sig[lenR + 6] & 0x80) !== 0) return false;
  if (lenS > 1 && sig[lenR + 6] === 0x00 && (sig[lenR + 7] & 0x80) === 0) return false;
  return true;
}

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

export function isP2PKH(spk: Uint8Array): boolean {
  return spk.length === 25 && spk[0] === 0x76 && spk[1] === 0xa9 && spk[2] === 0x14 && spk[23] === 0x88 && spk[24] === 0xac;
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
  if (stack === null) return { status: 'unsupported', detail: 'scriptSig is not push-only' };
  if (stack.length < 2) return { status: 'invalid', rule: 'script-failed', detail: `scriptSig leaves ${stack.length} item(s); P2PKH needs 2` };
  const sig = stack[stack.length - 2];
  const pk = stack[stack.length - 1];
  if (!eq(ripemd160(sha256(pk)), scriptPubKey.subarray(3, 23))) {
    return { status: 'invalid', rule: 'pubkey-hash-mismatch', detail: 'HASH160(public key) != the script\'s key hash' };
  }
  if (sig.length === 0) return { status: 'invalid', rule: 'signature-invalid', detail: 'empty signature' };
  if (!isStrictDer(sig)) return { status: 'invalid', rule: 'signature-encoding', detail: 'signature is not strict DER (BIP 66)' };
  const hashType = sig[sig.length - 1];
  if (requireSighashAll && hashType !== SIGHASH_ALL) {
    return { status: 'invalid', rule: 'hash-type-not-all', detail: `hash_type 0x${hashType.toString(16).padStart(2, '0')} is not SIGHASH_ALL` };
  }
  if (!((pk.length === 33 && (pk[0] === 0x02 || pk[0] === 0x03)) || (pk.length === 65 && pk[0] === 0x04))) {
    return { status: 'unsupported', detail: `public key encoding (length ${pk.length}, prefix 0x${(pk[0] ?? 0).toString(16)}) not interpreted` };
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
    ok = secp256k1.verify(s.toBytes('compact'), digest, pk, { lowS: false, prehash: false, format: 'compact' });
  } catch {
    ok = false;
  }
  return ok ? { status: 'verified' } : { status: 'invalid', rule: 'signature-invalid', detail: 'ECDSA verification failed' };
}

export interface TransparentSigReport { violations: Array<{ rule: string; detail: string }>; verified: number; unchecked: string[] }

/** Check every legacy transparent input of a v7 transaction against its spent coin. PQ inputs are not checked here. */
export function checkTransparentSignaturesV7(tx: TxV7, spent: SpentCoins): TransparentSigReport {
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
    const res = checkP2PKH(scriptSig, spent.legacy[i].scriptPubKey, digest);
    if (res.status === 'verified') out.verified++;
    else if (res.status === 'invalid') out.violations.push({ rule: res.rule, detail: `transparent input ${i}: ${res.detail}` });
    else out.unchecked.push(`transparent input ${i}: ${res.detail}`);
  });
  if (t.pqInputs.length > 0) out.unchecked.push(`PQ input signatures (${t.pqInputs.length})`);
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
    const res = checkP2PKH(scriptSig, spent[i].scriptPubKey, (hashType) => signatureDigest(tx, spent, { index: i, hashType }).digest, false);
    if (res.status === 'verified') out.verified++;
    else if (res.status === 'invalid') out.violations.push({ rule: res.rule, detail: `transparent input ${i}: ${res.detail}` });
    else out.unchecked.push(`transparent input ${i}: ${res.detail}`);
  });
  return out;
}
