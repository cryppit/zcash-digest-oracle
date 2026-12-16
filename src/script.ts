// A general transparent script interpreter, written from zcash_script 0.7.0 (the crate Zebra's Cargo.lock pins) as Zebra
// runs it: flags P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly for v7 (ZIP 248). Not enabled, so not enforced here:
// STRICTENC, LOW_S, NULLDUMMY, MINIMALDATA, CLEANSTACK, DISCOURAGE_UPGRADABLE_NOPS (all relay policy).
// Rules, as in that source:
// - Parsing: pushes of more than 520 bytes, truncated pushes, and the disabled opcodes (CAT, SUBSTR, LEFT, RIGHT,
//   INVERT, AND, OR, XOR, 2MUL, 2DIV, MUL, DIV, MOD, LSHIFT, RSHIFT, and in Zcash CODESEPARATOR) fail the script even in
//   an unexecuted branch. OP_VERIF and OP_VERNOTIF always fail; OP_RESERVED, OP_VER, OP_RESERVED1/2 and unknown opcodes
//   fail only when executed.
// - Limits: scripts of at most 10000 bytes; at most 201 counted opcodes per script (pushes and OP_RESERVED are not
//   counted; CHECKMULTISIG adds its key count); at most 1000 items on the stack and altstack together.
// - Numbers: little-endian sign-magnitude, at most 4 bytes as operands (5 for CHECKLOCKTIMEVERIFY), minimal encoding
//   not required. Results may be longer; they fail only when used as an operand.
// - Signatures: under SigHashAllOnly a nonempty signature whose last byte is not 0x01 fails the script (for
//   CHECKMULTISIG, every signature supplied); an empty signature is false; a non-strict-DER signature (BIP 66) fails
//   the script; an empty public key or one that does not parse is false; a hash_type with no digest is false.
//   High S is allowed. Public keys are read as libsecp256k1's ec_pubkey_parse reads them (secp256k1 0.33.1
//   PublicKey::from_slice passes the bytes through unchanged): compressed 0x02/0x03, uncompressed 0x04, and hybrid
//   0x06/0x07 (y's parity must match the prefix); anything else, x or y >= p, or a point off the curve makes the check false.
// - CHECKLOCKTIMEVERIFY: the argument (not popped) must be nonnegative, of the same kind as the transaction lock time
//   (block height below 500000000, else time), not greater than it, and the input must not be final.
// - verifyScript: run scriptSig, then scriptPubKey on a copy of the result; the top must be true. For P2SH
//   (HASH160 <20-byte direct push> EQUAL) the scriptSig must be push-only, and its last item, the redeem script, is run
//   on the rest of its stack and must leave true on top. Extra stack items are allowed.
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { sha1 } from '@noble/hashes/sha1';
import { ripemd160 } from '@noble/hashes/ripemd160';

export class ScriptError extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) { super(detail ?? code); this.code = code; }
}

export interface ScriptEnv {
  /** The digest, or (v5/v6) a function of the signature's hash_type that returns it and throws when there is none. */
  sighash: Uint8Array | ((hashType: number) => Uint8Array);
  /** ZIP 248: every nonempty signature must be SIGHASH_ALL (v7). */
  sigHashAllOnly: boolean;
  /** The transaction lock time and whether this input's nSequence is 0xffffffff; needed only if CLTV runs. */
  lockTime?: number;
  isFinal?: boolean;
}

export type ScriptVerdict = { status: 'valid' } | { status: 'invalid'; error: string } | { status: 'unsupported'; detail: string };

const MAX_SCRIPT = 10_000, MAX_ELEMENT = 520, MAX_OPS = 201, MAX_STACK = 1000, MAX_KEYS = 20;
const LOCKTIME_THRESHOLD = 500_000_000n;

/**
 * The ZIP 273 rules a PQ body runs under (zcash_script 0.7.0 src/pq.rs), on top of this interpreter. The caller has
 * already checked the input script and the commitment; this covers execution. `verify` does the scheme's cryptography.
 */
export interface PqMode {
  verify: (sig: Uint8Array, pk: Uint8Array) => boolean;
  publicKeyBytes: number;
  signatureBytes: number;
  /** The check budget: how many checks with a non-empty signature may still run. */
  checksLeft: number;
}
export const PQ_MAX_STACK_BYTES = 1024 * 1024;
// Invalid anywhere in a PQ body, executed or not: legacy signature checks, 160-bit hashes, copy opcodes but DUP/IFDUP.
const PQ_REFUSED = new Set([0xac, 0xad, 0xae, 0xaf, 0xa6, 0xa7, 0xa9, 0x6e, 0x6f, 0x70, 0x78, 0x79, 0x7d]);
// Executed opcodes whose top items may not exceed 520 bytes ("Legacy item size"); DUP, IFDUP and ROLL are handled apart.
const PQ_BOUNDED: Record<number, number> = { 0xa8: 1, 0xaa: 1, 0x69: 1, 0x87: 2, 0x88: 2, 0x7c: 2, 0x7b: 3, 0x72: 4, 0x71: 6 };

/** MINIMALDATA's push rule: no wider length prefix than needed, and no direct push of what OP_1NEGATE/OP_1..16 push. */
export function isMinimalPush(op: number, data: Uint8Array): boolean {
  if (op === 0x4c) return data.length >= 0x4c;
  if (op === 0x4d) return data.length >= 0x100;
  if (op === 0x4e) return data.length >= 0x10000;
  if (data.length === 1) return data[0] !== 0x81 && (data[0] < 1 || data[0] > 16);
  return true;
}
const DISABLED = new Set([0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99, 0xab]);
const isBad = (op: number) => op === 0x62 || op === 0x65 || op === 0x66 || op === 0x89 || op === 0x8a || op >= 0xba;

/** CScriptNum decoding: at most `maxSize` bytes; with `minimal`, BIP 62 rule 4 (no shorter encoding, no negative zero). */
export function scriptNum(v: Uint8Array, maxSize = 4, minimal = false): bigint {
  if (v.length === 0) return 0n;
  if (v.length > maxSize) throw new ScriptError('num', `script number of ${v.length} bytes (max ${maxSize})`);
  if (minimal && (v[v.length - 1] & 0x7f) === 0 && (v.length <= 1 || (v[v.length - 2] & 0x80) === 0)) {
    throw new ScriptError('num', 'script number is not minimally encoded');
  }
  let r = 0n;
  for (let i = 0; i < v.length; i++) r |= BigInt(v[i]) << BigInt(8 * i);
  const top = 0x80n << BigInt(8 * (v.length - 1));
  return (r & top) !== 0n ? -(r & ~top) : r;
}

export function serializeNum(x: bigint): Uint8Array {
  if (x === 0n) return new Uint8Array();
  const neg = x < 0n;
  let a = neg ? -x : x;
  const out: number[] = [];
  while (a > 0n) { out.push(Number(a & 0xffn)); a >>= 8n; }
  if (out[out.length - 1] & 0x80) out.push(neg ? 0x80 : 0);
  else if (neg) out[out.length - 1] |= 0x80;
  return Uint8Array.from(out);
}

const castToBool = (v: Uint8Array) => {
  for (let i = 0; i < v.length; i++) if (v[i] !== 0) return !(i === v.length - 1 && v[i] === 0x80);
  return false;
};
const fromBool = (b: boolean) => (b ? Uint8Array.of(1) : new Uint8Array());
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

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

interface Item { op: number; data?: Uint8Array; error?: string }

/** Split a script into opcodes; errors are yielded where they occur (evaluation stops there). */
function* parse(script: Uint8Array): Generator<Item> {
  let i = 0;
  const take = (k: number): Uint8Array | null => (i + k > script.length ? null : script.subarray(i, (i += k)));
  while (i < script.length) {
    const op = script[i++];
    if (op >= 0x01 && op <= 0x4e) {
      let len = op;
      if (op >= 0x4c) {
        const l = take(op === 0x4c ? 1 : op === 0x4d ? 2 : 4);
        if (!l) { yield { op, error: 'read' }; return; }
        len = l.reduceRight((a, x) => a * 256 + x, 0);
      }
      const data = take(len);
      if (!data) { yield { op, error: 'read' }; return; }
      yield len > MAX_ELEMENT ? { op, error: 'push-size' } : { op, data };
    } else if (DISABLED.has(op)) {
      yield { op, error: 'disabled-opcode' };
    } else {
      yield { op };
    }
  }
}

const isSmallValue = (op: number) => op === 0x00 || op === 0x4f || (op >= 0x51 && op <= 0x60);
const smallValue = (op: number) => (op === 0x00 ? new Uint8Array() : op === 0x4f ? Uint8Array.of(0x81) : Uint8Array.of(op - 0x50));

/** Push-only as zcash_script counts it for P2SH: pushes (including over-long ones) and OP_RESERVED. */
export function isPushOnly(script: Uint8Array): boolean {
  for (const it of parse(script)) {
    if (it.error === 'push-size') continue;
    if (it.error) return false;
    if (!(it.data || isSmallValue(it.op) || it.op === 0x50)) return false;
  }
  return true;
}

export function isP2SHScript(spk: Uint8Array): boolean {
  return spk.length === 23 && spk[0] === 0xa9 && spk[1] === 0x14 && spk[22] === 0x87;
}

/**
 * A public key as libsecp256k1's ec_pubkey_parse reads it (vendored in secp256k1-sys 0.14.1, the version Zebra 8.0.0
 * locks): 33 bytes with prefix 0x02/0x03, or 65 bytes with prefix 0x04, 0x06 (y even) or 0x07 (y odd); x and y below
 * p and the point on the curve. Returns the 65-byte uncompressed encoding, or null if libsecp256k1 would reject it.
 */
export function parsePubKey(pk: Uint8Array): Uint8Array | null {
  let bytes = pk;
  if (pk.length === 65 && (pk[0] === 0x06 || pk[0] === 0x07)) {
    if ((pk[64] & 1) !== (pk[0] & 1)) return null;
    bytes = pk.slice();
    bytes[0] = 0x04;
  } else if (!((pk.length === 33 && (pk[0] === 0x02 || pk[0] === 0x03)) || (pk.length === 65 && pk[0] === 0x04))) {
    return null;
  }
  try { return secp256k1.Point.fromBytes(bytes).toBytes(false); } catch { return null; }
}

/** One signature check as OP_CHECKSIG does it (after the SigHashAllOnly check). Throws to abort the script. */
function sigValid(sig: Uint8Array, pk: Uint8Array, env: ScriptEnv): boolean {
  if (sig.length === 0) return false;
  if (!isStrictDer(sig)) throw new ScriptError('signature-encoding', 'signature is not strict DER (BIP 66)');
  let s;
  try { s = secp256k1.Signature.fromDER(sig.subarray(0, sig.length - 1)); } catch { return false; }
  const key = parsePubKey(pk);
  if (!key) return false;
  let digest: Uint8Array;
  try { digest = typeof env.sighash === 'function' ? env.sighash(sig[sig.length - 1]) : env.sighash; } catch { return false; }
  try { return secp256k1.verify(s.toBytes('compact'), digest, key, { lowS: false, prehash: false, format: 'compact' }); } catch { return false; }
}

const checkAllOnly = (sig: Uint8Array, env: ScriptEnv) => {
  if (env.sigHashAllOnly && sig.length > 0 && sig[sig.length - 1] !== 0x01) {
    throw new ScriptError('hash-type-not-all', `hash_type 0x${sig[sig.length - 1].toString(16).padStart(2, '0')} is not SIGHASH_ALL`);
  }
};

/**
 * Run one script on `stack` (bottom first) and return the resulting stack. Throws ScriptError on failure. With `pq`, runs
 * it as a ZIP 273 body: PQ checking opcodes defined, refused opcodes, MINIMALDATA, MINIMALIF, 520-byte operands, the
 * check budget and the 1 MiB stack-bytes limit.
 */
export function evalScript(script: Uint8Array, stack: Uint8Array[], env: ScriptEnv, pq?: PqMode): Uint8Array[] {
  if (script.length > MAX_SCRIPT) throw new ScriptError('script-size', `script of ${script.length} bytes`);
  const st = stack.slice();
  const alt: Uint8Array[] = [];
  const vexec: boolean[] = [];
  let opCount = 0;
  const exec = () => vexec.every(Boolean);
  const fail = (code: string, detail?: string): never => { throw new ScriptError(code, detail); };
  const count = (k: number) => { opCount += k; if (opCount > MAX_OPS) fail('op-count'); };
  const ridx = (i: number) => (i < st.length ? st.length - 1 - i : fail('invalid-stack-operation'));
  const rget = (i: number) => st[ridx(i)];
  const pop = () => (st.length > 0 ? st.pop()! : fail('invalid-stack-operation'));
  const rremove = (i: number) => st.splice(ridx(i), 1)[0];
  const moveToTop = (i: number) => st.push(rremove(i));
  const repush = (i: number) => st.push(rget(i));
  const checkLen = (k: number) => { if (st.length < k) fail('invalid-stack-operation'); };
  const num = (v: Uint8Array, max = 4) => scriptNum(v, max, pq !== undefined);
  const checkStackBytes = () => {
    if (!pq) return;
    let total = 0;
    for (const x of st) total += x.length;
    for (const x of alt) total += x.length;
    if (total > PQ_MAX_STACK_BYTES) fail('pq-stack-bytes');
  };
  const bounded = (k: number) => {
    for (let i = 0; i < k && i < st.length; i++) if (st[st.length - 1 - i].length > MAX_ELEMENT) fail('pq-operand-size');
  };
  // ZIP 273 "Signature checks": an empty signature is false (the key must still be the scheme's size); a non-empty one is
  // charged to the budget first, must have the scheme's sizes, and aborts the spend unless it verifies.
  const pqCheck = (sig: Uint8Array, pk: Uint8Array): boolean => {
    const m = pq!;
    if (sig.length === 0) {
      if (pk.length !== m.publicKeyBytes) fail('pq-pubkey-size');
      return false;
    }
    if (m.checksLeft <= 0) fail('pq-check-budget');
    m.checksLeft--;
    if (pk.length !== m.publicKeyBytes) fail('pq-pubkey-size');
    if (sig.length !== m.signatureBytes) fail('pq-signature-size');
    if (!m.verify(sig, pk)) fail('pq-null-fail');
    return true;
  };
  const popNum = () => num(pop());
  const binNum = (f: (a: bigint, b: bigint) => Uint8Array) => { const x2 = pop(); const x1 = pop(); const b2 = num(x2); const b1 = num(x1); st.push(f(b1, b2)); };
  const unNum = (f: (a: bigint) => Uint8Array) => { st.push(f(num(pop()))); };

  checkStackBytes();
  for (const it of parse(script)) {
    if (it.error) fail(it.error);
    const op = it.op;
    if (pq && PQ_REFUSED.has(op)) fail('pq-refused-opcode', `opcode 0x${op.toString(16)} is invalid in a PQ body`);
    if (it.data || isSmallValue(op)) {
      if (exec()) {
        if (pq && it.data && !isMinimalPush(op, it.data)) fail('minimal-data');
        st.push(it.data ?? smallValue(op));
      }
    } else if (op === 0x50) {
      if (exec()) fail('bad-opcode', 'OP_RESERVED');
    } else {
      count(1);
      if (op === 0x63 || op === 0x64) {
        let v = false;
        if (exec()) {
          if (pq && st.length > 0) { const top = st[st.length - 1]; if (!(top.length === 0 || (top.length === 1 && top[0] === 1))) fail('pq-minimal-if'); }
          v = castToBool(pop()); if (op === 0x64) v = !v;
        }
        vexec.push(v);
      } else if (op === 0x67) {
        if (vexec.length === 0) fail('unbalanced-conditional');
        vexec[vexec.length - 1] = !vexec[vexec.length - 1];
      } else if (op === 0x68) {
        if (vexec.length === 0) fail('unbalanced-conditional');
        vexec.pop();
      } else if (pq && op >= 0xba && op <= 0xbc) {
        if (exec()) {
          if (op === 0xbc) {
            checkLen(3);
            const pk = pop();
            const n = num(pop());
            const sig = pop();
            st.push(serializeNum(n + (pqCheck(sig, pk) ? 1n : 0n)));
          } else {
            const pk = pop();
            const sig = pop();
            const ok = pqCheck(sig, pk);
            if (op === 0xbb) { if (!ok) fail('verify'); } else st.push(fromBool(ok));
          }
        }
      } else if (isBad(op)) {
        if (op === 0x65 || op === 0x66 || exec()) fail('bad-opcode', `opcode 0x${op.toString(16)}`);
      } else if (exec()) {
        if (pq) pqOperandRules(op);
        evalOp(op);
      }
    }
    if (st.length + alt.length > MAX_STACK) fail('stack-size');
    checkStackBytes();
  }
  if (vexec.length > 0) fail('unbalanced-conditional');
  return st;

  // ZIP 273 "Legacy item size", for an executed opcode, before it runs.
  function pqOperandRules(op: number): void {
    if (op === 0x76 || op === 0x73) { if (st.length > 0 && st[st.length - 1].length > MAX_ELEMENT) fail('pq-dup-size'); return; }
    if (op === 0x7a) {
      if (st.length === 0) return;
      let depth: bigint;
      try { depth = scriptNum(st[st.length - 1], 4, true); } catch { return; }
      if (depth <= 0n || depth + 2n > BigInt(st.length)) return;
      for (let i = 1; i <= Number(depth) + 1; i++) if (st[st.length - 1 - i].length > MAX_ELEMENT) fail('pq-operand-size');
      return;
    }
    const k = PQ_BOUNDED[op];
    if (k) bounded(k);
  }

  function evalOp(op: number): void {
    switch (op) {
      case 0x61: case 0xb0: case 0xb2: case 0xb3: case 0xb4: case 0xb5: case 0xb6: case 0xb7: case 0xb8: case 0xb9: return;
      case 0xb1: { // OP_CHECKLOCKTIMEVERIFY
        const lt = num(rget(0), 5);
        if (lt < 0n) fail('negative-locktime');
        if (env.lockTime === undefined || env.isFinal === undefined) fail('unsupported', 'CHECKLOCKTIMEVERIFY without the transaction lock time');
        const tx = BigInt(env.lockTime!);
        if ((tx < LOCKTIME_THRESHOLD) !== (lt < LOCKTIME_THRESHOLD) || lt > tx || env.isFinal) fail('unsatisfied-locktime');
        return;
      }
      case 0x69: if (!castToBool(pop())) fail('verify'); return;
      case 0x6a: fail('op-return'); return;
      case 0x6b: alt.push(pop()); return;
      case 0x6c: if (alt.length === 0) fail('invalid-stack-operation'); st.push(alt.pop()!); return;
      case 0x6d: pop(); pop(); return;
      case 0x6e: repush(1); repush(1); return;
      case 0x6f: repush(2); repush(2); repush(2); return;
      case 0x70: repush(3); repush(3); return;
      case 0x71: moveToTop(5); moveToTop(5); return;
      case 0x72: moveToTop(3); moveToTop(3); return;
      case 0x73: { const v = rget(0); if (castToBool(v)) st.push(v); return; }
      case 0x74: st.push(serializeNum(BigInt(st.length))); return;
      case 0x75: pop(); return;
      case 0x76: repush(0); return;
      case 0x77: rremove(1); return;
      case 0x78: repush(1); return;
      case 0x79: case 0x7a: {
        checkLen(2);
        const k = popNum();
        if (k < 0n) fail('invalid-stack-operation');
        if (op === 0x7a) moveToTop(Number(k)); else repush(Number(k));
        return;
      }
      case 0x7b: moveToTop(2); return;
      case 0x7c: moveToTop(1); return;
      case 0x7d: { const v = rget(0); st.splice(ridx(1), 0, v); return; }
      case 0x82: st.push(serializeNum(BigInt(rget(0).length))); return;
      case 0x87: { const x2 = pop(); const x1 = pop(); st.push(fromBool(eq(x1, x2))); return; }
      case 0x88: { const x2 = pop(); const x1 = pop(); if (!eq(x1, x2)) fail('verify'); return; }
      case 0x8b: unNum((a) => serializeNum(a + 1n)); return;
      case 0x8c: unNum((a) => serializeNum(a - 1n)); return;
      case 0x8f: unNum((a) => serializeNum(-a)); return;
      case 0x90: unNum((a) => serializeNum(a < 0n ? -a : a)); return;
      case 0x91: unNum((a) => fromBool(a === 0n)); return;
      case 0x92: unNum((a) => fromBool(a !== 0n)); return;
      case 0x93: binNum((a, b) => serializeNum(a + b)); return;
      case 0x94: binNum((a, b) => serializeNum(a - b)); return;
      case 0x9a: binNum((a, b) => fromBool(a !== 0n && b !== 0n)); return;
      case 0x9b: binNum((a, b) => fromBool(a !== 0n || b !== 0n)); return;
      case 0x9c: binNum((a, b) => fromBool(a === b)); return;
      case 0x9d: { const x2 = pop(); const x1 = pop(); const b2 = num(x2); const b1 = num(x1); if (b1 !== b2) fail('verify'); return; }
      case 0x9e: binNum((a, b) => fromBool(a !== b)); return;
      case 0x9f: binNum((a, b) => fromBool(a < b)); return;
      case 0xa0: binNum((a, b) => fromBool(a > b)); return;
      case 0xa1: binNum((a, b) => fromBool(a <= b)); return;
      case 0xa2: binNum((a, b) => fromBool(a >= b)); return;
      case 0xa3: binNum((a, b) => serializeNum(a < b ? a : b)); return;
      case 0xa4: binNum((a, b) => serializeNum(a > b ? a : b)); return;
      case 0xa5: {
        const x = num(rremove(2));
        const min = num(rremove(1));
        const max = popNum();
        st.push(fromBool(min <= x && x < max));
        return;
      }
      case 0xa6: st.push(ripemd160(pop())); return;
      case 0xa7: st.push(sha1(pop())); return;
      case 0xa8: st.push(sha256(pop())); return;
      case 0xa9: st.push(ripemd160(sha256(pop()))); return;
      case 0xaa: st.push(sha256(sha256(pop()))); return;
      case 0xac: case 0xad: {
        const pk = pop();
        const sig = pop();
        checkAllOnly(sig, env);
        const ok = sigValid(sig, pk, env);
        if (op === 0xad) { if (!ok) fail('verify'); } else st.push(fromBool(ok));
        return;
      }
      case 0xae: case 0xaf: {
        const kc = popNum();
        if (kc < 0n || kc > BigInt(MAX_KEYS)) fail('pubkey-count');
        let keys = Number(kc);
        count(keys);
        let i = keys;
        let ikey = 0;
        const sigs0 = num(rget(i));
        if (sigs0 < 0n || sigs0 > kc) fail('sig-count');
        let sigs = Number(sigs0);
        i += 1;
        let isig = i;
        i += sigs;
        checkLen(i + 1);
        for (let k = isig; k < i; k++) checkAllOnly(rget(k), env);
        let success = true;
        while (success && sigs > 0) {
          if (sigValid(rget(isig), rget(ikey), env)) { isig++; sigs--; }
          ikey++; keys--;
          if (sigs > keys) success = false;
        }
        for (let k = 0; k < i; k++) pop();
        pop(); // the extra element (not checked: NULLDUMMY is policy)
        if (op === 0xaf) { if (!success) fail('verify'); } else st.push(fromBool(success));
        return;
      }
      default: fail('bad-opcode', `opcode 0x${op.toString(16)}`);
    }
  }
}

/** Verify a transparent input's scriptSig against the scriptPubKey it spends. */
export function verifyScript(scriptSig: Uint8Array, scriptPubKey: Uint8Array, env: ScriptEnv): ScriptVerdict {
  try {
    const stack = evalScript(scriptSig, [], env);
    const after = evalScript(scriptPubKey, stack, env);
    if (after.length === 0 || !castToBool(after[after.length - 1])) return { status: 'invalid', error: 'eval-false' };
    if (isP2SHScript(scriptPubKey)) {
      if (!isPushOnly(scriptSig)) return { status: 'invalid', error: 'sig-push-only' };
      if (stack.length === 0) return { status: 'invalid', error: 'missing-redeem-script' };
      const res = evalScript(stack[stack.length - 1], stack.slice(0, -1), env);
      if (res.length === 0 || !castToBool(res[res.length - 1])) return { status: 'invalid', error: 'eval-false' };
    }
    return { status: 'valid' };
  } catch (e) {
    if (!(e instanceof ScriptError)) throw e;
    return e.code === 'unsupported' ? { status: 'unsupported', detail: e.message } : { status: 'invalid', error: e.code };
  }
}
