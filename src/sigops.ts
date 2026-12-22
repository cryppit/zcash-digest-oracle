// Signature operations charged against the block limit of 20,000, as Zebra 8.0.0 counts them:
//
// - legacy: zcashd's GetLegacySigOpCount, every legacy input script (a v5/v6 coinbase's included) and every legacy
//   output script, counted inaccurately (CHECKMULTISIG = 20). zcash_script 0.7.0 src/script/iter.rs sig_op_count:
//   a truncated push stops the count; a push over 520 bytes or a disabled opcode does not.
// - P2SH: zcashd's GetP2SHSigOpCount, the redeem script of each input that spends a P2SH output, counted accurately.
// - PQ (ZIP 273 "Signature operation count"): for each PQ input, the PQ checking opcodes in its body, executed or not,
//   capped by its check budget. The legacy count never reads a PQ input script or a body; PQ outputs add nothing.
//
// A v7 coinbase has no transparent input (its height and coinbaseData are in the coinbase bundle), so nothing of it is
// counted beyond its legacy outputs. ZIP 248 does not say whether coinbaseData counts; Zebra 8.0.0 does not count it.
import type { BlockTx } from './block.ts';
import type { TxV5 } from './tx.ts';
import type { TxV7 } from './v7.ts';
import { pqCheckBudget, pqInputBody } from './pq.ts';
import { isP2SHScript } from './script.ts';

export const MAX_BLOCK_SIGOPS = 20_000;

const CHECKSIG = 0xac, CHECKSIGVERIFY = 0xad, CHECKMULTISIG = 0xae, CHECKMULTISIGVERIFY = 0xaf;
const PQ_CHECKS = new Set([0xba, 0xbb, 0xbc]);
const DISABLED = new Set([0x7e, 0x7f, 0x80, 0x81, 0x83, 0x84, 0x85, 0x86, 0x8d, 0x8e, 0x95, 0x96, 0x97, 0x98, 0x99]);

/** One opcode of a script: its byte and, for a push, its data. null at a truncated push (zcashd's GetOp fails). */
function* ops(script: Uint8Array): Generator<{ op: number; data: Uint8Array | null } | null> {
  for (let i = 0; i < script.length;) {
    const op = script[i++];
    if (op >= 0x01 && op <= 0x4e) {
      let len = op;
      if (op >= 0x4c) {
        const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4;
        if (i + w > script.length) { yield null; return; }
        len = 0;
        for (let k = w - 1; k >= 0; k--) len = len * 256 + script[i + k];
        i += w;
      }
      if (i + len > script.length) { yield null; return; }
      yield { op, data: script.subarray(i, i + len) };
      i += len;
    } else {
      yield { op, data: op === 0x00 ? new Uint8Array() : null };
    }
  }
}

/** zcashd's CScript::GetSigOpCount(accurate). */
export function legacySigOpCount(script: Uint8Array, accurate: boolean): number {
  let n = 0;
  let last: number | null = null;
  for (const o of ops(script)) {
    if (o === null) break;
    const { op, data } = o;
    if (op === CHECKSIG || op === CHECKSIGVERIFY) n += 1;
    else if (op === CHECKMULTISIG || op === CHECKMULTISIGVERIFY) n += accurate && last !== null && last >= 0x51 && last <= 0x60 ? last - 0x50 : 20;
    // A push over 520 bytes or a disabled opcode resets the last opcode (iter.rs), so a following CHECKMULTISIG is 20.
    last = (data !== null && data.length > 520) || DISABLED.has(op) ? null : op;
  }
  return n;
}

/** zcashd's CScript::GetSigOpCount(scriptSig) for a P2SH output: the last push of a push-only scriptSig, counted accurately. */
export function p2shSigOpCount(scriptSig: Uint8Array): number {
  let redeem: Uint8Array | null = null;
  for (const o of ops(scriptSig)) {
    if (o === null || o.op > 0x60) return 0;
    redeem = o.data ?? new Uint8Array(); // OP_1NEGATE and OP_1..OP_16 leave no data in zcashd's GetOp
  }
  return redeem === null ? 0 : legacySigOpCount(redeem, true);
}

/** ZIP 273: what a PQ input adds to its block's count, or null when `inputScript` is not a well-formed PQ input script. */
export function pqInputSigOpCount(inputScript: Uint8Array): number | null {
  const body = pqInputBody(inputScript);
  if (body === null) return null;
  let checks = 0;
  for (const o of ops(body)) {
    if (o === null) break;
    if (PQ_CHECKS.has(o.op)) checks++;
  }
  return Math.min(checks, pqCheckBudget(inputScript.length));
}

/** A compactSize-prefixed script field without its prefix. */
function unprefixed(field: Uint8Array): Uint8Array {
  const w = field[0] < 0xfd ? 1 : field[0] === 0xfd ? 3 : field[0] === 0xfe ? 5 : 9;
  return field.subarray(w);
}

export interface TxSigOps {
  legacy: number;
  /** null when some input's redeem script has signature operations but its spent output script was not supplied. */
  p2sh: number | null;
  pq: number;
  /** Indexes of legacy inputs whose scriptSig would add P2SH signature operations if the coin they spend is P2SH. */
  p2shCandidates: number[];
  /** Indexes of PQ inputs whose input script is not a well-formed PQ input script (the transaction is invalid). */
  pqInvalid: number[];
}

/**
 * The signature operations a transaction adds to its block. `spentScripts`, when given, holds the output script (no
 * length prefix) of the coin each legacy input spends, in input order; without it P2SH counts are left null whenever
 * they could be non-zero.
 */
export function txSigOps(t: BlockTx, spentScripts?: Array<Uint8Array | null>): TxSigOps {
  let scriptSigs: Uint8Array[], outputs: Uint8Array[], pqScripts: Uint8Array[] = [];
  if (t.version === 7) {
    const b = (t.tx as TxV7).transparent;
    scriptSigs = (b?.auth?.inputs ?? []).map((a) => unprefixed(a.scriptSig));
    outputs = (b?.outputs ?? []).map((o) => unprefixed(o.scriptPubKey));
    pqScripts = (b?.auth?.pqInputs ?? []).map((a) => unprefixed(a.scriptSig));
  } else {
    const tx = t.tx as TxV5;
    scriptSigs = tx.vin.map((i) => unprefixed(i.scriptSig));
    outputs = tx.vout.map((o) => unprefixed(o.scriptPubKey));
  }
  let legacy = 0;
  for (const s of [...scriptSigs, ...outputs]) legacy += legacySigOpCount(s, false);

  const p2shCandidates: number[] = [];
  let p2sh: number | null = 0;
  if (!t.coinbase) {
    scriptSigs.forEach((s, i) => {
      const n = p2shSigOpCount(s);
      if (n === 0) return;
      p2shCandidates.push(i);
      const spent = spentScripts?.[i];
      if (spent === undefined || spent === null) p2sh = null;
      else if (p2sh !== null && isP2SHScript(spent)) p2sh += n;
    });
  }

  let pq = 0;
  const pqInvalid: number[] = [];
  pqScripts.forEach((s, i) => {
    const n = pqInputSigOpCount(s);
    if (n === null) pqInvalid.push(i);
    else pq += n;
  });
  return { legacy, p2sh, pq, p2shCandidates, pqInvalid };
}

export interface BlockSigOps {
  legacy: number;
  /** null when a P2SH count could not be made (a spent output script was not supplied). */
  p2sh: number | null;
  pq: number;
  /** legacy + P2SH + PQ; a lower bound when p2sh is null. */
  total: number;
  /** total is above MAX_BLOCK_SIGOPS (already true of the lower bound). */
  overLimit: boolean;
}

/**
 * A block's signature operations, summed as Zebra 8.0.0 sums them for MAX_BLOCK_SIGOPS. `spentScripts(i)` gives the
 * spent output scripts of transaction i's legacy inputs (see txSigOps); without it P2SH counts may be unknown.
 */
export function blockSigOps(txs: BlockTx[], spentScripts?: (i: number) => Array<Uint8Array | null> | undefined): BlockSigOps {
  let legacy = 0, pq = 0;
  let p2sh: number | null = 0;
  txs.forEach((t, i) => {
    const s = txSigOps(t, spentScripts?.(i));
    legacy += s.legacy;
    pq += s.pq;
    p2sh = p2sh === null || s.p2sh === null ? null : p2sh + s.p2sh;
  });
  const total = legacy + pq + (p2sh ?? 0);
  return { legacy, p2sh, pq, total, overLimit: total > MAX_BLOCK_SIGOPS };
}
