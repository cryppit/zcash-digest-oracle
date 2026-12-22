// Encoding validity of a transaction: the rules Zebra 8.0.0 applies while it parses one (librustzcash
// zcash_primitives 0.32.0, orchard 0.17.0, zcash_protocol 0.12.0), separate from the consensus checks that need a block
// or the spent coins. A transaction that breaks one of these never reaches Zebra's consensus code: it is not a valid
// transaction encoding at all.
//
// - The consensus branch ID (v5, v6, v7) is one zcash_protocol knows (BranchId::try_from).
// - v5/v6 transparent output values are within 0..=MAX_MONEY (v7's are checked in src/consensus.ts).
// - A v7 coinbase's blockSubsidy is within 0..=MAX_MONEY.
// - Orchard and Ironwood actions: cv is a canonical Pallas point (the identity is allowed); rk and epk are canonical
//   Pallas points other than the identity (orchard's Action::from_parts); nullifier and cmx are canonical base-field
//   elements; the bundle anchor is a canonical base-field element.
// - Sapling: cv is a canonical Jubjub point that is not of small order; rk is a canonical Jubjub point (its small order
//   is checked later, with the signature); cmu and the anchor are canonical BLS12-381 scalars. epk is not checked here.
import { jubjub } from '@noble/curves/misc';
import { pallasFromBytes } from './orchard.ts';
import type { TxV5 } from './tx.ts';
import type { TxV7 } from './v7.ts';
import type { Violation } from './consensus.ts';

export const KNOWN_BRANCH_IDS: ReadonlySet<number> = new Set([
  0x0000_0000, 0x5ba8_1b19, 0x76b8_09bb, 0x2bb4_0e60, 0xf5b9_230b, 0xe9ff_75a6, 0xc2d6_d0b4, 0xc8e7_1055,
  0x4dec_4df0, 0x5437_f330, 0x37a5_165b, 0x7719_0ad9, 0x42e1_3092,
]);
const MAX_MONEY = 2_100_000_000_000_000n;
const PALLAS_P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001n;
const BLS_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001n;

const leInt = (b: Uint8Array) => { let x = 0n; for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]); return x; };
const below = (b: Uint8Array, m: bigint) => b.length === 32 && leInt(b) < m;
const jubjubPoint = (b: Uint8Array) => { try { return jubjub.Point.fromBytes(b); } catch { return null; } };

type Bad = (rule: string, detail: string) => void;

function checkActions(pool: 'orchard' | 'ironwood', actions: Array<{ cv: Uint8Array; nullifier: Uint8Array; rk: Uint8Array; cmx: Uint8Array; ephemeralKey: Uint8Array }>, anchor: Uint8Array | null, bad: Bad): void {
  actions.forEach((a, i) => {
    if (pallasFromBytes(a.cv) === null) bad(`${pool}-cv-encoding`, `action ${i}: cv is not a valid Pallas point`);
    if (!below(a.nullifier, PALLAS_P)) bad(`${pool}-nullifier-encoding`, `action ${i}: nullifier is not a canonical field element`);
    const rk = pallasFromBytes(a.rk);
    if (rk === null || rk.is0()) bad(`${pool}-rk-encoding`, `action ${i}: rk is ${rk === null ? 'not a valid Pallas point' : 'the identity'}`);
    if (!below(a.cmx, PALLAS_P)) bad(`${pool}-cmx-encoding`, `action ${i}: cmx is not a canonical field element`);
    const epk = pallasFromBytes(a.ephemeralKey);
    if (epk === null || epk.is0()) bad(`${pool}-epk-encoding`, `action ${i}: epk is ${epk === null ? 'not a valid Pallas point' : 'the identity'}`);
  });
  if (anchor && !below(anchor, PALLAS_P)) bad(`${pool}-anchor-encoding`, 'the anchor is not a canonical field element');
}

function checkSapling(spends: Array<{ cv: Uint8Array; rk: Uint8Array }>, outputs: Array<{ cv: Uint8Array; cmu: Uint8Array }>, anchor: Uint8Array | null, bad: Bad): void {
  const cvOk = (b: Uint8Array) => { const pt = jubjubPoint(b); return pt !== null && !pt.isSmallOrder(); };
  spends.forEach((s, i) => {
    if (!cvOk(s.cv)) bad('sapling-cv-encoding', `spend ${i}: cv is not a valid Jubjub point of large order`);
    if (jubjubPoint(s.rk) === null) bad('sapling-rk-encoding', `spend ${i}: rk is not a valid Jubjub point`);
  });
  outputs.forEach((o, i) => {
    if (!cvOk(o.cv)) bad('sapling-cv-encoding', `output ${i}: cv is not a valid Jubjub point of large order`);
    if (!below(o.cmu, BLS_R)) bad('sapling-cmu-encoding', `output ${i}: cmu is not a canonical field element`);
  });
  if (anchor && !below(anchor, BLS_R)) bad('sapling-anchor-encoding', 'the anchor is not a canonical field element');
}

/** The encoding violations of a parsed v5, v6 or v7 transaction; empty when Zebra's parser would accept it. */
export function encodingViolations(tx: TxV5 | TxV7): Violation[] {
  const out: Violation[] = [];
  const bad: Bad = (rule, detail) => out.push({ rule, detail });
  if (tx.version === 7) {
    if (!KNOWN_BRANCH_IDS.has(tx.consensusBranchId >>> 0)) bad('branch-id-unknown', `consensus branch ID 0x${(tx.consensusBranchId >>> 0).toString(16).padStart(8, '0')}`);
    const cb = tx.coinbase;
    if (cb && (cb.blockSubsidy < 0n || cb.blockSubsidy > MAX_MONEY)) bad('coinbase-subsidy-range', `blockSubsidy ${cb.blockSubsidy}`);
    if (tx.sapling) checkSapling(tx.sapling.spends, tx.sapling.outputs, tx.sapling.auth?.anchor ?? null, bad);
    if (tx.orchard) checkActions('orchard', tx.orchard.actions, tx.orchard.auth?.anchor ?? null, bad);
    if (tx.ironwood) checkActions('ironwood', tx.ironwood.actions, tx.ironwood.auth?.anchor ?? null, bad);
  } else {
    const id = new DataView(tx.consensusBranchId.buffer, tx.consensusBranchId.byteOffset, 4).getUint32(0, true);
    if (!KNOWN_BRANCH_IDS.has(id)) bad('branch-id-unknown', `consensus branch ID 0x${id.toString(16).padStart(8, '0')}`);
    tx.vout.forEach((o, i) => {
      const v = new DataView(o.value.buffer, o.value.byteOffset, 8).getBigInt64(0, true);
      if (v < 0n || v > MAX_MONEY) bad('output-value-range', `transparent output ${i} value ${v}`);
    });
    if (tx.sapling) checkSapling(tx.sapling.spends, tx.sapling.outputs, tx.sapling.anchor, bad);
    if (tx.orchard) checkActions('orchard', tx.orchard.actions, tx.orchard.anchor, bad);
    if (tx.ironwood) checkActions('ironwood', tx.ironwood.actions, tx.ironwood.anchor, bad);
  }
  return out;
}
