// Transaction parser. Keeps every field as its raw field encoding so digests hash exactly what was serialized.
import { Reader } from './bytes.ts';

export interface TxIn { prevout: Uint8Array; scriptSig: Uint8Array /* with compactSize prefix */; sequence: Uint8Array }
export interface TxOut { value: Uint8Array; scriptPubKey: Uint8Array /* with compactSize prefix */ }
export interface SaplingSpend { cv: Uint8Array; nullifier: Uint8Array; rk: Uint8Array; zkproof: Uint8Array; spendAuthSig: Uint8Array }
export interface SaplingOutput {
  cv: Uint8Array; cmu: Uint8Array; ephemeralKey: Uint8Array; encCiphertext: Uint8Array; outCiphertext: Uint8Array; zkproof: Uint8Array;
}
export interface SaplingBundle {
  spends: SaplingSpend[]; outputs: SaplingOutput[]; valueBalance: Uint8Array; anchor: Uint8Array | null; bindingSig: Uint8Array;
}
export interface OrchardAction {
  cv: Uint8Array; nullifier: Uint8Array; rk: Uint8Array; cmx: Uint8Array; ephemeralKey: Uint8Array;
  encCiphertext: Uint8Array; outCiphertext: Uint8Array; spendAuthSig: Uint8Array;
}
export interface OrchardBundle {
  actions: OrchardAction[]; flags: Uint8Array; valueBalance: Uint8Array; anchor: Uint8Array; proofs: Uint8Array; bindingSig: Uint8Array;
}
export interface TxV5 {
  version: 5 | 6;
  header: Uint8Array; versionGroupId: Uint8Array; consensusBranchId: Uint8Array; lockTime: Uint8Array; expiryHeight: Uint8Array;
  vin: TxIn[]; vout: TxOut[];
  sapling: SaplingBundle | null;
  orchard: OrchardBundle | null;
  /** v6 only (ZIP 229): the Ironwood component, same encoding as Orchard. Always null for v5. */
  ironwood: OrchardBundle | null;
}
/** v5 (ZIP 225) or v6 (ZIP 229) transaction. */
export type Tx = TxV5;

const VERSION_GROUP_IDS: Record<number, number> = { 5: 0x26a7270a, 6: 0xd884b698 };

export interface ParseOptions {
  /** Enforce the consensus size of proofsOrchard (2720 + 2272 * nActions). The ZIP 244 test vectors use
   *  random-length proofs, so this is off by default; turn it on for chain data. */
  strictProofSize?: boolean;
}

export function parseTx(buf: Uint8Array, opts: ParseOptions = {}): TxV5 {
  return parseTxAt(buf, opts, false).tx;
}

/** Parse the transaction at the start of `buf` and say how many bytes it takes (for reading a block's transactions). */
export function parseTxPrefix(buf: Uint8Array, opts: ParseOptions = {}): { tx: TxV5; length: number } {
  return parseTxAt(buf, opts, true);
}

function parseTxAt(buf: Uint8Array, opts: ParseOptions, trailing: boolean): { tx: TxV5; length: number } {
  const r = new Reader(buf);
  const header = r.bytes(4);
  const h = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, true);
  const overwintered = (h >>> 31) === 1;
  const version = h & 0x7fffffff;
  if (!overwintered || (version !== 5 && version !== 6)) {
    throw new Error(`unsupported transaction version ${version}${overwintered ? '' : ' (not overwintered)'}`);
  }
  const versionGroupId = r.bytes(4);
  const vgid = new DataView(versionGroupId.buffer, versionGroupId.byteOffset, 4).getUint32(0, true);
  if (vgid !== VERSION_GROUP_IDS[version]) throw new Error(`wrong version group id 0x${vgid.toString(16)} for v${version}`);
  const consensusBranchId = r.bytes(4);
  const lockTime = r.bytes(4);
  const expiryHeight = r.bytes(4);

  const vin: TxIn[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) vin.push({ prevout: r.bytes(36), scriptSig: r.varField(), sequence: r.bytes(4) });
  const vout: TxOut[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) vout.push({ value: r.bytes(8), scriptPubKey: r.varField() });

  const nSpends = r.compactSize();
  const spendParts = [];
  for (let i = 0; i < nSpends; i++) spendParts.push({ cv: r.bytes(32), nullifier: r.bytes(32), rk: r.bytes(32) });
  const nOutputs = r.compactSize();
  const outParts = [];
  for (let i = 0; i < nOutputs; i++) {
    outParts.push({ cv: r.bytes(32), cmu: r.bytes(32), ephemeralKey: r.bytes(32), encCiphertext: r.bytes(580), outCiphertext: r.bytes(80) });
  }
  let sapling: SaplingBundle | null = null;
  if (nSpends + nOutputs > 0) {
    const valueBalance = r.bytes(8);
    const anchor = nSpends > 0 ? r.bytes(32) : null;
    const spendProofs = spendParts.map(() => r.bytes(192));
    const spendSigs = spendParts.map(() => r.bytes(64));
    const outputProofs = outParts.map(() => r.bytes(192));
    const bindingSig = r.bytes(64);
    sapling = {
      spends: spendParts.map((s, i) => ({ ...s, zkproof: spendProofs[i], spendAuthSig: spendSigs[i] })),
      outputs: outParts.map((o, i) => ({ ...o, zkproof: outputProofs[i] })),
      valueBalance, anchor, bindingSig,
    };
  }

  const orchard = readOrchardProtocol(r, opts, 'Orchard', version === 6);
  const ironwood = version === 6 ? readOrchardProtocol(r, opts, 'Ironwood', true) : null;

  if (!trailing && r.remaining !== 0) throw new Error(`trailing ${r.remaining} bytes after transaction`);
  return { tx: { version: version as 5 | 6, header, versionGroupId, consensusBranchId, lockTime, expiryHeight, vin, vout, sapling, orchard, ironwood }, length: r.pos };
}

function readOrchardProtocol(r: Reader, opts: ParseOptions, pool: string, strictFlags: boolean): OrchardBundle | null {
  const nActions = r.compactSize();
  const actParts = [];
  for (let i = 0; i < nActions; i++) {
    actParts.push({
      cv: r.bytes(32), nullifier: r.bytes(32), rk: r.bytes(32), cmx: r.bytes(32), ephemeralKey: r.bytes(32),
      encCiphertext: r.bytes(580), outCiphertext: r.bytes(80),
    });
  }
  if (nActions === 0) return null;
  const flags = r.bytes(1);
  if (strictFlags && (flags[0] & ~0x07) !== 0) throw new Error(`${pool} flags have reserved bits set`);
  const valueBalance = r.bytes(8);
  const anchor = r.bytes(32);
  const proofLen = r.compactSize();
  if (opts.strictProofSize && proofLen !== 2720 + 2272 * nActions) {
    throw new Error(`sizeProofs${pool} ${proofLen} != 2720 + 2272 * ${nActions}`);
  }
  const proofs = r.bytes(proofLen);
  const sigs = actParts.map(() => r.bytes(64));
  const bindingSig = r.bytes(64);
  return { actions: actParts.map((a, i) => ({ ...a, spendAuthSig: sigs[i] })), flags, valueBalance, anchor, proofs, bindingSig };
}
