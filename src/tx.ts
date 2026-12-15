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
  version: 5;
  header: Uint8Array; versionGroupId: Uint8Array; consensusBranchId: Uint8Array; lockTime: Uint8Array; expiryHeight: Uint8Array;
  vin: TxIn[]; vout: TxOut[];
  sapling: SaplingBundle | null;
  orchard: OrchardBundle | null;
}

const V5_VERSION_GROUP_ID = 0x26a7270a;

export interface ParseOptions {
  /** Enforce the consensus size of proofsOrchard (2720 + 2272 * nActions). The ZIP 244 test vectors use
   *  random-length proofs, so this is off by default; turn it on for chain data. */
  strictProofSize?: boolean;
}

export function parseTx(buf: Uint8Array, opts: ParseOptions = {}): TxV5 {
  const r = new Reader(buf);
  const header = r.bytes(4);
  const h = new DataView(header.buffer, header.byteOffset, 4).getUint32(0, true);
  const overwintered = (h >>> 31) === 1;
  const version = h & 0x7fffffff;
  if (!overwintered || version !== 5) throw new Error(`unsupported transaction version ${version}${overwintered ? '' : ' (not overwintered)'}`);
  const versionGroupId = r.bytes(4);
  const vgid = new DataView(versionGroupId.buffer, versionGroupId.byteOffset, 4).getUint32(0, true);
  if (vgid !== V5_VERSION_GROUP_ID) throw new Error(`wrong version group id 0x${vgid.toString(16)} for v5`);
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

  const nActions = r.compactSize();
  const actParts = [];
  for (let i = 0; i < nActions; i++) {
    actParts.push({
      cv: r.bytes(32), nullifier: r.bytes(32), rk: r.bytes(32), cmx: r.bytes(32), ephemeralKey: r.bytes(32),
      encCiphertext: r.bytes(580), outCiphertext: r.bytes(80),
    });
  }
  let orchard: OrchardBundle | null = null;
  if (nActions > 0) {
    const flags = r.bytes(1);
    const valueBalance = r.bytes(8);
    const anchor = r.bytes(32);
    const proofLen = r.compactSize();
    if (opts.strictProofSize && proofLen !== 2720 + 2272 * nActions) throw new Error(`sizeProofsOrchard ${proofLen} != 2720 + 2272 * ${nActions}`);
    const proofs = r.bytes(proofLen);
    const sigs = actParts.map(() => r.bytes(64));
    const bindingSig = r.bytes(64);
    orchard = { actions: actParts.map((a, i) => ({ ...a, spendAuthSig: sigs[i] })), flags, valueBalance, anchor, proofs, bindingSig };
  }

  if (r.remaining !== 0) throw new Error(`trailing ${r.remaining} bytes after transaction`);
  return { version: 5, header, versionGroupId, consensusBranchId, lockTime, expiryHeight, vin, vout, sapling, orchard };
}
