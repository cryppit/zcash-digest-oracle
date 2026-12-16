// Sapling zk-SNARK proofs: Groth16 over BLS12-381 (protocol spec §5.4.10.1), with the public inputs of the Spend and
// Output statements (§4.17.2, §4.17.3) encoded as the circuits expect them. Written from the specification and the
// verifying key format; the keys are the first bytes of the official parameter files (vectors/sapling_vk.json).
//
// Spend inputs:  rk.u, rk.v, cv.u, cv.v, anchor, nf packed into two field elements (its 256 bits, least significant
//                bit of each byte first, in chunks of 254 bits).
// Output inputs: cv.u, cv.v, epk.u, epk.v, cmu.
// Points are Jubjub points; their u and v coordinates are elements of BLS12-381's scalar field.
import { bls12_381 as bls } from '@noble/curves/bls12-381';
import { jubjub } from '@noble/curves/misc';
import { readFileSync } from 'node:fs';
import { fromHex } from './bytes.ts';
import type { SaplingOutput, SaplingSpend, TxV5 } from './tx.ts';
import type { TxV7 } from './v7.ts';

type G1 = InstanceType<typeof bls.G1.Point>;
type G2 = InstanceType<typeof bls.G2.Point>;
export interface VerifyingKey { alpha: G1; beta: G2; gamma: G2; delta: G2; ic: G1[] }

const R = bls.fields.Fr.ORDER;
const FR_CAPACITY = 254;

/** Read a bellman-format verifying key: alpha_g1, beta_g1, beta_g2, gamma_g2, delta_g1, delta_g2, u32 BE count, IC. */
export function readVerifyingKey(b: Uint8Array): VerifyingKey {
  let o = 0;
  const g1 = () => { const p = bls.G1.Point.fromBytes(b.subarray(o, o + 96)); o += 96; p.assertValidity(); return p; };
  const g2 = () => { const p = bls.G2.Point.fromBytes(b.subarray(o, o + 192)); o += 192; p.assertValidity(); return p; };
  const alpha = g1(); g1(); const beta = g2(); const gamma = g2(); g1(); const delta = g2();
  const n = new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0, false); o += 4;
  const ic: G1[] = [];
  for (let i = 0; i < n; i++) ic.push(g1());
  if (o !== b.length) throw new Error(`verifying key has ${b.length - o} extra bytes`);
  return { alpha, beta, gamma, delta, ic };
}

const VK = JSON.parse(readFileSync(new URL('../vectors/sapling_vk.json', import.meta.url), 'utf8')) as { spend: string; output: string };
export const SAPLING_SPEND_VK = readVerifyingKey(fromHex(VK.spend));
export const SAPLING_OUTPUT_VK = readVerifyingKey(fromHex(VK.output));

/** Groth16: e(A, B) = e(alpha, beta) · e(sum of x_i · IC_i, gamma) · e(C, delta), for a 192-byte compressed proof. */
export function groth16Verify(vk: VerifyingKey, proof: Uint8Array, inputs: bigint[]): boolean {
  if (proof.length !== 192 || inputs.length + 1 !== vk.ic.length) return false;
  if (inputs.some((x) => x < 0n || x >= R)) return false;
  let A: G1, B: G2, C: G1;
  try {
    A = bls.G1.Point.fromBytes(proof.subarray(0, 48));
    B = bls.G2.Point.fromBytes(proof.subarray(48, 144));
    C = bls.G1.Point.fromBytes(proof.subarray(144, 192));
    A.assertValidity(); B.assertValidity(); C.assertValidity();
  } catch {
    return false;
  }
  let L = vk.ic[0];
  inputs.forEach((x, i) => { if (x !== 0n) L = L.add(vk.ic[i + 1].multiply(x)); });
  const e = bls.pairingBatch([
    { g1: A, g2: B },
    { g1: vk.alpha.negate(), g2: vk.beta },
    { g1: L.negate(), g2: vk.gamma },
    { g1: C.negate(), g2: vk.delta },
  ]);
  return bls.fields.Fp12.eql(e, bls.fields.Fp12.ONE);
}

const le = (b: Uint8Array) => { let v = 0n; for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]); return v; };

/** A Jubjub point's affine (u, v), or null when the encoding is not a point. */
function uv(enc: Uint8Array): [bigint, bigint] | null {
  try { const p = jubjub.Point.fromBytes(enc).toAffine(); return [p.x, p.y]; } catch { return null; }
}

/** Bits of `bytes`, least significant bit of each byte first, packed into field elements of 254 bits each. */
export function multipack(bytes: Uint8Array): bigint[] {
  const out: bigint[] = [];
  let acc = 0n, n = 0;
  for (let i = 0; i < bytes.length * 8; i++) {
    if ((bytes[i >> 3] >> (i & 7)) & 1) acc |= 1n << BigInt(n);
    if (++n === FR_CAPACITY) { out.push(acc); acc = 0n; n = 0; }
  }
  if (n > 0) out.push(acc);
  return out;
}

export function saplingSpendInputs(s: Pick<SaplingSpend, 'cv' | 'rk' | 'nullifier'>, anchor: Uint8Array): bigint[] {
  const rk = uv(s.rk), cv = uv(s.cv);
  if (!rk || !cv) return [];
  return [rk[0], rk[1], cv[0], cv[1], le(anchor), ...multipack(s.nullifier)];
}

export function saplingOutputInputs(o: Pick<SaplingOutput, 'cv' | 'ephemeralKey' | 'cmu'>): bigint[] {
  const cv = uv(o.cv), epk = uv(o.ephemeralKey);
  if (!cv || !epk) return [];
  return [cv[0], cv[1], epk[0], epk[1], le(o.cmu)];
}

export function verifySaplingSpendProof(s: Pick<SaplingSpend, 'cv' | 'rk' | 'nullifier' | 'zkproof'>, anchor: Uint8Array): boolean {
  const x = saplingSpendInputs(s, anchor);
  return x.length === 7 && groth16Verify(SAPLING_SPEND_VK, s.zkproof, x);
}

export function verifySaplingOutputProof(o: Pick<SaplingOutput, 'cv' | 'ephemeralKey' | 'cmu' | 'zkproof'>): boolean {
  const x = saplingOutputInputs(o);
  return x.length === 5 && groth16Verify(SAPLING_OUTPUT_VK, o.zkproof, x);
}

export interface ProofReport { verified: number; violations: Array<{ rule: string; detail: string }> }

/** Every Sapling proof of a v5 or v6 transaction. */
export function checkSaplingProofsV5(tx: TxV5): ProofReport {
  const r: ProofReport = { verified: 0, violations: [] };
  const s = tx.sapling;
  if (!s) return r;
  s.spends.forEach((sp, i) => {
    if (verifySaplingSpendProof(sp, s.anchor!)) r.verified++;
    else r.violations.push({ rule: 'sapling-spend-proof', detail: `Sapling spend ${i}: the proof does not verify` });
  });
  s.outputs.forEach((o, i) => {
    if (verifySaplingOutputProof(o)) r.verified++;
    else r.violations.push({ rule: 'sapling-output-proof', detail: `Sapling output ${i}: the proof does not verify` });
  });
  return r;
}

/** Every Sapling proof of a v7 transaction (the proofs and anchor sit in its Sapling auth bundle). */
export function checkSaplingProofsV7(tx: TxV7): ProofReport {
  const r: ProofReport = { verified: 0, violations: [] };
  const s = tx.sapling;
  if (!s || !s.auth) return r;
  const a = s.auth;
  s.spends.forEach((sp, i) => {
    if (a.anchor && verifySaplingSpendProof({ ...sp, zkproof: a.spendProofs[i] }, a.anchor)) r.verified++;
    else r.violations.push({ rule: 'sapling-spend-proof', detail: `Sapling spend ${i}: the proof does not verify` });
  });
  s.outputs.forEach((o, i) => {
    if (verifySaplingOutputProof({ ...o, zkproof: a.outputProofs[i] })) r.verified++;
    else r.violations.push({ rule: 'sapling-output-proof', detail: `Sapling output ${i}: the proof does not verify` });
  });
  return r;
}
