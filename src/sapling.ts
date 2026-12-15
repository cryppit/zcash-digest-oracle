// Sapling binding signatures (protocol spec § 4.13 'Balance and Binding Signature (Sapling)', § 5.4.7 RedDSA,
// § 5.4.8.3 value commitments). RedJubjub over the Jubjub curve:
//   V = FindGroupHash^J*("Zcash_cv", "v"), R = FindGroupHash^J*("Zcash_cv", "r")
//   bvk = sum(cv of spends) - sum(cv of outputs) - [valueBalance] V
//   the binding signature is a RedJubjub signature by bvk, with generator R, on the SIGHASH (no input).
//   RedJubjub validation: c = BLAKE2b-512("Zcash_RedJubjubH", Rbar || repr(vk) || M) mod r;
//   S < r, and [8]( -[S]R + Rsig + [c]vk ) = O.
import { jubjub, jubjub_findGroupHash } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import type { TxV5 } from './tx.ts';
import { sighashV7, type SpentCoins, type TxV7 } from './v7.ts';
import { signatureDigest, type SpentOutput } from './zip244.ts';

type Point = ReturnType<typeof jubjub.Point.fromBytes>;
const enc = new TextEncoder();
const R_J = jubjub.CURVE.n;

let gens: { V: Point; R: Point; G: Point } | null = null;
function generators(): { V: Point; R: Point; G: Point } {
  gens ??= {
    V: jubjub_findGroupHash(enc.encode('v'), enc.encode('Zcash_cv')),
    R: jubjub_findGroupHash(enc.encode('r'), enc.encode('Zcash_cv')),
    G: jubjub_findGroupHash(new Uint8Array(), enc.encode('Zcash_G_')),
  };
  return gens;
}

const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const mod = (x: bigint) => ((x % R_J) + R_J) % R_J;

/** RedJubjub validation of `sig` (64 bytes) by `vk` on `msg`, with generator `base`. */
export function redJubjubVerify(base: Point, vk: Point, sig: Uint8Array, msg: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const rBar = sig.subarray(0, 32);
  const S = leInt(sig.subarray(32));
  if (S >= R_J) return false;
  let Rsig: Point;
  try { Rsig = jubjub.Point.fromBytes(rBar); } catch { return false; }
  const h = blake2b(new Uint8Array([...rBar, ...vk.toBytes(), ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedJubjubH') });
  const c = leInt(h) % R_J;
  const check = base.multiplyUnsafe(S).negate().add(Rsig).add(vk.multiplyUnsafe(c)).multiplyUnsafe(8n);
  return check.equals(jubjub.Point.ZERO);
}

/** Verify a Sapling binding signature from its parts. Undecodable value commitments make it invalid. */
export function verifySaplingBinding(cvSpends: Uint8Array[], cvOutputs: Uint8Array[], valueBalance: bigint, sig: Uint8Array, sighash: Uint8Array): boolean {
  const { V, R } = generators();
  let bvk: Point;
  try {
    bvk = jubjub.Point.ZERO;
    for (const cv of cvSpends) bvk = bvk.add(jubjub.Point.fromBytes(cv));
    for (const cv of cvOutputs) bvk = bvk.subtract(jubjub.Point.fromBytes(cv));
  } catch {
    return false;
  }
  bvk = bvk.subtract(V.multiplyUnsafe(mod(valueBalance)));
  return redJubjubVerify(R, bvk, sig, sighash);
}

/** Verify a Sapling spend authorization signature: RedJubjub by the randomized key rk, generator G. */
export function verifySaplingSpendAuth(rk: Uint8Array, sig: Uint8Array, sighash: Uint8Array): boolean {
  let vk: Point;
  try { vk = jubjub.Point.fromBytes(rk); } catch { return false; }
  return redJubjubVerify(generators().G, vk, sig, sighash);
}

export type BindingResult = { status: 'verified' } | { status: 'invalid'; rule: string; detail: string } | { status: 'absent' };

/**
 * The Sapling binding signature of a v5/v6 transaction, over its ZIP 244 shielded sighash. With transparent inputs
 * that sighash commits to every spent coin's amount and script, so `spent` must list them in input order.
 */
export function checkSaplingBindingV5(tx: TxV5, spent: SpentOutput[]): BindingResult {
  const s = tx.sapling;
  if (!s) return { status: 'absent' };
  const vb = new DataView(s.valueBalance.buffer, s.valueBalance.byteOffset, 8).getBigInt64(0, true);
  const sighash = signatureDigest(tx, spent, null).digest;
  return verifySaplingBinding(s.spends.map((x) => x.cv), s.outputs.map((x) => x.cv), vb, s.bindingSig, sighash)
    ? { status: 'verified' }
    : { status: 'invalid', rule: 'sapling-binding-signature', detail: 'Sapling binding signature does not verify' };
}

export interface SaplingSigReport { violations: Array<{ rule: string; detail: string }>; verified: number; unchecked: string[] }

/**
 * The Sapling binding and spend authorization signatures of a v7 transaction (ZIP 248: v^SaplingPoolBalance is the Sapling value pool delta;
 * the message is the variant 0 digest with an empty context). `spent` lists the coins the transparent inputs spend.
 */
export function checkSaplingV7(tx: TxV7, spent: SpentCoins): SaplingSigReport {
  const out: SaplingSigReport = { violations: [], verified: 0, unchecked: [] };
  const s = tx.sapling;
  if (!s?.auth) return out;
  const balance = tx.valuePoolDeltas.find((d) => d.bundleType === 2 && d.bundleVariant === 0)?.value ?? 0n;
  let digest: Uint8Array;
  try {
    digest = sighashV7(tx, spent, { kind: 'binding', bundleType: 2 }).digest;
  } catch (e) {
    out.unchecked.push(`Sapling binding signature: ${(e as Error).message}`);
    return out;
  }
  if (verifySaplingBinding(s.spends.map((x) => x.cv), s.outputs.map((x) => x.cv), balance, s.auth.bindingSig.signature, digest)) out.verified++;
  else out.violations.push({ rule: 'sapling-binding-signature', detail: 'Sapling binding signature does not verify' });
  const auth = s.auth;
  s.spends.forEach((sp, i) => {
    const d = sighashV7(tx, spent, { kind: 'spend', bundleType: 2, index: i }).digest;
    if (verifySaplingSpendAuth(sp.rk, auth.spendAuthSigs[i].signature, d)) out.verified++;
    else out.violations.push({ rule: 'sapling-spend-auth-signature', detail: `Sapling spend ${i}: spend authorization signature does not verify` });
  });
  return out;
}

/** Every Sapling spend authorization signature of a v5/v6 transaction, over its ZIP 244 shielded sighash. */
export function checkSaplingSpendAuthV5(tx: TxV5, spent: SpentOutput[]): SaplingSigReport {
  const out: SaplingSigReport = { violations: [], verified: 0, unchecked: [] };
  const s = tx.sapling;
  if (!s || s.spends.length === 0) return out;
  const sighash = signatureDigest(tx, spent, null).digest;
  s.spends.forEach((sp, i) => {
    if (verifySaplingSpendAuth(sp.rk, sp.spendAuthSig, sighash)) out.verified++;
    else out.violations.push({ rule: 'sapling-spend-auth-signature', detail: `Sapling spend ${i}: spend authorization signature does not verify` });
  });
  return out;
}
