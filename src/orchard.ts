// Orchard-protocol signatures (Orchard and Ironwood pools; ZIP 229: Ironwood inherits Orchard authorization unchanged).
// Protocol spec § 4.14 'Balance and Binding Signature (Orchard)', § 4.15 spend authorization, § 5.4.7 RedDSA,
// § 5.4.9.7 Pallas encoding, § 5.4.9.8 GroupHash^P (hash_to_curve with simplified SWU on iso-Pallas and a 3-isogeny).
//   G = GroupHash^P("z.cash:Orchard", "G"), V = GroupHash^P("z.cash:Orchard-cv", "v"), R = GroupHash^P("z.cash:Orchard-cv", "r")
//   bvk = sum(cv_net) - [valueBalance] V; the binding signature is RedPallas by bvk with base R.
//   Spend authorization: RedPallas by rk with base G.
//   RedPallas validation: c = BLAKE2b-512("Zcash_RedPallasH", Rbar || vk || M) mod q; S < q; R canonical; [S]B = R + [c]vk
//   (Pallas has cofactor 1).
// The iso-Pallas curve, Z and the 13 isogeny coefficients are from zcash/pasta_curves (src/curves.rs, impl Ep), and are
// checked by deriving G, V and R and comparing them with the coordinates hard-coded in the zcash/orchard crate.
import { pallas } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import type { TxV5 } from './tx.ts';
import { sighashV7, type SpentCoins, type TxV7 } from './v7.ts';
import { signatureDigest, type SpentOutput } from './zip244.ts';

type Point = typeof pallas.Point.BASE;
const Fp = pallas.Point.Fp;
const p = Fp.ORDER;
const q = pallas.CURVE.n;
const enc = new TextEncoder();

// iso-Pallas: y^2 = x^3 + A x + B, Z = -13.
const ISO_A = 0x18354a2eb0ea8c9c49be2d7258370742b74134581a27a59f92bb4b0b657a014bn;
const ISO_B = 1265n;
const SWU_Z = Fp.neg(13n);
const K = [
  0x0e38e38e38e38e38e38e38e38e38e38e4081775473d8375b775f6034aaaaaaabn,
  0x3509afd51872d88e267c7ffa51cf412a0f93b82ee4b994958cf863b02814fb76n,
  0x17329b9ec525375398c7d7ac3d98fd13380af066cfeb6d690eb64faef37ea4f7n,
  0x1c71c71c71c71c71c71c71c71c71c71c8102eea8e7b06eb6eebec06955555580n,
  0x1d572e7ddc099cff5a607fcce0494a799c434ac1c96b6980c47f2ab668bcd71fn,
  0x325669becaecd5d11d13bf2a7f22b105b4abf9fb9a1fc81c2aa3af1eae5b6604n,
  0x1a12f684bda12f684bda12f684bda12f7642b01ad461bad25ad985b5e38e38e4n,
  0x1a84d7ea8c396c47133e3ffd28e7a09507c9dc17725cca4ac67c31d8140a7dbbn,
  0x3fb98ff0d2ddcadd303216cce1db9ff11765e924f745937802e2be87d225b234n,
  0x025ed097b425ed097b425ed097b425ed0ac03e8e134eb3e493e53ab371c71c4fn,
  0x0c02c5bcca0e6b7f0790bfb3506defb65941a3a4a97aa1b35a28279b1d1b42aen,
  0x17033d3c60c68173573b3d7f7d681310d976bbfabbc5661d4d90ab820b12320an,
  0x40000000000000000000000000000000224698fc094cf91b992d30ecfffffde5n,
];

const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const beInt = (b: Uint8Array) => b.reduce((a, x) => (a << 8n) | BigInt(x), 0n);
const isSquare = (v: bigint) => Fp.is0(v) || Fp.eql(Fp.pow(v, (p - 1n) / 2n), Fp.ONE);

/** expand_message_xmd (RFC 9380 § 5.3.1) with BLAKE2b-512, 128 output bytes. */
function expandXmd(msg: Uint8Array, dst: Uint8Array): Uint8Array {
  const dstPrime = new Uint8Array([...dst, dst.length]);
  const H = (...parts: Uint8Array[]) => blake2b(new Uint8Array(parts.flatMap((x) => [...x])), { dkLen: 64 });
  const b0 = H(new Uint8Array(128), msg, Uint8Array.of(0, 128, 0), dstPrime);
  const b1 = H(b0, Uint8Array.of(1), dstPrime);
  const b2 = H(b0.map((x, i) => x ^ b1[i]), Uint8Array.of(2), dstPrime);
  return new Uint8Array([...b1, ...b2]);
}

/** Simplified SWU (RFC 9380 § 6.6.2) onto iso-Pallas. */
function swu(u: bigint): { x: bigint; y: bigint } {
  const zu2 = Fp.mul(SWU_Z, Fp.sqr(u));
  const den = Fp.add(Fp.sqr(zu2), zu2);
  const x1 = Fp.is0(den)
    ? Fp.div(ISO_B, Fp.mul(SWU_Z, ISO_A))
    : Fp.mul(Fp.div(Fp.neg(ISO_B), ISO_A), Fp.add(Fp.ONE, Fp.inv(den)));
  const g = (x: bigint) => Fp.add(Fp.add(Fp.mul(Fp.sqr(x), x), Fp.mul(ISO_A, x)), ISO_B);
  const gx1 = g(x1);
  const x2 = Fp.mul(zu2, x1);
  const [x, gx] = isSquare(gx1) ? [x1, gx1] : [x2, g(x2)];
  let y = Fp.sqrt(gx);
  if ((u & 1n) !== (y & 1n)) y = Fp.neg(y);
  return { x, y };
}

/** The 3-isogeny from iso-Pallas to Pallas. */
function isoMap({ x, y }: { x: bigint; y: bigint }): Point {
  const poly = (cs: bigint[], monic: boolean) => {
    let acc = monic ? Fp.ONE : cs[0];
    for (const c of monic ? cs : cs.slice(1)) acc = Fp.add(Fp.mul(acc, x), c);
    return acc;
  };
  const xNum = poly(K.slice(0, 4), false);
  const xDen = poly(K.slice(4, 6), true);
  const yNum = poly(K.slice(6, 10), false);
  const yDen = poly(K.slice(10, 13), true);
  if (Fp.is0(xDen) || Fp.is0(yDen)) throw new Error('isogeny map: exceptional point');
  const pt = pallas.Point.fromAffine({ x: Fp.div(xNum, xDen), y: Fp.mul(y, Fp.div(yNum, yDen)) });
  pt.assertValidity();
  return pt;
}

/** GroupHash^P(domain, msg): hash_to_curve with DST = domain || "-pallas_XMD:BLAKE2b_SSWU_RO_". */
export function groupHashPallas(domain: string, msg: Uint8Array): Point {
  const uniform = expandXmd(msg, enc.encode(`${domain}-pallas_XMD:BLAKE2b_SSWU_RO_`));
  const u0 = Fp.create(beInt(uniform.subarray(0, 64)));
  const u1 = Fp.create(beInt(uniform.subarray(64)));
  return isoMap(swu(u0)).add(isoMap(swu(u1)));
}

let gens: { G: Point; V: Point; R: Point } | null = null;
export function orchardGenerators(): { G: Point; V: Point; R: Point } {
  gens ??= {
    G: groupHashPallas('z.cash:Orchard', enc.encode('G')),
    V: groupHashPallas('z.cash:Orchard-cv', enc.encode('v')),
    R: groupHashPallas('z.cash:Orchard-cv', enc.encode('r')),
  };
  return gens;
}

/** abst_P: 32 bytes, x little-endian with the parity of y in bit 255; all zeros is the identity. Null if invalid. */
export function pallasFromBytes(b: Uint8Array): Point | null {
  if (b.length !== 32) return null;
  const sign = BigInt(b[31] >> 7);
  const x = leInt(b) & ((1n << 255n) - 1n);
  if (x >= p) return null;
  if (x === 0n && sign === 0n) return pallas.Point.ZERO;
  const y2 = Fp.add(Fp.mul(Fp.sqr(x), x), 5n);
  if (!isSquare(y2)) return null;
  let y = Fp.sqrt(y2);
  if ((y & 1n) !== sign) y = Fp.neg(y);
  return pallas.Point.fromAffine({ x, y });
}

/** repr_P: the 32-byte encoding of a Pallas point. */
export function pallasToBytes(pt: Point): Uint8Array {
  const out = new Uint8Array(32);
  if (pt.equals(pallas.Point.ZERO)) return out;
  const { x, y } = pt.toAffine();
  let v = x;
  for (let i = 0; i < 32; i++, v >>= 8n) out[i] = Number(v & 0xffn);
  out[31] |= Number(y & 1n) << 7;
  return out;
}

/** RedPallas validation of `sig` (64 bytes) by the encoded key `vk` on `msg`, with base `base`. */
export function redPallasVerify(base: Point, vk: Uint8Array, sig: Uint8Array, msg: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const rBar = sig.subarray(0, 32);
  const S = leInt(sig.subarray(32));
  if (S >= q) return false;
  const Rsig = pallasFromBytes(rBar);
  const vkPt = pallasFromBytes(vk);
  if (!Rsig || !vkPt) return false;
  const h = blake2b(new Uint8Array([...rBar, ...vk, ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedPallasH') });
  const c = leInt(h) % q;
  return base.multiplyUnsafe(S).equals(Rsig.add(vkPt.multiplyUnsafe(c)));
}

/** Verify an Orchard-protocol binding signature from the actions' cv_net and the pool balance. */
export function verifyOrchardBinding(cvNets: Uint8Array[], valueBalance: bigint, sig: Uint8Array, sighash: Uint8Array): boolean {
  const { V, R } = orchardGenerators();
  let bvk = pallas.Point.ZERO;
  for (const cv of cvNets) {
    const pt = pallasFromBytes(cv);
    if (!pt) return false;
    bvk = bvk.add(pt);
  }
  bvk = bvk.subtract(V.multiplyUnsafe(((valueBalance % q) + q) % q));
  return redPallasVerify(R, pallasToBytes(bvk), sig, sighash);
}

/** Verify an Orchard-protocol spend authorization signature: RedPallas by rk with base G. */
export function verifyOrchardSpendAuth(rk: Uint8Array, sig: Uint8Array, sighash: Uint8Array): boolean {
  return redPallasVerify(orchardGenerators().G, rk, sig, sighash);
}

export interface OrchardSigReport { violations: Array<{ rule: string; detail: string }>; verified: number; unchecked: string[] }
type Pool = 'orchard' | 'ironwood';
const NAME: Record<Pool, string> = { orchard: 'Orchard', ironwood: 'Ironwood' };

/**
 * The binding and every spend authorization signature of a v5/v6 Orchard or Ironwood bundle, over the ZIP 244 / ZIP 229
 * shielded sighash. With transparent inputs that sighash commits to the spent coins, so `spent` lists them in input order.
 */
export function checkOrchardV5(tx: TxV5, spent: SpentOutput[], pool: Pool): OrchardSigReport {
  const out: OrchardSigReport = { violations: [], verified: 0, unchecked: [] };
  const b = tx[pool];
  if (!b) return out;
  let sighash: Uint8Array;
  try {
    sighash = signatureDigest(tx, spent, null).digest;
  } catch (e) {
    out.unchecked.push(`${NAME[pool]} signatures: ${(e as Error).message}`);
    return out;
  }
  const vb = new DataView(b.valueBalance.buffer, b.valueBalance.byteOffset, 8).getBigInt64(0, true);
  if (verifyOrchardBinding(b.actions.map((a) => a.cv), vb, b.bindingSig, sighash)) out.verified++;
  else out.violations.push({ rule: `${pool}-binding-signature`, detail: `${NAME[pool]} binding signature does not verify` });
  b.actions.forEach((a, i) => {
    if (verifyOrchardSpendAuth(a.rk, a.spendAuthSig, sighash)) out.verified++;
    else out.violations.push({ rule: `${pool}-spend-auth-signature`, detail: `${NAME[pool]} action ${i}: spend authorization signature does not verify` });
  });
  return out;
}

/**
 * The binding and spend authorization signatures of a v7 Orchard (bundle type 3) or Ironwood (4) bundle (ZIP 248:
 * v^poolBalance is the bundle's value pool delta; binding context empty, spend context the u16 action index).
 */
export function checkOrchardV7(tx: TxV7, spent: SpentCoins, pool: Pool): OrchardSigReport {
  const out: OrchardSigReport = { violations: [], verified: 0, unchecked: [] };
  const b = tx[pool];
  if (!b?.auth) return out;
  const bundleType = pool === 'orchard' ? 3 : 4;
  const balance = tx.valuePoolDeltas.find((d) => d.bundleType === bundleType && d.bundleVariant === 0)?.value ?? 0n;
  const auth = b.auth;
  const digest = (signer: Parameters<typeof sighashV7>[2], what: string): Uint8Array | null => {
    try { return sighashV7(tx, spent, signer).digest; } catch (e) { out.unchecked.push(`${what}: ${(e as Error).message}`); return null; }
  };
  const bd = digest({ kind: 'binding', bundleType }, `${NAME[pool]} binding signature`);
  if (bd) {
    if (verifyOrchardBinding(b.actions.map((a) => a.cv), balance, auth.bindingSig.signature, bd)) out.verified++;
    else out.violations.push({ rule: `${pool}-binding-signature`, detail: `${NAME[pool]} binding signature does not verify` });
  }
  b.actions.forEach((a, i) => {
    const d = digest({ kind: 'spend', bundleType, index: i }, `${NAME[pool]} action ${i} spend authorization signature`);
    if (!d) return;
    if (verifyOrchardSpendAuth(a.rk, auth.spendAuthSigs[i].signature, d)) out.verified++;
    else out.violations.push({ rule: `${pool}-spend-auth-signature`, detail: `${NAME[pool]} action ${i}: spend authorization signature does not verify` });
  });
  return out;
}
