// Bonsai signature verification (ZIP 274, "Bonsai: A Post-Quantum Transparent Signature Scheme"), written from the ZIP
// text in spec/zip-0274.md: SLH-DSA's structure with BLAKE2 hashes truncated to 20 bytes, FORS with k = 18 trees of
// height a = 10, and a hypertree of d = 3 layers of heights 8, 8, 16 whose one-time keys use WOTS+C (53 three-bit
// digits summing to 232, found with a counter). Only verification; there is no signer here.
import { blake2b } from '@noble/hashes/blake2b';
import { blake2s } from '@noble/hashes/blake2s';
import { concat } from './bytes.ts';

const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

export const PUBLIC_KEY_BYTES = 40;
export const SIGNATURE_BYTES = 7_812;
export const MAX_CONTEXT_BYTES = 255;
/** paramHash: BLAKE2b-512 of the parameter block P (ZIP 274 "Parameters"). Verification does not use it. */
export const PARAM_HASH = Uint8Array.from(
  'edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a'
    .match(/../g)!.map((h) => parseInt(h, 16)),
);

const N = 20; // bytes in every hash value
const K = 18; // FORS trees
const A = 10; // FORS tree height
const HEIGHTS = [8, 8, 16]; // h_0, h_1, h_2
const L = 53; // chains per one-time key
const SIGMA = 232; // required digit sum
const W_MAX = 7; // digits run 0..7, so a chain has steps 0..6
const FORS_PROOF = N * (A + 1); // 220
const OTS_BYTES = 4 + N * L; // 1,064

const enc = new TextEncoder();
const pers2b = (s: string) => concat(enc.encode(s), new Uint8Array(8)); // BLAKE2b personalization is 16 bytes
const MSG = pers2b('ZPQMSGv1');
const DGS = pers2b('ZPQDGSv1');
const WOT = enc.encode('ZPQWOTv1'); // BLAKE2s personalization is 8 bytes
const ZEROS44 = new Uint8Array(44);
const ZEROS108 = new Uint8Array(108);

/** A = layer || I2BEOSP64(tree) || type || I2BEOSP32(w1) || I2BEOSP32(w2) || I2BEOSP32(w3), 22 bytes. */
function address(layer: number, tree: number, type: number, w1: number, w2: number, w3: number): Uint8Array {
  const a = new Uint8Array(22);
  const v = new DataView(a.buffer);
  a[0] = layer;
  v.setBigUint64(1, BigInt(tree));
  a[9] = type;
  v.setUint32(10, w1);
  v.setUint32(14, w2);
  v.setUint32(18, w3);
  return a;
}

const t20 = (h: Uint8Array) => h.subarray(0, N);
const be32 = (x: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, x); return b; };

/** Reads bits [start, start + len) of `b`, most significant bit of each byte first, as an unsigned integer (len <= 32). */
function bits(b: Uint8Array, start: number, len: number): number {
  let x = 0;
  for (let i = start; i < start + len; i++) x = x * 2 + ((b[i >> 3] >> (7 - (i & 7))) & 1);
  return x;
}

/**
 * ZIP 274 "Digit hash": the 53 three-bit digits of G = BLAKE2s(S || A || V || I2BEOSP32(counter)) for the one-time key
 * at (layer, tree, leaf), or null when the digit hash is not valid (its first bit is set or the digits do not sum to
 * 232). Every input is public.
 */
export function digitHash(S: Uint8Array, layer: number, tree: number, leaf: number, V: Uint8Array, counter: number): number[] | null {
  const G = t20(blake2s(concat(S, address(layer, tree, 0, leaf, 0, 0), V, be32(counter)), { personalization: WOT }));
  if (bits(G, 0, 1) !== 0) return null;
  const digits = Array.from({ length: L }, (_, i) => bits(G, 1 + 3 * i, 3));
  return digits.reduce((s, m) => s + m, 0) === SIGMA ? digits : null;
}

export interface BonsaiTraceLayer {
  tree: number;
  leaf: number;
  signed: Uint8Array; // V, the value this layer's one-time key signed
  ots: Uint8Array; // the 1,064 signature bytes of that one-time key: counter, then 53 chain values
}

export interface BonsaiTrace {
  forsLeaves: number[]; // i_0 .. i_17
  position: number; // J
  forsPublicKey: Uint8Array;
  counters: number[]; // the one-time counter of each layer
  layerRoots: Uint8Array[]; // the root reached at each layer, bottom up; the last should equal PK.root
  layers: BonsaiTraceLayer[]; // bottom up
}

/**
 * ZIP 274 "Verification", steps 1–4. Returns the values it computes, or null when step 1 rejects (lengths, context) or
 * a layer's digit hash is not valid. Step 5, comparing the last root with PK.root, is bonsaiVerify's.
 */
export function bonsaiTrace(pk: Uint8Array, message: Uint8Array, context: Uint8Array, sig: Uint8Array): BonsaiTrace | null {
  if (pk.length !== PUBLIC_KEY_BYTES || sig.length !== SIGNATURE_BYTES || context.length > MAX_CONTEXT_BYTES) return null;
  const S = pk.subarray(0, N);
  const F = (a: Uint8Array, x: Uint8Array) => t20(blake2s(concat(S, ZEROS44, a, x)));
  const H = (a: Uint8Array, l: Uint8Array, r: Uint8Array) => t20(blake2s(concat(S, ZEROS44, a, l, r)));
  const T = (a: Uint8Array, xs: Uint8Array[]) => t20(blake2b(concat(S, ZEROS108, a, ...xs)));
  // Root from a path: siblings from the bottom up; the pair's order follows the index's parity.
  const rootFromPath = (node: Uint8Array, index: number, siblings: Uint8Array[], addr: (height: number, idx: number) => Uint8Array) => {
    let n = node;
    let x = index;
    siblings.forEach((p, j) => {
      const even = x % 2 === 0;
      x = Math.floor(x / 2);
      n = even ? H(addr(j + 1, x), n, p) : H(addr(j + 1, x), p, n);
    });
    return n;
  };

  // Step 2: the message digest, the FORS indices and the position.
  const R = sig.subarray(0, N);
  const mPrime = concat(Uint8Array.of(0x00, context.length), context, message);
  const I = blake2b(concat(R, pk, mPrime), { personalization: MSG });
  const D = blake2b(concat(R, S, I), { personalization: DGS });
  const forsLeaves = Array.from({ length: K }, (_, t) => bits(D, A * t, A));
  const J = bits(D, K * A, 32);

  // Step 3: the FORS public key. Layer 0, tree J >> 8, hypertree leaf J mod 256.
  const tree0 = Math.floor(J / 2 ** HEIGHTS[0]);
  const hleaf = J % 2 ** HEIGHTS[0];
  const roots: Uint8Array[] = [];
  for (let t = 0; t < K; t++) {
    const off = N + FORS_PROOF * t;
    const secret = sig.subarray(off, off + N);
    const siblings = Array.from({ length: A }, (_, j) => sig.subarray(off + N * (j + 1), off + N * (j + 2)));
    const x = 2 ** A * t + forsLeaves[t];
    const leaf = F(address(0, tree0, 3, hleaf, 0, x), secret);
    roots.push(rootFromPath(leaf, x, siblings, (height, idx) => address(0, tree0, 3, hleaf, height, idx)));
  }
  const forsPublicKey = T(address(0, tree0, 4, hleaf, 0, 0), roots);

  // Step 4: each layer's one-time public key, then that tree's root.
  let V = forsPublicKey;
  let Jl = J;
  let off = N + FORS_PROOF * K;
  const counters: number[] = [];
  const layerRoots: Uint8Array[] = [];
  const layers: BonsaiTraceLayer[] = [];
  for (let layer = 0; layer < HEIGHTS.length; layer++) {
    const h = HEIGHTS[layer];
    const tree = Math.floor(Jl / 2 ** h);
    const leaf = Jl % 2 ** h;
    const counter = new DataView(sig.buffer, sig.byteOffset + off, 4).getUint32(0);
    counters.push(counter);
    const digits = digitHash(S, layer, tree, leaf, V, counter);
    if (digits === null) return null;
    layers.push({ tree, leaf, signed: V, ots: sig.subarray(off, off + OTS_BYTES) });
    const ends = digits.map((m, i) => {
      let v: Uint8Array = sig.subarray(off + 4 + N * i, off + 4 + N * (i + 1));
      for (let step = m; step < W_MAX; step++) v = F(address(layer, tree, 0, leaf, i, step), v);
      return v;
    });
    const otsPk = T(address(layer, tree, 1, leaf, 0, 0), ends);
    off += OTS_BYTES;
    const siblings = Array.from({ length: h }, (_, j) => sig.subarray(off + N * j, off + N * (j + 1)));
    off += N * h;
    V = rootFromPath(otsPk, leaf, siblings, (height, idx) => address(layer, tree, 2, 0, height, idx));
    layerRoots.push(V);
    Jl = tree;
  }
  return { forsLeaves, position: J, forsPublicKey, counters, layerRoots, layers };
}

/** ZIP 274 verification: true if and only if `sig` is a valid Bonsai signature by `pk` on `message` under `context`. */
export function bonsaiVerify(pk: Uint8Array, message: Uint8Array, context: Uint8Array, sig: Uint8Array): boolean {
  const t = bonsaiTrace(pk, message, context, sig);
  return t !== null && eq(t.layerRoots[t.layerRoots.length - 1], pk.subarray(N));
}
