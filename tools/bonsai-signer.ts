// A Bonsai signer for tests only (ZIP 274 "Key generation" and "Signing"), regular profile (mode 0) only: it builds the
// live subtrees (2^9 top leaves, 2^7 in each lower tree) and uses derived siblings above them. It keeps its own copies of
// the hash primitives, so that it checks the verifier in src/bonsai.ts rather than sharing its mistakes. Not for real
// keys: it holds secrets in plain memory and does nothing to wipe them.
import { blake2b } from '@noble/hashes/blake2b';
import { blake2s } from '@noble/hashes/blake2s';
import { concat } from '../src/bytes.ts';

const N = 20, K = 18, A = 10, L = 53, SIGMA = 232;
const HEIGHTS = [8, 8, 16];
const LIVE = [7, 7, 9];
const enc = new TextEncoder();
const p16 = (s: string) => concat(enc.encode(s), new Uint8Array(8));
const PARAM_HASH = Uint8Array.from(
  'edf0bd5e5b93b2839f6da2094599800ae7c964a6c3e366dc357a8a1d2bce8907b64afd357038e3baad5daeba66cb9a457399ce166d23bcb9a26c48f7df1a3e8a'
    .match(/../g)!.map((h) => parseInt(h, 16)),
);

function adrs(layer: number, tree: number, type: number, w1: number, w2: number, w3: number): Uint8Array {
  const a = new Uint8Array(22);
  const v = new DataView(a.buffer);
  a[0] = layer; v.setBigUint64(1, BigInt(tree)); a[9] = type; v.setUint32(10, w1); v.setUint32(14, w2); v.setUint32(18, w3);
  return a;
}
const be32 = (x: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, x >>> 0); return b; };
const cut = (h: Uint8Array) => h.slice(0, N);
const bitsAt = (b: Uint8Array, start: number, len: number) => {
  let x = 0;
  for (let i = start; i < start + len; i++) x = x * 2 + ((b[i >> 3] >> (7 - (i & 7))) & 1);
  return x;
};

export interface TestSigner {
  publicKey: Uint8Array;
  /**
   * `unchecked` skips the 255-byte context limit, to make a signature a verifier must refuse. `faults.skipQualifying[l]`
   * makes layer l skip that many qualifying counters before taking one: a signer that breaks ZIP 274's "smallest
   * qualifying counter" rule, whose signatures verifiers still accept. Tests only.
   */
  sign(message: Uint8Array, context: Uint8Array, unchecked?: boolean, faults?: { skipQualifying?: number[] }): Uint8Array;
}

/** A regular (mode 0) Bonsai key from the 40-byte secret K and the 20-byte public seed S. */
export function regularSigner(secret: Uint8Array, S: Uint8Array): TestSigner {
  const seed = (role: number) => cut(blake2b(concat(Uint8Array.of(0, role), PARAM_HASH), { key: secret }));
  const skSeed = seed(0);
  const skPrf = seed(1);
  const F = (a: Uint8Array, x: Uint8Array) => cut(blake2s(concat(S, new Uint8Array(44), a, x)));
  const H = (a: Uint8Array, l: Uint8Array, r: Uint8Array) => cut(blake2s(concat(S, new Uint8Array(44), a, l, r)));
  const T = (a: Uint8Array, xs: Uint8Array[]) => cut(blake2b(concat(S, new Uint8Array(108), a, ...xs)));
  const derived = (a: Uint8Array) => cut(blake2b(concat(S, a), { key: skPrf, personalization: p16('ZPQPRNv1') }));

  const chainSecret = (layer: number, tree: number, leaf: number, i: number) => F(adrs(layer, tree, 5, leaf, i, 0), skSeed);
  const advance = (layer: number, tree: number, leaf: number, i: number, v: Uint8Array, from: number, to: number) => {
    for (let s = from; s < to; s++) v = F(adrs(layer, tree, 0, leaf, i, s), v);
    return v;
  };
  const otsPublic = (layer: number, tree: number, leaf: number) =>
    T(adrs(layer, tree, 1, leaf, 0, 0), Array.from({ length: L }, (_, i) => advance(layer, tree, leaf, i, chainSecret(layer, tree, leaf, i), 0, 7)));

  // A tree's live levels (heights 0..g), and its root through the derived siblings above them.
  const trees = new Map<string, { levels: Uint8Array[][]; root: Uint8Array }>();
  const buildTree = (layer: number, tree: number) => {
    const key = `${layer}/${tree}`;
    const hit = trees.get(key);
    if (hit) return hit;
    const g = LIVE[layer], h = HEIGHTS[layer];
    const levels: Uint8Array[][] = [Array.from({ length: 2 ** g }, (_, leaf) => otsPublic(layer, tree, leaf))];
    for (let j = 1; j <= g; j++) {
      const below = levels[j - 1];
      levels.push(Array.from({ length: below.length / 2 }, (_, i) => H(adrs(layer, tree, 2, 0, j, i), below[2 * i], below[2 * i + 1])));
    }
    let root = levels[g][0];
    for (let j = g; j < h; j++) root = H(adrs(layer, tree, 2, 0, j + 1, 0), root, derived(adrs(layer, tree, 2, 0, j, 1)));
    const built = { levels, root };
    trees.set(key, built);
    return built;
  };
  const authPath = (layer: number, tree: number, leaf: number) => {
    const { levels } = buildTree(layer, tree);
    const path: Uint8Array[] = [];
    for (let j = 0; j < LIVE[layer]; j++) path.push(levels[j][(leaf >> j) ^ 1]);
    for (let j = LIVE[layer]; j < HEIGHTS[layer]; j++) path.push(derived(adrs(layer, tree, 2, 0, j, 1)));
    return path;
  };

  const publicKey = concat(S, buildTree(2, 0).root);

  function sign(message: Uint8Array, context: Uint8Array, unchecked = false, faults: { skipQualifying?: number[] } = {}): Uint8Array {
    if (context.length > 255 && !unchecked) throw new Error('context longer than 255 bytes');
    const mPrime = concat(Uint8Array.of(0, context.length & 0xff), context, message);
    // Step 1: the first randomizer whose position has bits 25..31, 15 and 7 clear.
    let R: Uint8Array = new Uint8Array(), D: Uint8Array = new Uint8Array(), J = 0;
    for (let c = 0; ; c++) {
      R = cut(blake2b(concat(S, mPrime, be32(c)), { key: skPrf, personalization: p16('ZPQRNDv1') }));
      const I = blake2b(concat(R, publicKey, mPrime), { personalization: p16('ZPQMSGv1') });
      D = blake2b(concat(R, S, I), { personalization: p16('ZPQDGSv1') });
      J = bitsAt(D, 180, 32);
      if (((J & 0xfe008080) >>> 0) === 0) break;
    }
    const out: Uint8Array[] = [R];
    // Step 2: FORS, each tree built in full.
    const tree0 = Math.floor(J / 256), hleaf = J % 256;
    const roots: Uint8Array[] = [];
    for (let t = 0; t < K; t++) {
      const idx = bitsAt(D, A * t, A);
      const secrets = Array.from({ length: 2 ** A }, (_, i) => F(adrs(0, tree0, 6, hleaf, 0, 2 ** A * t + i), skSeed));
      let level = secrets.map((s, i) => F(adrs(0, tree0, 3, hleaf, 0, 2 ** A * t + i), s));
      const siblings: Uint8Array[] = [];
      for (let j = 1; j <= A; j++) {
        siblings.push(level[(idx >> (j - 1)) ^ 1]);
        const prev = level;
        level = Array.from({ length: prev.length / 2 }, (_, i) => H(adrs(0, tree0, 3, hleaf, j, t * 2 ** (A - j) + i), prev[2 * i], prev[2 * i + 1]));
      }
      out.push(secrets[idx], ...siblings);
      roots.push(level[0]);
    }
    let V: Uint8Array = T(adrs(0, tree0, 4, hleaf, 0, 0), roots);
    // Step 3: the hypertree, with the smallest qualifying counter at each layer.
    let Jl = J;
    for (let layer = 0; layer < 3; layer++) {
      const tree = Math.floor(Jl / 2 ** HEIGHTS[layer]);
      const leaf = Jl % 2 ** HEIGHTS[layer];
      let digits: number[] = [];
      let counter = 0;
      let skip = faults.skipQualifying?.[layer] ?? 0;
      for (; ; counter++) {
        const G = cut(blake2s(concat(S, adrs(layer, tree, 0, leaf, 0, 0), V, be32(counter)), { personalization: enc.encode('ZPQWOTv1') }));
        if (bitsAt(G, 0, 1) !== 0) continue;
        digits = Array.from({ length: L }, (_, i) => bitsAt(G, 1 + 3 * i, 3));
        if (digits.reduce((s, m) => s + m, 0) === SIGMA && skip-- === 0) break;
      }
      out.push(be32(counter), ...digits.map((m, i) => advance(layer, tree, leaf, i, chainSecret(layer, tree, leaf, i), 0, m)));
      out.push(...authPath(layer, tree, leaf));
      V = buildTree(layer, tree).root;
      Jl = tree;
    }
    return concat(...out);
  }
  return { publicKey, sign };
}
