// Proof of work: the Equihash solution (protocol spec §7.6.1, n = 200, k = 9) and the target check (§7.7.4).
// Written from the specification. The difficulty adjustment (is `bits` the right target for this height?) needs the
// previous blocks' times and targets, so it is not checked here.
import { blake2b } from '@noble/hashes/blake2b';
import { sha256 } from '@noble/hashes/sha256';
import { concat, u32le } from './bytes.ts';

const N = 200;
const K = 9;
const COLLISION_BITS = N / (K + 1); // 20
const INDEX_BITS = COLLISION_BITS + 1; // 21
const INDICES = 1 << K; // 512
const HASH_BYTES = N / 8; // 25
const PER_BLAKE = Math.floor(512 / N); // 2 hashes per BLAKE2b output
const PERS = concat(new TextEncoder().encode('ZcashPoW'), u32le(N), u32le(K));

/** 0x0007ffff…ff: the easiest target Mainnet allows. */
export const MAINNET_POW_LIMIT = (1n << 243n) - 1n;

function indicesOf(solution: Uint8Array): number[] {
  const out: number[] = [];
  let acc = 0, bits = 0;
  for (const byte of solution) {
    acc = ((acc << 8) | byte) >>> 0;
    bits += 8;
    if (bits >= INDEX_BITS) {
      bits -= INDEX_BITS;
      out.push((acc >>> bits) & ((1 << INDEX_BITS) - 1));
      acc &= (1 << bits) - 1;
    }
  }
  return out;
}

/** Bits [from, to) of a big-endian bit string are all zero. */
function zeroBits(h: Uint8Array, from: number, to: number): boolean {
  for (let b = from; b < to; b++) if (h[b >> 3] & (0x80 >> (b & 7))) return false;
  return true;
}

/** Is the header's Equihash solution valid for the first 140 bytes (version to nonce)? `header` is the full 1487 bytes. */
export function equihashValid(header: Uint8Array): boolean {
  if (header.length !== 1487 || header[140] !== 0xfd || header[141] !== 0x40 || header[142] !== 0x05) return false;
  const solution = header.subarray(143);
  const idx = indicesOf(solution);
  if (idx.length !== INDICES) return false;
  const input = header.subarray(0, 140);
  const cache = new Map<number, Uint8Array>();
  const leaf = (i: number): Uint8Array => {
    const g = Math.floor(i / PER_BLAKE);
    let out = cache.get(g);
    if (!out) {
      out = blake2b(concat(input, u32le(g)), { dkLen: PER_BLAKE * HASH_BYTES, personalization: PERS });
      cache.set(g, out);
    }
    const at = (i % PER_BLAKE) * HASH_BYTES;
    return out.slice(at, at + HASH_BYTES);
  };
  return equihashTree(idx.map(leaf), idx);
}

/** The Equihash tree rules on given leaf hashes (25 bytes each) and their indices: at each of the k levels the pair's
 *  XOR is zero on the next 20 bits, the left subtree starts with the smaller index, and no index repeats; the XOR of
 *  all 512 hashes is zero. Exported so tests can build leaves that pass some levels and not others. */
export function equihashTree(leaves: Uint8Array[], indices: number[]): boolean {
  if (leaves.length !== INDICES || indices.length !== INDICES) return false;
  type Node = { hash: Uint8Array; indices: number[] };
  let level: Node[] = leaves.map((h, i) => ({ hash: h, indices: [indices[i]] }));
  for (let r = 1; r <= K; r++) {
    const next: Node[] = [];
    for (let j = 0; j < level.length; j += 2) {
      const a = level[j], b = level[j + 1];
      const x = a.hash.map((v, t) => v ^ b.hash[t]);
      if (!zeroBits(x, (r - 1) * COLLISION_BITS, r * COLLISION_BITS)) return false; // collision on the next 20 bits
      if (a.indices[0] >= b.indices[0]) return false; // the left subtree must start with the smaller index
      const left = new Set(a.indices);
      if (b.indices.some((i) => left.has(i))) return false; // indices are distinct
      next.push({ hash: x, indices: [...a.indices, ...b.indices] });
    }
    level = next;
  }
  return zeroBits(level[0].hash, 0, N);
}

/** The target a compact `bits` value encodes (as in Bitcoin's SetCompact). */
export function compactToTarget(bits: number): bigint {
  const exp = bits >>> 24;
  const mant = bits & 0x007fffff;
  if (bits & 0x00800000 && mant !== 0) throw new Error('negative target');
  return exp <= 3 ? BigInt(mant >>> (8 * (3 - exp))) : BigInt(mant) << BigInt(8 * (exp - 3));
}

/** SHA-256d of the full header, read as a little-endian number, is at most the header's target, which is at most the limit. */
export function powHashBelowTarget(header: Uint8Array, limit: bigint = MAINNET_POW_LIMIT): boolean {
  const bits = new DataView(header.buffer, header.byteOffset + 104, 4).getUint32(0, true);
  let target: bigint;
  try { target = compactToTarget(bits); } catch { return false; }
  if (target === 0n || target > limit) return false;
  const h = sha256(sha256(header));
  let v = 0n;
  for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(h[i]);
  return v <= target;
}
