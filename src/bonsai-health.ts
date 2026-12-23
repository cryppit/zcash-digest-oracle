// Bonsai key health: two ZIP 274 signer rules that verifiers do not check, recomputed from public data only.
//
// 1. "A signer MUST use the smallest qualifying counter in step 3, at every layer of every signature." Verifiers "do
//    not check this rule". A signature whose counter is not the smallest is valid, but shows a signer that does not
//    follow the rule, and two such signers on one seed make a one-time key sign two different values.
// 2. A one-time key at a hypertree position (layer, tree, leaf) always signs the same value: the FORS public key at
//    the bottom layer, a fixed tree root above it. So every signature by one key that reaches a position must carry
//    the same 1,064 one-time signature bytes there. Two different ones mean that one-time key signed twice, which
//    cheapens forgery for that key.
// Also reported: whether the position is one a regular signer uses (ZIP 274 "Signing" step 1), and the signature
// budgets (2^21 regular, 2^28 high-volume), which no verifier can see but a count of on-chain signatures bounds below.
import { bonsaiTrace, digitHash, PUBLIC_KEY_BYTES } from './bonsai.ts';
import { toHex } from './bytes.ts';

export const REGULAR_BUDGET = 2 ** 21;
export const HIGH_VOLUME_BUDGET = 2 ** 28;
const REGULAR_POSITION_MASK = 0xfe008080; // bits 25-31, 15 and 7 of J are zero for a regular signer
const N = 20;

/** Whether position J is one a regular signer uses: bits 25 to 31, 15 and 7 are zero (ZIP 274 "Signing" step 1). */
export function isRegularPosition(J: number): boolean {
  return ((J & REGULAR_POSITION_MASK) >>> 0) === 0;
}

/** Whether the digit hash of V at (layer, tree, leaf) is valid under `counter` (ZIP 274 "Digit hash"). */
export function digitHashValid(S: Uint8Array, layer: number, tree: number, leaf: number, V: Uint8Array, counter: number): boolean {
  return digitHash(S, layer, tree, leaf, V, counter) !== null;
}

/** The smallest counter below `limit` whose digit hash is valid, or null if there is none. */
export function smallestQualifyingCounter(S: Uint8Array, layer: number, tree: number, leaf: number, V: Uint8Array, limit = 2 ** 32): number | null {
  for (let c = 0; c < limit; c++) if (digitHashValid(S, layer, tree, leaf, V, c)) return c;
  return null;
}

export interface LayerHealth {
  layer: number;
  tree: number;
  leaf: number;
  signed: Uint8Array;
  counter: number;
  smallest: number;
  canonical: boolean;
}

export interface SignatureHealth {
  valid: boolean;
  position: number | null; // J
  regularPosition: boolean | null; // J & 0xFE008080 = 0
  canonical: boolean | null; // every layer uses its smallest qualifying counter; null when the signature is invalid
  layers: LayerHealth[];
}

/** The counter health of one signature. Only a valid signature gets a verdict. */
export function signatureHealth(publicKey: Uint8Array, message: Uint8Array, context: Uint8Array, signature: Uint8Array): SignatureHealth {
  const t = bonsaiTrace(publicKey, message, context, signature);
  const root = t?.layerRoots[t.layerRoots.length - 1];
  const valid = t !== null && root !== undefined && publicKey.length === PUBLIC_KEY_BYTES && root.every((b, i) => b === publicKey[N + i]);
  if (!valid) return { valid: false, position: null, regularPosition: null, canonical: null, layers: [] };
  const S = publicKey.subarray(0, N);
  const layers = t.layers.map((l, layer) => {
    const counter = t.counters[layer];
    // The used counter qualifies, so the search stops at or before it.
    const smallest = smallestQualifyingCounter(S, layer, l.tree, l.leaf, l.signed, counter + 1)!;
    return { layer, tree: l.tree, leaf: l.leaf, signed: l.signed, counter, smallest, canonical: counter === smallest };
  });
  return {
    valid: true,
    position: t.position,
    regularPosition: isRegularPosition(t.position),
    canonical: layers.every((l) => l.canonical),
    layers,
  };
}

export interface SignatureRecord { publicKey: Uint8Array; message: Uint8Array; context: Uint8Array; signature: Uint8Array }

export interface KeyHealth {
  publicKey: string; // hex
  signatures: number;
  invalid: number;
  nonCanonical: number; // valid signatures with a counter that is not the smallest at some layer
  regularPositions: number; // valid signatures at a position a regular signer uses
  positionsSeen: number; // distinct (layer, tree, leaf) positions reached by valid signatures
  signedTwice: Array<{ layer: number; tree: number; leaf: number; versions: number }>;
  regularBudget: number;
  highVolumeBudget: number;
}

/** Health of every key in `records`, grouped by public key, in first-seen order. */
export function keyHealth(records: SignatureRecord[]): KeyHealth[] {
  const keys = new Map<string, { h: KeyHealth; positions: Map<string, { layer: number; tree: number; leaf: number; ots: Set<string> }> }>();
  for (const r of records) {
    const id = toHex(r.publicKey);
    if (!keys.has(id)) {
      keys.set(id, {
        h: { publicKey: id, signatures: 0, invalid: 0, nonCanonical: 0, regularPositions: 0, positionsSeen: 0, signedTwice: [], regularBudget: REGULAR_BUDGET, highVolumeBudget: HIGH_VOLUME_BUDGET },
        positions: new Map(),
      });
    }
    const k = keys.get(id)!;
    k.h.signatures++;
    const sh = signatureHealth(r.publicKey, r.message, r.context, r.signature);
    if (!sh.valid) { k.h.invalid++; continue; }
    if (!sh.canonical) k.h.nonCanonical++;
    if (sh.regularPosition) k.h.regularPositions++;
    const t = bonsaiTrace(r.publicKey, r.message, r.context, r.signature)!;
    t.layers.forEach((l, layer) => {
      const p = `${layer}/${l.tree}/${l.leaf}`;
      if (!k.positions.has(p)) k.positions.set(p, { layer, tree: l.tree, leaf: l.leaf, ots: new Set() });
      k.positions.get(p)!.ots.add(toHex(l.ots));
    });
  }
  return [...keys.values()].map(({ h, positions }) => {
    h.positionsSeen = positions.size;
    h.signedTwice = [...positions.values()]
      .filter((p) => p.ots.size > 1)
      .map((p) => ({ layer: p.layer, tree: p.tree, leaf: p.leaf, versions: p.ots.size }))
      .sort((a, b) => a.layer - b.layer || a.tree - b.tree || a.leaf - b.leaf);
    return h;
  });
}
