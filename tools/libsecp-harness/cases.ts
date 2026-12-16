// Prints the public-key and verify cases, one per line, for parse.c. Deterministic (keys from SHA-256 of a counter).
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { toHex } from '../../src/bytes.ts';

const P = secp256k1.CURVE.Fp.ORDER;
const be32 = (x: bigint) => x.toString(16).padStart(64, '0');
const seed = (i: number, tag: string) => sha256(new TextEncoder().encode(`${tag}:${i}`));
const lines: string[] = [];

for (let i = 0; i < 40; i++) {
  const priv = seed(i, 'key');
  const pt = secp256k1.Point.fromBytes(secp256k1.getPublicKey(priv, false));
  const { x, y } = pt.toAffine();
  const odd = Number(y & 1n);
  // Valid forms, and hybrid with each prefix.
  lines.push('02' + be32(x), '03' + be32(x), '04' + be32(x) + be32(y));
  lines.push('06' + be32(x) + be32(y), '07' + be32(x) + be32(y));
  // Hybrid with y negated (parity flips, still on curve).
  const ny = P - y;
  lines.push(`0${6 + odd}` + be32(x) + be32(ny), `0${7 - odd}` + be32(x) + be32(ny));
  // Off curve (y + 1).
  lines.push(`0${6 + Number((y + 1n) & 1n)}` + be32(x) + be32((y + 1n) % P), '04' + be32(x) + be32((y + 1n) % P));
  // Other prefixes and lengths.
  lines.push('05' + be32(x) + be32(y), '08' + be32(x) + be32(y), '00' + be32(x) + be32(y));
  lines.push('06' + be32(x), '07' + be32(x), '04' + be32(x), '06' + be32(x) + be32(y) + '00', be32(x) + be32(y));
  // Verify: sign a message with the key, check against the 04, 06/07 and wrong-parity hybrid forms.
  const msg = seed(i, 'msg');
  const sig = secp256k1.sign(msg, priv, { prehash: false, lowS: i % 2 === 0 });
  const compact = toHex(sig.toBytes('compact'));
  for (const k of ['04', `0${6 + odd}`, `0${7 - odd}`]) lines.push(`V ${compact} ${toHex(msg)} ${k}${be32(x)}${be32(y)}`);
  lines.push(`V ${compact} ${toHex(seed(i, 'other'))} 0${6 + odd}${be32(x)}${be32(y)}`);
}
// Coordinates at or above p (x + p, y + p do not fit in 32 bytes, so use p and p + small, and y = p - 1 etc.).
const G = secp256k1.Point.BASE.toAffine();
lines.push('06' + be32(P) + be32(G.y), '06' + be32(G.x) + be32(P), '07' + be32(P + 1n) + be32(G.y));
lines.push('06' + be32(G.x) + be32(G.y + P < 2n ** 256n ? G.y + P : G.y));
lines.push('06' + be32(G.x) + be32(G.y), '07' + be32(G.x) + be32(G.y), '07' + be32(G.x) + be32(P - G.y), '06' + be32(G.x) + be32(P - G.y));
lines.push('06' + '00'.repeat(64), '07' + '00'.repeat(64), '06' + 'ff'.repeat(64), '07' + 'ff'.repeat(64));
// Compressed and uncompressed keys with x or y at or above p, and small x (some have no point on the curve).
lines.push('02' + be32(P), '03' + be32(P + 1n), '02' + 'ff'.repeat(32), '04' + be32(P) + be32(G.y), '04' + be32(G.x) + be32(P + 3n));
for (let x = 0n; x < 10n; x++) lines.push('02' + be32(x), '03' + be32(x));
console.log(lines.join('\n'));
