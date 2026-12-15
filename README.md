# zcash-digest-oracle (local, not published)

An independent TypeScript implementation of Zcash transaction digests, written from the ZIP text rather than
ported from librustzcash or the Python test-vector generators. Every intermediate node of the digest tree is
recorded, so when two implementations disagree the first differing node is visible.

Status (15 Dec 2026), 183 tests, strict type-check clean:
- v5 (ZIP 225/244): parser, txid and auth digests, signature digests for shielded and all six transparent hash
  types. All 10 official vectors match.
- v6 (ZIP 229, NU6.3 Ironwood): Ironwood component, anchors moved to authorizing data, v6 personalizations.
  All 18 ironwood_v6_tx_hash vectors match (txid, auth, every per-pool digest, every sighash).
- v7 (ZIP 248, NU8, plus ZIP 273 PQ fields): envelope parser with every Parsing Rule, bundle decoders for
  transparent (legacy + PQ), coinbase, Sapling, Orchard and Ironwood; unregistered bundles parse opaquely and take a
  supplied digest. txid and auth digests with every node; variant 0 signature digests for legacy, PQ, Sapling,
  Orchard and Ironwood signers. All 20 zip_0248_tx and 5 zip_0248_pq vectors match; all parse- and bundle-parse-stage
  invalid vectors are rejected; every personalization in zip_0248.json is one this code uses.
- Mutation checks: restoring the rc.0 v7 personalization (ZTxAuthTransHash) fails 15 tests; committing the v6
  anchor in the effecting digests fails 24.
- Not covered: the Zakura frozen vectors (built under an earlier draft without the PQ transparent lists; the current
  parser rejects them, which a test pins), the consensus-stage invalid vectors (need a consensus layer), v4 and older.
- Next: run on real Mainnet v7 transactions after NU8 activates (17 Dec) and compare txids with Zebra.

Run: `npm test` and `npm run typecheck` (Node >= 22.18 runs the .ts files directly; one runtime dependency,
@noble/hashes 1.8.0 for BLAKE2b; TypeScript only for the type-check).

Sources (fetched 15 Dec 2026):
- spec/zip-0244.rst, spec/zip-0225.rst, spec/zip-0248.rst, spec/zip-0230.rst, spec/zip-0229.md, spec/zip-0273.md from zcash/zips @ 20c811e6a683d5e637c354e82f4de51a7e3cfb1d
- vectors/zip_0244.json, zip_0248*.json, ironwood_v6_tx_hash.json from zcash/zcash-test-vectors @ 6a879331667069e13b206aef42d8713fc9011ecf
