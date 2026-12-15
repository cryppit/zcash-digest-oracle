# zcash-digest-oracle (local, not published)

An independent TypeScript implementation of Zcash transaction digests, written from the ZIP text rather than
ported from librustzcash or the Python test-vector generators. Every intermediate node of the digest tree is
recorded, so when two implementations disagree the first differing node is visible.

Status (15 Dec 2026):
- v5 parser (ZIP 225), strict: canonical compactSize, no trailing bytes, optional consensus Orchard proof size.
- ZIP 244 txid and authorizing-data digests with all intermediate nodes: all 10 official vectors match.
- ZIP 244 signature digests: shielded, and all six transparent hash types; all official vectors match, undefined
  hash types and SIGHASH_SINGLE without a corresponding output are rejected.
- Next: v6/v7 parsing and ZIP 248, then real Mainnet v7 transactions after NU8 (17 Dec).

Run: `npm test` (Node >= 22.18 runs the .ts files directly; one dependency, @noble/hashes 1.8.0 for BLAKE2b).

Sources (fetched 15 Dec 2026):
- spec/zip-0244.rst, spec/zip-0225.rst, spec/zip-0248.rst, spec/zip-0230.rst from zcash/zips @ 20c811e6a683d5e637c354e82f4de51a7e3cfb1d
- vectors/zip_0244.json, zip_0248*.json, ironwood_v6_tx_hash.json from zcash/zcash-test-vectors @ 6a879331667069e13b206aef42d8713fc9011ecf
