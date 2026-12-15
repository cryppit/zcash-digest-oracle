# zcash-digest-oracle (local, not published)

An independent TypeScript implementation of Zcash transaction digests, written from the ZIP text rather than
ported from librustzcash or the Python test-vector generators. Every intermediate node of the digest tree is
recorded, so when two implementations disagree the first differing node is visible.

Status (15 Dec 2026), 302 tests, strict type-check clean:
- v5 (ZIP 225/244): parser, txid and auth digests, signature digests for shielded and all six transparent hash
  types. All 10 official vectors match.
- v6 (ZIP 229, NU6.3 Ironwood): Ironwood component, anchors moved to authorizing data, v6 personalizations.
  All 18 ironwood_v6_tx_hash vectors match (txid, auth, every per-pool digest, every sighash).
- v7 (ZIP 248, NU8, plus ZIP 273 PQ fields): envelope parser with every Parsing Rule, bundle decoders for
  transparent (legacy + PQ), coinbase, Sapling, Orchard and Ironwood; unregistered bundles parse opaquely and take a
  supplied digest. txid and auth digests with every node; variant 0 signature digests for legacy, PQ, Sapling,
  Orchard and Ironwood signers. All 20 zip_0248_tx and 5 zip_0248_pq vectors match; all parse- and bundle-parse-stage
  invalid vectors are rejected; every personalization in zip_0248.json is one this code uses.
- v7 consensus layer (src/consensus.ts): registry and bundle availability, map columns, delta/effect/auth
  presence, sighash variants, coinbase limits (no transparent or Sapling spends, no Orchard actions, enableSpends 0,
  assigned lockboxes), Orchard cross-address and nonnegative balance, balance ranges, fee signs, deltas sum to zero,
  input- and output-side conditions, action/spend count limits, Orchard-protocol flags, PQ output scheme and value
  ranges, the expiry bound (non-coinbase <= 499999999) and coinbase expiry = blockHeight. Chain-context rules run
  when the values are supplied: block height, expired transactions, block subsidy, lockbox deposits, coinbase delta
  (with the NSM fee contribution) and the transparent delta (with the spent coins).
  verdictV7() returns the stage a transaction fails at (parse / consensus / accepted), the reasons, and the txid.
  All 47 invalid vectors are rejected for exactly their stated reason; all 25 valid vectors pass; the 5 unregistered-
  bundle vectors parse and are rejected by consensus. Removing any one of 23 rules fails a test.
  Not checked: proofs, Orchard/Ironwood and PQ signatures, scripts other than P2PKH, coin existence and
  kinds, lock time, block-level fee totals and coinbase position.
- Transparent signatures (src/transparent.ts): P2PKH inputs are run the way the script interpreter would (HASH160
  check, BIP 66 strict DER, ECDSA over secp256k1, high S allowed), with the ZIP 248 rule that every v7 hash_type is
  SIGHASH_ALL. v7 inputs are checked against our variant 0 digest when the spent coins are supplied; v5/v6 inputs
  against our ZIP 244 digest. Checked on real Mainnet: 3 P2PKH signatures from 2 v5 transactions (blocks 3680105 and
  3680107, vectors/mainnet_v5.json) verify, and txids match; one zatoshi more on a spent coin breaks them.
  Other scripts (P2SH, multisig, bare, non-push scriptSigs) and PQ inputs are reported as unchecked, never as valid.
  verdictV7() now lists what it did not check for each transaction.
- Sapling signatures (src/sapling.ts): RedJubjub on noble's Jubjub, with our own value-commitment generators
  (FindGroupHash "Zcash_cv" v/r) and spend generator ("Zcash_G_"). Binding signature: bvk = sum cv(spends) -
  sum cv(outputs) - [balance] V; the v7 balance is the Sapling value pool delta. Spend authorization: by rk.
  Validation is cofactored and rejects S >= r. Checked on real Mainnet (vectors/mainnet_v5.json, 9 transactions,
  blocks 3678842-3680107): 7 binding signatures and 21 spend authorization signatures verify, plus 86 transparent
  signatures; a one-zatoshi balance change breaks the binding signature. v7: a Sapling vector re-signed with our own
  commitments and keys verifies through the consensus layer; a wrong balance or key is rejected.
  Signatures run when the spent coins are supplied (empty lists when there are no transparent inputs), because the
  official v7 vectors carry random signatures.
- Mutation checks: restoring the rc.0 v7 personalization (ZTxAuthTransHash) fails 15 tests; committing the v6
  anchor in the effecting digests fails 24.
- Not covered: the Zakura frozen vectors (built under an earlier draft without the PQ transparent lists; the current
  parser rejects them, which a test pins), v4 and older, consensus checks for v5/v6.
- Next: run on real Mainnet v7 transactions after NU8 activates (17 Dec) and compare txids with Zebra.

Run: `npm test` and `npm run typecheck` (Node >= 22.18 runs the .ts files directly; one runtime dependency,
@noble/hashes 1.8.0 for BLAKE2b; TypeScript only for the type-check).

Sources (fetched 15 Dec 2026):
- spec/zip-0244.rst, spec/zip-0225.rst, spec/zip-0248.rst, spec/zip-0230.rst, spec/zip-0229.md, spec/zip-0273.md from zcash/zips @ 20c811e6a683d5e637c354e82f4de51a7e3cfb1d
- vectors/zip_0244.json, zip_0248*.json, ironwood_v6_tx_hash.json from zcash/zcash-test-vectors @ 6a879331667069e13b206aef42d8713fc9011ecf
