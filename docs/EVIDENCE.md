# Evidence and detail

## How strong is each claim

Every claim in the README carries one of these labels. A claim gets the label of the evidence actually behind it, never
a stronger one. When a claim rests on two kinds of evidence, it gets both.

- **Official vectors**: matches published test vectors byte for byte (zcash-test-vectors; for Bonsai, the
  known-answer file of the Bonsai 0.4.0 library).
- **Real chain data**: agrees with real Mainnet or Testnet transactions and blocks, recorded in `vectors/`: the txids
  that explorers report (computed by the nodes), and signatures, proofs and spends the network already accepted.
- **Head-to-head**: the same generated inputs run through our code and through a separate implementation
  (zcash_script 0.7.0 itself), and the verdicts compared one by one.
- **Own cases**: tests we wrote ourselves, including transactions we re-signed with our own keys.
- **Ran once, output not kept**: a run happened, but its output is not in this repository.
- **Read from source, not run**: you can check it by reading the code or a file, not by running a command.
- **Statement only**: how the work was done, or an outside event. No command can show it.

**Known-bad gates.** A checker that never says no proves nothing. Where we can, a receipt runs a deliberately broken
input that the tool must reject: a coin one zatoshi off, a flipped signature or proof byte, the official invalid
vectors, a block with a rule broken on purpose. Each gate is a test, so `npm test` fails if the checker ever stops
rejecting it.

**Receipts.** [receipts.tsv](receipts.tsv) has one row per README claim: the claim, its label, the exact command (run
from the repository root), the result we saw, the date and the commit. The rows dated 21 Dec 2026 were run on top of
commit 479c67f with the files of the commit that added the table (one example file and one test), on Node 26.8.2,
macOS arm64. CI runs Node 22.18.0 on Ubuntu.

## Detail

The full record behind the README: what each part implements, what it was checked against, and the deliberate-bug
(mutation) checks. Newest work is listed under each area.

As of 21 Dec 2026: 487 tests (the 486 of 19 Dec plus the known-bad gate test for the README example), strict
type-check clean.
- v5 (ZIP 225/244): parser, txid and auth digests, signature digests for shielded and all six transparent hash
  types. All 10 official vectors match.
- v6 (ZIP 229, NU6.3 Ironwood): Ironwood component, anchors moved to authorizing data, v6 personalizations.
  All 18 ironwood_v6_tx_hash vectors match (txid, auth, every per-pool digest, every sighash), and the txids of 5
  real Mainnet v6 transactions (blocks 3680005-3680009) match.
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
  All 47 invalid vectors are rejected; the 14 consensus-stage ones for exactly their stated reason, the 33 parse-stage
  ones only checked to be rejected. All 25 valid vectors pass; the 5 unregistered-
  bundle vectors parse and are rejected by consensus. Removing any one of 23 rules fails a test.
  Not checked: proofs, coin existence and kinds, lock time, block-level
  fee totals and coinbase position.
- Transparent signatures (src/transparent.ts): P2PKH inputs are run the way the script interpreter would (HASH160
  check, BIP 66 strict DER, ECDSA over secp256k1, high S allowed), with the ZIP 248 rule that every v7 hash_type is
  SIGHASH_ALL. v7 inputs are checked against our variant 0 digest when the spent coins are supplied; v5/v6 inputs
  against our ZIP 244 digest. Checked on real Mainnet: 3 P2PKH signatures from 2 v5 transactions (blocks 3680105 and
  3680107, vectors/mainnet_v5.json) verify, and txids match; one zatoshi more on a spent coin breaks them.
  verdictV7() lists what it did not check for each transaction.
- Multisig (src/transparent.ts): m-of-n OP_CHECKMULTISIG, in P2SH (BIP 16: push-only scriptSig, redeem script must
  hash to the script hash, 520-byte items) or bare, run the way zcash_script 0.7.0 runs it with Zebra's flags
  (P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly for v7; read from the crate Zebra's Cargo.lock pins): signatures
  in key order, checked from the last pair backwards with early exit; the extra element it pops is not checked
  (NULLDUMMY is policy); strict DER only on signatures the loop reaches; under v7 every signature's hash_type must be
  SIGHASH_ALL, even ones never reached; a signature with no digest for its hash_type just fails to match. Under v7
  the SIGHASH_ALL check now also comes before the DER check for P2PKH, as in zcash_script. Checked on real Mainnet
  (vectors/mainnet_p2sh.json, blocks 3679446-3679718): 97 inputs of 2-of-3 multisig in four v5 and v6 transactions
  (194 signatures) verify and their txids match; one zatoshi more on a spent coin breaks every input. An HTLC and an
  inscription-style redeem script from the same blocks are reported unchecked, with no violation. 19 deliberate bugs
  (order, early exit, dummy, signature window, hash-type rule, DER abort, script hash, push limit, key count, dispatch)
  each fail a test.
- Script interpreter (src/script.ts): every other legacy script (HTLCs, CLTV locks, inscription envelopes, any bare
  or redeem script, non-push scriptSigs) runs through a general interpreter written from the same zcash_script
  source: all enabled opcodes (stack, conditionals, numeric, hashing, CHECKSIG/CHECKMULTISIG(VERIFY),
  CHECKLOCKTIMEVERIFY with the transaction lock time and input finality; NOP1/NOP3-10 as no-ops), the disabled set
  (including CODESEPARATOR in Zcash) failing even unexecuted, OP_VERIF/VERNOTIF always failing, and the limits
  (10000-byte scripts, 520-byte items, 201 counted opcodes with CHECKMULTISIG adding its key count, 1000 stack items
  with the altstack, 4-byte numbers and 5 for CLTV, minimal encodings not required). The P2PKH and multisig paths stay
  as fast paths with specific reasons; the interpreter agrees with them on all 202 real Mainnet inputs in the three
  fixtures, and on each with one spent coin changed by one zatoshi (404 runs). Checked on real Mainnet
  (vectors/mainnet_p2sh.json): an HTLC claim (hash-lock branch, block 3679717), two inscription envelopes
  (block 3679396) and 7 inputs of 2-of-2 multisig (block 3678701) verify; a flipped preimage byte or a one-zatoshi
  change fails them. CLTV is checked end to end on a real v5 transaction with a non-final input and in v7. 41
  deliberate bugs (number sign and size, CLTV kind/boundary/finality, limits, push size, disabled and bad opcodes,
  conditionals, stack ops, arithmetic, signature rules, P2SH flow, wiring) each fail a test.
  Reported unchecked: CLTV when no lock time is supplied.
- Head-to-head with zcash_script 0.7.0 for legacy scripts (tools/legacy-diff.ts, harness
  tools/pq-diff-harness/src/bin/legacy.rs on the crate with secp256k1 0.33.1 / secp256k1-sys 0.14.1, the versions in
  Zebra 8.0.0's lock file, called as Zebra calls it: script::Raw::eval with flags P2SH | CHECKLOCKTIMEVERIFY, plus
  SigHashAllOnly for v7). Generated spends with real ECDSA signatures (every hash type, high S, padded and junk DER;
  compressed, uncompressed, hybrid, wrong-parity and invalid keys): P2PKH, pay-to-key, bare and P2SH multisig, HTLCs
  with CLTV (lock times up to 4,294,967,296), P2SH hash locks, random scripts, the interpreter's limits at their
  boundaries (201 operations, 1,000 items, 10,000-byte scripts, 520-byte pushes) and edge values (negative zero,
  disabled and reserved opcodes in unexecuted branches), each mutated at one point half the time. Every spend goes
  through our interpreter and through the full input checker with its fast paths. 200,000 spends over five seeds
  (seeds 1-5 on 21 Dec: 41,196 valid, 32,586 false, the rest over 40 distinct error kinds; the 16 Dec run's seeds
  weren't recorded): zero disagreements on either path. Of 18
  deliberate bugs in the interpreter and fast paths, the unit tests catch all 18 and the comparison 17. It found the
  one the unit tests had missed (more signatures than keys in CHECKMULTISIG is a script failure, not a false result
  that OP_NOT could turn true), now a unit test; that input is rare, so one 40,000-spend seed caught it and another
  did not. The one it never catches (the multisig fast path treating non-strict DER as false rather than an abort)
  changes only the error code: in that fixed pattern nothing can turn the false into success.
  Unreachable through the P2SH pattern: a missing redeem script (the pattern pops an item before that rule applies).
- Public keys, hybrid ones included (src/script.ts parsePubKey): read as Zebra 8.0.0 reads them. zcash_script 0.7.0
  passes any nonempty key to secp256k1 0.33.1 PublicKey::from_slice, which hands the bytes unchanged to
  libsecp256k1's ec_pubkey_parse (secp256k1-sys 0.14.1, the versions in Zebra 8.0.0's Cargo.lock). That accepts
  0x02/0x03 (33 bytes), 0x04 and hybrid 0x06/0x07 (65 bytes; 0x06 needs y even, 0x07 y odd), with x and y below p
  and the point on the curve; any other key makes OP_CHECKSIG false without aborting. vectors/libsecp_pubkey_parse.json
  holds that exact C library's answers (built from the vendored source with tools/libsecp-harness/parse.c, cases
  from tools/libsecp-harness/cases.ts): parsePubKey matches all 717 parses (83 hybrid keys accepted, 250 rejected)
  and OP_CHECKSIG matches ecdsa_verify on all 160 signature cases. Used by the interpreter and both fast paths.
  12 deliberate bugs: 11 fail a test; the 12th (letting other 65-byte prefixes through) changes nothing, because
  noble's point decoder rejects those prefixes itself. Not yet tested on a real Mainnet hybrid-key spend.
- Bonsai signatures (src/bonsai.ts, ZIP 274): verification written from spec/zip-0274.md (FORS k = 18, a = 10; a
  hypertree of heights 8, 8, 16 with WOTS+C one-time keys, 53 three-bit digits summing to 232; BLAKE2s/BLAKE2b
  truncated to 20 bytes). All 36 known-answer cases of Bonsai 0.4.0 (valargroup/bonsai tag zpq-blake2-160-v0.4.0,
  the version Zakura 1.10.x uses; vectors/bonsai_kat.json, unchanged) give the expected verdict, both key modes, and
  every valid case reproduces the recorded FORS leaves, position, FORS public key and layer roots; flipping any one
  byte of a valid signature, key or message fails it. ZIP 274 on main matches 0.4.0, not the 0.4.0-rc.1 commit it
  cites. tools/bonsai-signer.ts is a test-only regular-mode signer with its own copies of the hash primitives; it
  reproduces every regular-mode known-answer signature and public key byte for byte.
- PQ spends (src/pq.ts, ZIP 273, as zcash_script 0.7.0 src/pq.rs runs them): the input script is push-only with
  minimal pushes (1 to 1,000, at most 174,080 bytes, arguments at most 7,812 bytes); the body (last push, at most
  10,000 bytes) must hash to the coin's commitment (BLAKE2b-256, "ZcashIP273Script"); format 0 scheme 1 only. The
  body runs in the interpreter's PQ mode (src/script.ts): OP_CHECKPQSIG/VERIFY/ADD (0xba-0xbc) with Bonsai over the
  input's ZIP 248 digest and the context "ZcashT"; legacy signature checks, RIPEMD160/SHA1/HASH160 and the copy
  opcodes other than DUP/IFDUP invalid anywhere; MINIMALDATA for executed pushes and every number; IF/NOTIF take only
  empty or 0x01; DUP/IFDUP/SHA256/HASH256/VERIFY/EQUAL(VERIFY)/SWAP/ROT/2SWAP/2ROT/ROLL refuse items over 520 bytes;
  check budget min(floor(L / 7,812), 20), charged before the sizes are read, an empty signature free but its key must
  be 40 bytes, a failing non-empty signature invalidates the spend; exactly one true item at the end. Checked: the
  ZIP 273 worked example (body, commitment 17dd8d3d..., 7,858-byte input, 2-of-3 at 15,761 bytes); a v7 transaction
  with a PQ input signed by the test signer verifies through the transaction checker and verdictV7, and fails for a
  one-zatoshi coin change, another key or another committed body. Fixed 16 Dec: verdictV7 ran transparent signature
  checks only when a transaction had legacy inputs, so a PQ-only transaction's PQ signatures were skipped there (the
  signature checker itself was right; the Testnet and differential results used it directly). A regression test
  now covers it. Differential: tools/pq-diff.ts runs generated
  spends (templates of single-key, k-of-n, hash-lock, CLTV, alternate-stack and reordering bodies, mutated at one
  point, plus random ones) through ours and through zcash_script 0.7.0 itself (a cargo harness on the crate, with the
  stand-in scheme of its own tests): 100,000 spends over five seeds (20,778 valid, 2,760 false, the rest every
  PQ error kind it defines), zero disagreements. 30 deliberate bugs: 29 fail a test; the 30th (dropping the 1 MiB
  stack-bytes limit) cannot be reached, since arguments total at most 174,080 bytes and every other item is at most
  520 bytes in at most 1,000 items. Checked on real public Testnet (vectors/testnet_pq.json: 8 transactions from
  blocks 4,749,879-4,750,462 that spend Bonsai coins, made by wallets we do not control, with the 6 earlier
  transactions whose outputs they spend, fetched read-only from the Testnet explorer api.testnet.zecblock.com): all 28
  PQ inputs verify (27 single-key spends and one 15,761-byte spend with two signatures, the ZIP's 2-of-3 size), with
  their shielded signatures and no violations; every transaction hashes to its txid; a spent PQ coin one zatoshi
  different fails all three inputs of its transaction, and a flipped signature byte fails that input. A PQ input's
  signature-operation count is checked at block level (src/sigops.ts, below). Checked on real Mainnet after NU8 activated at 3,685,000 on
  17 Dec 2026 (vectors/mainnet_nu8.json: 18 v7 transactions from blocks 3,685,000-3,685,028, the first 8 that spend
  Bonsai coins and 10 others, with the 2 earlier transactions they spend, fetched read-only from api.zecblock.com):
  every txid matches; all 10 PQ inputs and the one legacy input verify; every verdict is accepted with no violations,
  leaving only proofs and the UTXO set unchecked; a spent PQ coin one zatoshi different fails both PQ inputs of its
  transaction.
- Sapling signatures (src/sapling.ts): RedJubjub on noble's Jubjub, with our own value-commitment generators
  (FindGroupHash "Zcash_cv" v/r) and spend generator ("Zcash_G_"). Binding signature: bvk = sum cv(spends) -
  sum cv(outputs) - [balance] V; the v7 balance is the Sapling value pool delta. Spend authorization: by rk.
  Validation is cofactored and rejects S >= r. Checked on real Mainnet (vectors/mainnet_v5.json, 9 transactions,
  blocks 3678842-3680107): 7 binding signatures and 21 spend authorization signatures verify, plus 86 transparent
  signatures; a one-zatoshi balance change breaks the binding signature. v7: a Sapling vector re-signed with our own
  commitments and keys verifies through the consensus layer; a wrong balance or key is rejected.
  Signatures run when the spent coins are supplied (empty lists when there are no transparent inputs), because the
  official v7 vectors carry random signatures.
- Orchard and Ironwood signatures (src/orchard.ts; ZIP 229: Ironwood reuses Orchard authorization unchanged):
  RedPallas on noble's Pallas, with our own GroupHash^P (expand_message_xmd with BLAKE2b-512, simplified SWU onto
  iso-Pallas, the 3-isogeny) and our own Pallas point encoding (canonical x, all zeros = identity). The derived
  generators G ("z.cash:Orchard", "G"), V and R ("z.cash:Orchard-cv", "v"/"r") equal the coordinates hard-coded in
  the zcash/orchard crate. Binding: bvk = sum cv_net - [balance] V, base R; spend authorization by rk, base G;
  rejects S >= q and non-canonical points. Checked on real Mainnet (vectors/mainnet_orchard.json, 12 transactions:
  7 v5 Orchard from blocks 3300002-3300004 and 5 v6 Ironwood from blocks 3680005-3680009, 5 of them with
  transparent inputs and one also with Sapling): 7 Orchard and 5 Ironwood binding signatures and 16 Orchard and 14
  Ironwood spend authorization signatures verify, along with their transparent and Sapling signatures; a one-zatoshi
  balance or spent-coin change, another message, S + q or swapped action signatures break them. v7: the Orchard
  and Ironwood vectors re-signed with our own commitments and keys pass the consensus layer; a wrong balance or a
  wrong key for one action is rejected with exactly that rule. 18 deliberate bugs in this code and its wiring
  (sign choices, isogeny constant, Z, encoding checks, hash personalization, balance sign, bundle type, indices)
  each fail at least one test.
- Mutation checks: restoring the rc.0 v7 personalization (ZTxAuthTransHash) fails 16 tests; committing the v6
  anchor in the effecting digests fails 24.
- Not covered: the Zakura frozen vectors (built under an earlier draft without the PQ transparent lists; the current
  parser rejects them, which a test pins), v4 and older, consensus checks for v5/v6.
- Next: run on real Mainnet v7 transactions after NU8 activates (17 Dec), PQ spends included, and compare txids with
  Zebra.

## Whole blocks (src/block.ts, src/equihash.ts, tools/check-block.ts)

- Header (protocol spec §7.6): 1,487 bytes; block hash = SHA-256d of the header. Equihash n = 200, k = 9 (§7.6.1):
  512 indices of 21 bits, BLAKE2b personalised "ZcashPoW" || n || k over the first 140 header bytes, a 20-bit
  collision at each of the 9 levels, the smaller index on the left, distinct indices, all 200 bits zero at the root.
  Target (§7.7.4): compact bits as in Bitcoin, at most the Mainnet limit 0x0007ff…ff, SHA-256d read little-endian.
- Roots: the merkle root of txids (Bitcoin style, odd levels repeat their last node); hashAuthDataRoot (ZIP 244: height
  ceil(log2 n), zero-padded, "ZcashAuthDatHash"), with v7 leaves as ZIP 248 defines them. hashBlockCommitments itself
  needs the ZIP 221 chain history root, which no explorer we use publishes, so it is listed as unchecked.
- Block rules: size at most 2,000,000 bytes; the coinbase first and only first; the coinbase height (BIP 34 push for
  v5/v6, the coinbase bundle's blockHeight for v7) and a v5/v6 coinbase's nExpiryHeight equal the block height; no
  duplicate txid, spent outpoint or nullifier (per pool) inside the block; every transaction carries the branch ID of
  its height (Mainnet: NU6.3 0x37a5165b from 3,428,143, NU7 0x77190ad9 from 3,543,405, NU8 0x42e13092 from 3,685,000);
  each v7 transaction's own consensus rules.
- Checked on real Mainnet blocks 3,682,000, 3,682,568 and 3,682,581 (vectors/mainnet_blocks.json, 23 transactions):
  raw blocks from Blockchair; block hash, previous hash, bits, merkle root and every txid equal to a second explorer
  (Zecblock); Equihash and target valid. Live runs of tools/check-block.ts on blocks 3,682,610–3,682,620 agreed with
  both explorers.
- A changed output value breaks the merkle root; a changed coinbase script keeps the txids (scripts are authorizing
  data) and moves only the auth data root; a swapped coinbase, a wrong height, a broken solution bit, a changed nonce
  or time, swapped solution halves and a harder target are each caught. Removing any one Equihash rule (collision,
  order, distinct indices, zero root) or the merkle odd-node rule or the auth tree's zero padding fails a test.
- Not checked: the difficulty adjustment and the chain history root (they need earlier blocks), fees and the miner's
  reward and funding streams (they need the spent coins), Orchard and Ironwood proofs. The signature-operation count is
  checked (src/sigops.ts); a P2SH input's share is exact only with the spent coins, otherwise the total is a lower bound.

## Sapling proofs (src/groth16.ts)

- Groth16 over BLS12-381 (protocol spec §5.4.10.1): e(A, B) = e(alpha, beta) · e(Σ x_i·IC_i, gamma) · e(C, delta),
  as one batched pairing equal to 1. Proof: 192 bytes, A and C compressed G1, B compressed G2, each checked to be on
  the curve and in the subgroup. Public inputs must be below r.
- Spend inputs (§4.17.2): rk.u, rk.v, cv.u, cv.v, the anchor, and the nullifier's 256 bits (least significant bit of
  each byte first) packed into two field elements of 254 bits. Output inputs (§4.17.3): cv.u, cv.v, epk.u, epk.v, cmu.
- Verifying keys (vectors/sapling_vk.json): the first 1,636 and 1,444 bytes of sapling-spend.params (47,958,396
  bytes) and sapling-output.params (3,592,860 bytes) from download.z.cash, read by HTTP range request; every point
  validated; 8 and 6 IC points, matching 7 and 5 public inputs.
- Checked: all 35 proofs of the 9 Mainnet transactions in vectors/mainnet_v5.json (21 spends, 14 outputs) verify; so
  do the 7 in block 3,679,804 through checkBlock and tools/check-block.ts. Another transaction's nullifier, rk, cv or
  anchor, another output's cmu, epk or cv, a changed proof byte, or a spend proof used for an output all fail.
- Mutation checks: swapping rk and cv in the inputs, reading the nullifier's bits most significant first, or dropping
  the sign of C in the pairing each fail at least two tests.
- Not yet: Orchard and Ironwood proofs (Halo2). Their circuit is defined in code (the orchard crate), not gate by gate
  in the specification, so an independent verifier is a much larger piece of work.

Run: `npm test` and `npm run typecheck` (Node >= 22.18 runs the .ts files directly; runtime dependencies
@noble/hashes 1.8.0 for BLAKE2b and @noble/curves 1.9.7 for secp256k1, Jubjub and Pallas arithmetic; TypeScript only
for the type-check).

Sources (fetched 15 Dec 2026):
- spec/zip-0244.rst, spec/zip-0225.rst, spec/zip-0248.rst, spec/zip-0230.rst, spec/zip-0229.md, spec/zip-0273.md from zcash/zips @ 20c811e6a683d5e637c354e82f4de51a7e3cfb1d
- vectors/zip_0244.json, zip_0248*.json, ironwood_v6_tx_hash.json from zcash/zcash-test-vectors @ 6a879331667069e13b206aef42d8713fc9011ecf
- iso-Pallas constants from zcash/pasta_curves main src/curves.rs; vectors/orchard_generators.json from zcash/orchard
  main src/constants/fixed_bases/ (fetched 16 Dec 2026)
- vectors/mainnet_v5.json, vectors/mainnet_orchard.json: Zcash Mainnet read via api.blockchair.com (15-16 Dec 2026)

## Signature operations (src/sigops.ts)

- What: each block's signature operations against the 20,000 limit, as Zebra 8.0.0 sums them: zcashd's
  GetLegacySigOpCount over every legacy input and output script (CHECKMULTISIG counts 20), GetP2SHSigOpCount over each
  input spending a P2SH coin (accurate: the key count after OP_1..OP_16), and ZIP 273's count for each PQ input (the PQ
  checking opcodes in its body, executed or not, capped by its check budget). The legacy count never reads a PQ input
  script; PQ outputs add nothing.
- Own cases: test/sigops.test.ts, 18 tests (each counting rule at its edge: truncated pushes, pushes over 520 bytes,
  disabled opcodes, OP_16 vs a pushed key count, the budget cap of 20, opcodes inside pushes; the first Mainnet NU8
  transactions; a block over the limit).
- Head-to-head (harness not in this repository): post-quantum spends at and past every limit, and legacy inputs inside
  v7 (P2SH multisig with OP_15, 0x01 0x0f and 0x02 0x0f 0x00 as the key count), built and signed with Zebra's own test
  helpers in a local Zebra 8.0.0-rc.1 checkout and counted by Zebra's own Sigops and p2sh_sigops: the same counts on
  every spend Zebra accepts (65 cases). On two kinds of spend Zebra rejects anyway, the counts differ (a PQ body that
  does not match its coin, and a P2SH redeem push over 520 bytes): no block can be affected.
- Real chain data: all 18,901 Mainnet blocks from NU8 activation (3,685,000) to 3,703,900, fetched read-only from
  api.zecblock.com on 22 Dec 2026: the busiest block has at most 2,933 signature operations even if every input that
  could be P2SH were.

## Encoding validity (src/encoding.ts)

- What: the checks Zebra 8.0.0 makes while parsing (zcash_primitives 0.32.0, orchard 0.17.0, zcash_protocol 0.12.0): a
  consensus branch ID zcash_protocol knows; v5/v6 output values and a v7 coinbase blockSubsidy within 0..=MAX_MONEY;
  Orchard/Ironwood cv a valid Pallas point (identity allowed), rk and epk valid and not the identity, nullifier, cmx and
  anchor canonical base-field elements; Sapling cv a valid Jubjub point not of small order, rk a valid point, cmu and
  anchor canonical scalars. Run inside verdictV7 and checkBlock.
- Own cases: test/encoding.test.ts, 13 tests (each rule at its boundary, for v5 Orchard, v6 and v7 Ironwood and v5
  Sapling; every real Mainnet vector clean; vectors/mainnet_nu8_coinbase.json, the coinbase of block 3,685,000).
- Head-to-head (harness not in this repository): 32,964 mutated transactions (bit flips, byte sets, inserts, deletes,
  truncation, duplication, non-minimal compactSize) from Zebra's 34 NU8 seed transactions and 770 real Mainnet ones,
  parsed by zebra-chain and checked here: before this module, 113 were accepted here and rejected by Zebra; after it,
  the same accept/reject on every one, and the same txid, auth digest and length wherever both accept.

## Bonsai key health (src/bonsai-health.ts, tools/bonsai-health.ts)

- What: the two ZIP 274 "Signing" rules verifiers skip, checked from public data. (1) Every layer's counter is the
  smallest qualifying one (spec/zip-0274.md: "A signer MUST use the smallest qualifying counter"; "Verifiers do not
  check this rule"). (2) A one-time key at a hypertree position (layer, tree, leaf) signs one fixed value, so every
  valid signature by a key that reaches that position carries the same 1,064 one-time bytes there; two versions mean
  that one-time key signed twice. Also reported: regular positions (J & 0xFE008080 = 0) and the 2^21 / 2^28 budgets.
- Official vectors: Bonsai 0.4.0's `second-counter-in-layer-0` (its comment: "together with 32-byte-message it
  deliberately releases a second digit set from one one-time key") is the only valid vector not at the smallest
  counter, flagged at layer 0 only; with `32-byte-message` it is flagged as signed twice at layer 0. Every other valid
  vector is clean.
- Own cases: test/bonsai-health.test.ts, 12 tests. The test-only signer (tools/bonsai-signer.ts, which reproduces
  Bonsai 0.4.0's regular signatures byte for byte) gained a fault option that skips qualifying counters: its
  signatures verify, and are flagged; the same message signed by a clean and a faulty build is flagged as signed twice
  at layer 0 only; an honest key signing the same message twice is not flagged.
- Real chain data: all 10 Bonsai signatures of the first 8 Mainnet PQ spends and all 29 of the Testnet fixture (28
  inputs; b409d43e… has one input whose script checks two keys), 13 keys in all, the largest with 19 signatures at
  57 positions: none flagged.
- Real chain data, the NU8 replay (data not in this repository): all 286 Bonsai signatures of the 166 Mainnet
  transactions that spent PQ coins from NU8 activation (3,685,000) to 3,703,900, the same 18,901 blocks fetched
  read-only from api.zecblock.com on 22 Dec 2026, with the 281 earlier transactions they spend (none missing). They
  come from 75 keys, the busiest with 91 signatures: none invalid, none off the smallest counter, no one-time key
  signed twice. Mean counter 4,197; the ZIP expects one counter in 4,141 to qualify. Run on 23 Dec with
  tools/bonsai-health.ts's signaturesFromFixture and src/bonsai-health.ts at b4c8e48.
- Deliberate breaks (run once, 23 Dec): 12 mutations, 10 caught. Two survive, with reasons. Comparing only the
  4-byte counter instead of all 1,064 one-time bytes: equivalent for valid signatures, since at a fixed position the
  signed value is fixed, the counter fixes the digits and the key fixes the chain values. Leaving the layer out of
  the position key: differs only when two layers' (tree, leaf) coincide, which needs a specific position J not
  practical to construct here; kept by reading.
- Source for the idea: anthropics/crypto-notes note 000012 (stateless hash signer, "Two builds on one seed"), MIT or CC0.

