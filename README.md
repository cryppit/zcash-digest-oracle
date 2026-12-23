# zcash-digest-oracle

An independent implementation of Zcash transaction checking, in TypeScript, written from the ZIP specifications
rather than ported from librustzcash, zcash_script or the Python test-vector generators.

Give it a raw transaction and it tells you:

- the **transaction ID** and **authorizing digest** (v5, v6 and v7), with every intermediate hash, so that when two
  implementations disagree you can see the first hash that differs;
- for v7 (NU8), whether the transaction **follows the consensus rules**, and if not, which rule it breaks;
- with the coins it spends, whether **every signature is valid**: legacy transparent scripts, Sapling, Orchard,
  Ironwood, and post-quantum (ZIP 273) spends signed with Bonsai (ZIP 274);
- the **Sapling zero-knowledge proofs** (Groth16), spends and outputs;
- for a whole block: the block hash, the Equihash proof of work and its target, the merkle root of the txids, the auth
  data root, the coinbase's place and height, the branch ID every transaction must carry at that height, and no
  outpoint or nullifier spent twice.

It is read-only: it holds no keys, signs nothing and sends nothing. It is not a node and has not been audited.

**How strong is each claim?** Every claim below carries an evidence label (official vectors, real chain data,
head-to-head, own cases, ran once, read from source, statement only), explained in
[docs/EVIDENCE.md](docs/EVIDENCE.md#how-strong-is-each-claim). [docs/receipts.tsv](docs/receipts.tsv) gives, for each
claim, the exact command that reproduces it and what it printed when we last ran it.

## Why it exists

To catch the bugs that every node shares. Zebra takes its transaction digests from librustzcash and runs scripts
through zcash_script, and the official test vectors come from one Python generator. When every check runs on the
same code, a mistake in that code passes every check. The Zebra 8.0.0-rc.0 Testnet split came from exactly such a
digest disagreement. A second implementation, written separately from the specification, sees it.

## Quick start

Needs Node.js 22.18 or later, which runs the TypeScript files directly.

```sh
git clone https://github.com/cryppit/zcash-digest-oracle
cd zcash-digest-oracle
npm install
npm test
```

## Check a transaction

`tools/describe.ts` takes a raw transaction as hex, or a file holding it. The repository includes a real
public-Testnet transaction that spends a post-quantum (Bonsai) coin:

```sh
node tools/describe.ts examples/testnet-bonsai-spend.hex
```

```json
{
  "version": 7,
  "txid": "b409d43ec145f1be5a454ed4f69b96f992902f8eeb7cd582b80f5a31ee3859bf",
  "authDigest": "192aa15d9590b7d7c4ec4a5ade11e76dfd6c85243e4f4ed0686248c09e33398e",
  "verdict": {
    "stage": "accepted",
    "accepted": true,
    "violations": [],
    "unchecked": [
      "PQ input signatures (1)",
      "that the spent coins exist and are unspent"
    ]
  }
}
```

(Output shortened.) `txid` is in the order explorers show. `unchecked` always says what the verdict could not check.
Here the signature is not checked yet, because a signature commits to the coins being spent, and we have not
supplied them.

### Check the signatures too

Supply the spent coins as JSON:

```sh
node tools/describe.ts examples/testnet-bonsai-spend.hex --spent examples/testnet-bonsai-spend.spent.json
```

The `PQ input signatures` line disappears from `unchecked`: the Bonsai signature was checked and is valid. Change
the coin's value in the JSON by one zatoshi (`examples/testnet-bonsai-spend.bad-value.spent.json`, a known-bad gate:
a test fails if it is ever accepted) and the verdict becomes:

```json
"violations": [
  { "rule": "transparent-delta", "detail": "transparent delta 20000 != inputs 100000001 - outputs 99980000" },
  { "rule": "pq-spend-failed", "detail": "PQ input 0: pq-null-fail" }
]
```

### Check a whole block

`tools/check-block.ts` reads a Mainnet block by height from one explorer (Blockchair, raw block), compares its hash,
merkle root and txids with a second explorer (Zecblock), and checks the block and every v7 transaction in it:

```sh
node tools/check-block.ts 3682620              # one block
node tools/check-block.ts 3685000 --count 20   # the first NU8 blocks
node tools/check-block.ts block.hex --height H # a raw block from a file, no network
```

Each block prints one JSON line. The exit status is 1 if any block breaks a rule or the explorers disagree. Blockchair
runs behind the tip; for a block it does not have yet, the tool reads each raw transaction from Zecblock instead and
lists the header checks as unchecked.

### Check Bonsai key health

ZIP 274 tells a Bonsai signer to use the smallest qualifying counter at every layer, but verifiers do not check it, so
a signature that breaks the rule is still valid. Two signer builds that pick different counters make one one-time key
sign two different values, which cheapens forgery for that key. `tools/bonsai-health.ts` recomputes both rules from
public data for every Bonsai signature in a file of transactions and the coins they spend:

```sh
node tools/bonsai-health.ts vectors/mainnet_nu8.json vectors/testnet_pq.json
```

It prints each key's signature count and positions, and exits 1 if any key is flagged. If a real wallet's key is
ever flagged, report it to that wallet privately first: it is a security finding, not a board entry.

### Getting the spent coins

`--spent-for` builds that JSON from the raw transactions whose outputs are being spent (any block explorer that
serves raw transactions will do):

```sh
node tools/describe.ts --spent-for <tx hex or file> --prevout <raw tx hex or file> [--prevout ...]
```

The format, with values in zatoshi as decimal strings:

```json
{
  "legacy": [{ "value": "150000", "scriptPubKey": "76a914...88ac" }],
  "pq": [{ "value": "100000000", "format": 0, "scheme": 1, "commitment": "64f14a98..." }]
}
```

List coins in the transaction's input order: legacy inputs in `legacy`, post-quantum inputs in `pq`.

## Use it as a library

```ts
import { readFileSync } from 'node:fs';
import { fromHex } from './src/bytes.ts';
import { parseV7, txidV7 } from './src/v7.ts';
import { verdictV7 } from './src/consensus.ts';

const raw = fromHex(readFileSync('examples/testnet-bonsai-spend.hex', 'utf8').trim());

// Every intermediate hash of the txid, by name.
const { nodes } = txidV7(parseV7(raw));
console.log(nodes.header_digest, nodes.prevouts_digest /* ... */);

// The consensus verdict; pass { spent } (bigint values, Uint8Array scripts) to check signatures.
const verdict = verdictV7(raw);
console.log(verdict.stage, verdict.violations, verdict.unchecked);
```

| Module | What it does |
|---|---|
| `src/v7.ts` | v7 parser; `txidV7`, `authV7`, `sighashV7` (ZIP 248) |
| `src/tx.ts`, `src/zip244.ts` | v5 and v6 parser; txid, auth and signature digests (ZIP 225, 244, 229) |
| `src/consensus.ts` | `verdictV7` and `checkConsensusV7`: the v7 consensus rules |
| `src/script.ts` | The transparent script interpreter, as zcash_script 0.7.0 runs it, with the post-quantum rules |
| `src/transparent.ts` | Checks each transparent input against the coin it spends |
| `src/pq.ts`, `src/bonsai.ts` | Post-quantum spends (ZIP 273) and Bonsai signature verification (ZIP 274) |
| `src/bonsai-health.ts` | Bonsai key health: the two ZIP 274 signer rules verifiers skip (smallest counter; one-time keys never sign twice) |
| `src/groth16.ts` | Sapling zk-SNARK proofs: Groth16 over BLS12-381 with the Spend and Output public inputs |
| `src/block.ts`, `src/equihash.ts` | Whole blocks: header, Equihash and target, merkle and auth data roots, coinbase, branch IDs, double spends |
| `src/sapling.ts`, `src/orchard.ts` | Sapling, Orchard and Ironwood binding and spend authorization signatures |
| `src/encoding.ts` | Encoding validity Zebra checks while parsing: known branch ID, money ranges, canonical curve points and field elements |
| `src/sigops.ts` | Signature operations against the 20,000-per-block limit: legacy, P2SH and ZIP 273 post-quantum counts |

## What it checks, and against what

| Area | Checked against | Evidence |
|---|---|---|
| v5, v6 and v7 digests | Every official vector (`zip_0244`, `ironwood_v6_tx_hash`, `zip_0248_tx`, `zip_0248_pq`); real Mainnet v5, v6 and v7 (NU8) and Testnet v7 transaction IDs | Official vectors; real chain data |
| v7 consensus rules | All 47 official invalid vectors are rejected (the 14 consensus-stage ones for their stated reason); all valid ones pass | Official vectors (the exact reason is checked for the 14 consensus-stage vectors; the 33 parse-stage ones are checked only to be rejected) |
| Legacy transparent scripts | 200,000 generated spends run through zcash_script 0.7.0 itself, with real ECDSA: zero disagreements. Real Mainnet P2PKH, multisig, HTLC and inscription spends | Head-to-head; real chain data |
| Post-quantum spends (ZIP 273) | 100,000 generated spends run through zcash_script 0.7.0: zero disagreements. All 28 Bonsai inputs of 8 real public-Testnet transactions, and all 10 Bonsai inputs of the first 8 Mainnet transactions to spend Bonsai coins after NU8 activated | Head-to-head (generated spends); real chain data (the Testnet and Mainnet inputs, checked by our code) |
| Bonsai signatures (ZIP 274) | All 36 known-answer cases of Bonsai 0.4.0, with their intermediate values | Official vectors (the library's own file) |
| Bonsai signer rules verifiers skip (`src/bonsai-health.ts`) | Bonsai 0.4.0's own pair of vectors that breaks the smallest-counter rule is flagged, at the bottom layer only; a test signer that skips a counter, and two signer builds on one seed, are flagged; all 286 Mainnet Bonsai signatures from NU8 activation to block 3,703,900 (75 keys, from the NU8 replay) and all 29 in the Testnet fixture are clean | Official vectors; own cases; real chain data |
| Sapling, Orchard, Ironwood signatures | Real Mainnet transactions | Real chain data |
| Sapling proofs | All 35 Sapling proofs (21 spends, 14 outputs) of 9 real Mainnet transactions, with the keys from the official parameter files; any other public input, a changed proof byte or a spend proof used as an output proof fails | Real chain data |
| Encoding validity (`src/encoding.ts`) | Each rule at its boundary in `test/encoding.test.ts`, every real Mainnet vector clean. Head-to-head with zebra-chain's parser (Zebra 8.0.0-rc.1, harness not in this repository) on 32,964 mutated transactions from Zebra's NU8 seeds and 770 real Mainnet ones: the same accept/reject on every one, and the same txid, auth digest and length wherever both accept | Own cases; head-to-head |
| Block signature-operation count (`src/sigops.ts`) | Each counting rule in `test/sigops.test.ts`, as zcash_script 0.7.0 and Zebra 8.0.0 count; post-quantum and legacy-in-v7 boundary cases built and signed with Zebra's own test helpers, compared with Zebra's own counts (harness not in this repository): the same counts on every valid spend | Own cases; head-to-head |
| Whole blocks | Real Mainnet blocks: block hashes, merkle roots and every txid agree with a second explorer; Equihash and target valid; each rule broken on purpose is caught | Real chain data (blocks recorded in `vectors/`) |

Each area was also tested by deliberately breaking the code and confirming a test fails (ran once, output not kept).
Details, numbers and sources: [docs/EVIDENCE.md](docs/EVIDENCE.md).

**Not checked:** Orchard and Ironwood zero-knowledge proofs (Halo2); whether the spent coins exist and are unspent; rules that need earlier blocks
(the difficulty adjustment, the chain history root inside `hashBlockCommitments`); fee totals and the miner's reward
(they need the spent coins); a timelock script when no lock time is supplied. The signature-operation count of a P2SH input is
exact only when the spent coins are supplied; without them the block total is a lower bound and says so.

## Reproduce the head-to-head with zcash_script

`tools/pq-diff-harness` is a small Rust program on zcash_script 0.7.0, the version Zebra 8.0.0 uses, called the
way Zebra calls it. Needs Rust and cargo.

```sh
cargo build --release --manifest-path tools/pq-diff-harness/Cargo.toml
node tools/legacy-diff.ts tools/pq-diff-harness/target/release/legacy 40000 1    # legacy scripts
node tools/pq-diff.ts tools/pq-diff-harness/target/release/pqdiff 20000 1        # post-quantum spends
```

Each prints the verdict counts and any disagreement with the case that caused it. The last two numbers are the
spend count and a seed: the same seed gives the same spends.

## Layout

```
src/        the implementation
test/       530 tests (npm test)
tools/      describe.ts, check-block.ts, bonsai-health.ts, the head-to-head generators and harness, a test-only Bonsai signer, a libsecp256k1 harness
vectors/    official test vectors, real Mainnet and Testnet transactions, recorded library outputs
examples/   the transaction and spent coins used above
spec/       the ZIP texts it is written from
docs/       EVIDENCE.md (what each claim rests on), receipts.tsv (claim, command, result)
```

## Licence

MIT (see [LICENSE](LICENSE)). The copied test vectors and ZIP texts keep their own licences, listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
