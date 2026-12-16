# Third-party material

The code in src/, test/ and tools/ is this project's own (MIT, see LICENSE). These files are copied from elsewhere,
unchanged except where noted:

| Files | Source | Licence |
|---|---|---|
| vectors/zip_0244.json, zip_0248.json, zip_0248_invalid.json, zip_0248_parser.json, zip_0248_pq.json, zip_0248_tx.json, zip_0248_zakura.json, ironwood_v6_tx_hash.json | zcash/zcash-test-vectors (each file names its generator); Copyright (c) 2018-2021 The Electric Coin Company and contributors | MIT or Apache-2.0, at your option |
| vectors/bonsai_kat.json | valargroup/bonsai, vectors/kat.json at tag zpq-blake2-160-v0.4.0 | Apache-2.0 |
| spec/zip-0225.rst, zip-0229.md, zip-0230.rst, zip-0244.rst, zip-0248.rst, zip-0273.md, zip-0274.md | zcash/zips; authors and owners as named in each file's header | MIT (per each file's header) |

Data we gathered, not copied from a project: vectors/mainnet_v5.json, mainnet_orchard.json and mainnet_p2sh.json
(raw Mainnet transactions read from public block explorers), vectors/testnet_pq.json (raw Testnet transactions read
from api.testnet.zecblock.com), and vectors/libsecp_pubkey_parse.json and orchard_generators.json (outputs we
computed; the first from libsecp256k1 as vendored in secp256k1-sys 0.14.1, through tools/libsecp-harness).

tools/pq-diff-harness depends on zcash_script 0.7.0 (MIT OR Apache-2.0) from crates.io; nothing from it is copied here.

The Apache-2.0 licence text: https://www.apache.org/licenses/LICENSE-2.0
