// Check real blocks: the raw block from one explorer, its hash, merkle root and txids compared with a second explorer,
// the whole-block rules (src/block.ts) and every v7 transaction's verdict (src/consensus.ts). Read-only: HTTP GETs only.
//
//   node tools/check-block.ts <height> [--count N] [--no-second]     # Mainnet, raw blocks from api.blockchair.com,
//                                                                    # second source api.zecblock.com
//   node tools/check-block.ts <block.hex> [--height H]               # a raw block from a file, no network
//
// Prints one JSON object per block. Exits with status 1 when any block breaks a rule or the two sources disagree.
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { checkBlock, parseBlock, parseBlockTx, merkleRoot } from '../src/block.ts';
import { verdictV7 } from '../src/consensus.ts';
import { checkSaplingProofsV5, checkSaplingProofsV7 } from '../src/groth16.ts';

export interface Summary { hash: string; merkleRoot: string; txids: string[] }
export interface Source {
  raw: (height: number) => Promise<string>;
  summary?: (height: number) => Promise<Summary>;
}

export interface V7Report { index: number; txid: string; stage: string; pqInputs: number; violations: string[] }
export interface Report {
  height: number;
  hash: string;
  txCount: number;
  versions: Record<string, number>;
  authDataRoot: string;
  /** zk-SNARK proofs verified, by pool (Sapling only; Orchard and Ironwood are not verified yet). */
  proofs: { sapling: number };
  /** true: agrees; false: disagrees; null: not compared (no raw block, so no header hash of ours). */
  secondSource: { hash: boolean | null; merkleRoot: boolean; txids: boolean } | null;
  violations: Array<{ rule: string; detail: string }>;
  v7: V7Report[];
  unchecked: string[];
}

const UA = { 'User-Agent': 'zcash-digest-oracle (read-only)' };

async function getJson(url: string): Promise<unknown> {
  for (let attempt = 1; ; attempt++) {
    const res = await fetch(url, { headers: UA });
    if (res.ok) return res.json();
    if (attempt >= 3 || (res.status !== 429 && res.status < 500)) throw new Error(`${url}: HTTP ${res.status}`);
    await new Promise((r) => setTimeout(r, 5000 * attempt));
  }
}

export const MAINNET: Required<Source> = {
  raw: async (h) => {
    const j = (await getJson(`https://api.blockchair.com/zcash/raw/block/${h}`)) as { data: Record<string, { raw_block: string }> };
    const b = j.data?.[String(h)]?.raw_block;
    if (!b) throw new Error(`Blockchair has no raw block ${h} yet`);
    return b;
  },
  summary: async (h) => {
    const j = (await getJson(`https://api.zecblock.com/v1/blocks/${h}`)) as {
      data: { hash: string; merkle_root: string; transactions: Array<{ txid: string; tx_index?: number }> };
    };
    const txs = [...j.data.transactions];
    if (txs.every((t) => typeof t.tx_index === 'number')) txs.sort((a, b) => a.tx_index! - b.tx_index!);
    return { hash: j.data.hash, merkleRoot: j.data.merkle_root, txids: txs.map((t) => t.txid) };
  },
};

const rev = (hex: string) => hex.match(/../g)!.reverse().join('');

export async function report(height: number, src: Source): Promise<Report> {
  const raw = fromHex((await src.raw(height)).trim());
  const verdict = checkBlock(raw, { height });
  const blk = parseBlock(raw);
  let secondSource: Report['secondSource'] = null;
  const unchecked = [...verdict.unchecked];
  if (src.summary) {
    const s = await src.summary(height);
    secondSource = {
      hash: s.hash === blk.hash,
      merkleRoot: s.merkleRoot === rev(Buffer.from(blk.header.merkleRoot).toString('hex')),
      txids: JSON.stringify(s.txids) === JSON.stringify(blk.txs.map((t) => t.txid)),
    };
  } else {
    unchecked.push('comparison with a second source (none given)');
  }
  const v7 = v7Reports(blk.txs, height);
  return {
    height, hash: verdict.hash, txCount: verdict.txCount, versions: verdict.versions, authDataRoot: verdict.authDataRoot,
    proofs: verdict.proofs,
    secondSource, violations: verdict.violations, v7, unchecked,
  };
}

export interface TxSource {
  summary: (height: number) => Promise<Summary>;
  rawTx: (txid: string) => Promise<string>;
}

export const MAINNET_TXS: TxSource = {
  summary: MAINNET.summary,
  rawTx: async (txid) => {
    const j = (await getJson(`https://api.zecblock.com/v1/transactions/${txid}/raw`)) as { data: { hex: string } };
    return j.data.hex;
  },
};

/** For a block no explorer serves raw yet: each raw transaction, our txids and merkle root against the source's, and
 *  each v7 verdict. The header (hash, proof of work) and the auth data root wait for the raw block. */
export async function reportFromTxs(height: number, src: TxSource): Promise<Report> {
  const s = await src.summary(height);
  const txs = [];
  for (const id of s.txids) txs.push(parseBlockTx(fromHex((await src.rawTx(id)).trim())));
  const ours = txs.map((t) => t.txid);
  const root = rev(Buffer.from(merkleRoot(ours.map((id) => fromHex(id).reverse()))).toString('hex'));
  const violations: Report['violations'] = [];
  let sapling = 0;
  txs.forEach((t, i) => {
    const p = t.tx.version === 7 ? checkSaplingProofsV7(t.tx) : checkSaplingProofsV5(t.tx);
    sapling += p.verified;
    for (const v of p.violations) violations.push({ rule: v.rule, detail: `transaction ${i}: ${v.detail}` });
    if ((i === 0) !== t.coinbase) violations.push({ rule: 'coinbase-position', detail: `transaction ${i} ${t.coinbase ? 'is' : 'is not'} a coinbase` });
  });
  const versions: Record<string, number> = {};
  for (const t of txs) versions[`v${t.version}`] = (versions[`v${t.version}`] ?? 0) + 1;
  return {
    height, hash: s.hash, txCount: txs.length, versions, authDataRoot: '', proofs: { sapling },
    secondSource: { hash: null, merkleRoot: root === s.merkleRoot, txids: JSON.stringify(ours) === JSON.stringify(s.txids) },
    violations, v7: v7Reports(txs, height),
    unchecked: [
      'the header: no explorer serves this raw block yet, so the block hash, proof of work, size and auth data root wait for it',
      'duplicate spends across the block and every other whole-block rule',
    ],
  };
}

function v7Reports(txs: ReturnType<typeof parseBlockTx>[], height: number): V7Report[] {
  return txs.flatMap((t, index) => {
    if (t.version !== 7) return [];
    const v = verdictV7(t.bytes, { height });
    const pq = t.tx.version === 7 && t.tx.transparent ? t.tx.transparent.pqInputs.length : 0;
    return [{ index, txid: t.txid, stage: v.stage, pqInputs: pq, violations: [...(v.error ? [`parse: ${v.error}`] : []), ...v.violations.map((x) => `${x.rule}: ${x.detail}`)] }];
  });
}

function failed(r: Report): boolean {
  return r.violations.length > 0 || r.v7.some((t) => t.violations.length > 0)
    || (r.secondSource !== null && (r.secondSource.hash === false || !r.secondSource.merkleRoot || !r.secondSource.txids));
}

async function main(argv: string[]): Promise<number> {
  const arg = argv[0];
  if (!arg) { console.error('usage: node tools/check-block.ts <height | block.hex> [--count N] [--height H] [--no-second]'); return 2; }
  const opt = (name: string) => { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : undefined; };
  let bad = false;
  if (!/^\d+$/.test(arg)) {
    const h = Number(opt('--height') ?? NaN);
    const r = await report(Number.isNaN(h) ? 0 : h, { raw: async () => readFileSync(arg, 'utf8') });
    console.log(JSON.stringify(r));
    return failed(r) ? 1 : 0;
  }
  const from = Number(arg), count = Number(opt('--count') ?? 1);
  const src: Source = argv.includes('--no-second') ? { raw: MAINNET.raw } : MAINNET;
  for (let h = from; h < from + count; h++) {
    try {
      let r: Report;
      try {
        r = await report(h, src);
      } catch (e) {
        if (!/no raw block/.test((e as Error).message) || argv.includes('--no-second')) throw e;
        r = await reportFromTxs(h, MAINNET_TXS); // Blockchair runs behind the tip; read the transactions one by one
      }
      bad ||= failed(r);
      console.log(JSON.stringify(r));
    } catch (e) {
      bad = true;
      console.log(JSON.stringify({ height: h, error: (e as Error).message }));
    }
    if (h + 1 < from + count) await new Promise((r) => setTimeout(r, 2500)); // stay well inside the free API limits
  }
  return bad ? 1 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
}
