// Whole-block checks for blocks after NU5 (transactions v5, v6 and, from NU8, v7).
// The header (protocol spec §7.6), the transaction Merkle root (§7.7), the ZIP 244 authorizing data root, the
// coinbase's place and height (BIP 34, ZIP 203), duplicate txids, nullifiers and spent outpoints inside the block, the
// block size, and each v7 transaction's own consensus rules (src/consensus.ts). checkBlock always lists what it could
// not check: a rule is never reported as passed when its input is missing.
import { sha256 } from '@noble/hashes/sha256';
import { blake2b } from '@noble/hashes/blake2b';
import { Reader, concat, toHex } from './bytes.ts';
import { parseTxPrefix, type TxV5 } from './tx.ts';
import { authTree, txidTree } from './zip244.ts';
import { authV7, parseV7Prefix, txidV7, type TxV7 } from './v7.ts';
import { checkConsensusV7, type Violation } from './consensus.ts';
import { equihashValid, powHashBelowTarget } from './equihash.ts';
import { checkSaplingProofsV5, checkSaplingProofsV7 } from './groth16.ts';
import { blockSigOps, MAX_BLOCK_SIGOPS, type BlockSigOps } from './sigops.ts';
import { encodingViolations } from './encoding.ts';

export const HEADER_BYTES = 1487; // 140 bytes of fields, then the 1344-byte Equihash solution with its 3-byte length
export const MAX_BLOCK_BYTES = 2_000_000;

/** Mainnet upgrades from NU6.3 on, newest first: [activation height, consensus branch ID]. A transaction in a block
 *  must carry the branch ID of the block's epoch (ZIP 200, ZIP 244). Sources: ZIP 229 (NU6.3), ZIP 280 (NU8), the
 *  NU7 deployment ZIP; the same values are in librustzcash's consensus.rs. */
export const MAINNET_EPOCHS: ReadonlyArray<[number, number, string]> = [
  [3_685_000, 0x42e13092, 'NU8'],
  [3_543_405, 0x77190ad9, 'NU7'],
  [3_428_143, 0x37a5165b, 'NU6.3'],
];

export function epochAt(height: number): { branchId: number; name: string } | null {
  for (const [h, id, name] of MAINNET_EPOCHS) if (height >= h) return { branchId: id, name };
  return null;
}

export interface BlockHeader {
  raw: Uint8Array;
  version: number;
  prevHash: Uint8Array;
  merkleRoot: Uint8Array;
  blockCommitments: Uint8Array;
  time: number;
  bits: number;
  nonce: Uint8Array;
  solution: Uint8Array;
}

export interface BlockTx {
  bytes: Uint8Array;
  version: number;
  tx: TxV5 | TxV7;
  /** As explorers show it (the reverse of the digest's byte order). */
  txid: string;
  authDigest: Uint8Array;
  coinbase: boolean;
}

export interface Block { header: BlockHeader; hash: string; txs: BlockTx[]; size: number }

const sha256d = (b: Uint8Array) => sha256(sha256(b));
const display = (b: Uint8Array) => toHex(b.slice().reverse());
const NULL_PREVOUT = concat(new Uint8Array(32), new Uint8Array([0xff, 0xff, 0xff, 0xff]));

function parseHeader(r: Reader): BlockHeader {
  const start = r.pos;
  const version = r.u32();
  const prevHash = r.bytes(32);
  const merkleRoot = r.bytes(32);
  const blockCommitments = r.bytes(32);
  const time = r.u32();
  const bits = r.u32();
  const nonce = r.bytes(32);
  const n = r.compactSize();
  if (n !== 1344) throw new Error(`Equihash solution is ${n} bytes, not 1344`);
  const solution = r.bytes(n);
  return { raw: r.buf.subarray(start, r.pos), version, prevHash, merkleRoot, blockCommitments, time, bits, nonce, solution };
}

function txVersion(b: Uint8Array): number {
  if (b.length < 4) throw new Error('truncated transaction');
  const h = new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  if ((h >>> 31) !== 1) throw new Error('transaction without fOverwintered');
  return h & 0x7fffffff;
}

function isCoinbase(tx: TxV5 | TxV7): boolean {
  if (tx.version === 7) return tx.coinbase !== null;
  return tx.vin.length === 1 && toHex(tx.vin[0].prevout) === toHex(NULL_PREVOUT);
}

function readTx(rest: Uint8Array, i: number): BlockTx {
  const version = txVersion(rest);
  let tx: TxV5 | TxV7, length: number, txid: Uint8Array, authDigest: Uint8Array;
  if (version === 5 || version === 6) {
    ({ tx, length } = parseTxPrefix(rest, { strictProofSize: true }));
    txid = txidTree(tx).digest; authDigest = authTree(tx).digest;
  } else if (version === 7) {
    ({ tx, length } = parseV7Prefix(rest));
    txid = txidV7(tx).digest; authDigest = authV7(tx).digest;
  } else {
    throw new Error(`transaction ${i}: version ${version} is not valid after NU7`);
  }
  return { bytes: rest.subarray(0, length), version, tx, txid: display(txid), authDigest, coinbase: isCoinbase(tx) };
}

/** One raw transaction (v5, v6 or v7) as a block holds it: its txid, authorizing data commitment and kind. */
export function parseBlockTx(bytes: Uint8Array): BlockTx {
  const t = readTx(bytes, 0);
  if (t.bytes.length !== bytes.length) throw new Error(`trailing ${bytes.length - t.bytes.length} bytes after transaction`);
  return t;
}

/** Split a raw block into its header and transactions, with each transaction's txid and authorizing data commitment. */
export function parseBlock(bytes: Uint8Array): Block {
  const r = new Reader(bytes);
  const header = parseHeader(r);
  const n = r.compactSize();
  if (n === 0) throw new Error('block has no transactions');
  const txs: BlockTx[] = [];
  for (let i = 0; i < n; i++) {
    const t = readTx(bytes.subarray(r.pos), i);
    r.bytes(t.bytes.length);
    txs.push(t);
  }
  if (r.remaining !== 0) throw new Error(`trailing ${r.remaining} bytes after the block's transactions`);
  return { header, hash: display(sha256d(header.raw)), txs, size: bytes.length };
}

/** The Bitcoin-style Merkle root of txids (internal byte order): SHA-256d of pairs, an odd level repeating its last node. */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error('no leaves');
  let level = leaves;
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(concat(level[i], level[i + 1] ?? level[i])));
    level = next;
  }
  return level[0];
}

const AUTH_PERS = new TextEncoder().encode('ZcashAuthDatHash');

/** ZIP 244 hashAuthDataRoot: a tree of height ceil(log2 n), padded with all-zero leaves, nodes BLAKE2b-256 "ZcashAuthDatHash". */
export function authDataRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) throw new Error('no leaves');
  let width = 1;
  while (width < leaves.length) width *= 2;
  let level = [...leaves];
  while (level.length < width) level.push(new Uint8Array(32));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(blake2b(concat(level[i], level[i + 1]), { dkLen: 32, personalization: AUTH_PERS }));
    level = next;
  }
  return level[0];
}

/** The height a v5/v6 coinbase pushes first in its script (BIP 34), or null when the script does not start with one. */
function coinbaseScriptHeight(scriptSigField: Uint8Array): number | null {
  const r = new Reader(scriptSigField);
  const script = r.bytes(r.compactSize());
  if (script.length === 0) return null;
  const op = script[0];
  if (op >= 0x51 && op <= 0x60) return op - 0x50; // OP_1 .. OP_16
  if (op < 1 || op > 8 || script.length < 1 + op) return null;
  let v = 0;
  for (let i = op; i >= 1; i--) v = v * 256 + script[i];
  if (script[op] & 0x80) return null; // negative
  return v;
}

export interface BlockContext {
  /** The block's height, from the caller; the coinbase must commit to it. */
  height?: number;
  /** Verify the Sapling zk-SNARK proofs (default true; about 30 ms each). */
  proofs?: boolean;
  /** The spent output scripts of transaction i's legacy inputs, for P2SH signature operations (src/sigops.ts). */
  spentScripts?: (i: number) => Array<Uint8Array | null> | undefined;
}

export interface BlockVerdict {
  hash: string;
  height?: number;
  txCount: number;
  versions: Record<string, number>;
  authDataRoot: string;
  /** How many zk-SNARK proofs were verified, by pool. */
  proofs: { sapling: number };
  /** Signature operations against MAX_BLOCK_SIGOPS (legacy, P2SH and ZIP 273 PQ counts). */
  sigops: BlockSigOps;
  violations: Violation[];
  unchecked: string[];
}

/** Every whole-block rule this code knows, on a raw block. Throws only when the block cannot be parsed. */
export function checkBlock(bytes: Uint8Array, ctx: BlockContext = {}): BlockVerdict {
  const blk = parseBlock(bytes);
  const out: Violation[] = [];
  const bad = (rule: string, detail: string) => out.push({ rule, detail });
  const h = ctx.height;

  if (blk.size > MAX_BLOCK_BYTES) bad('block-size', `${blk.size} bytes, above ${MAX_BLOCK_BYTES}`);
  if (blk.header.version < 4) bad('header-version', `block version ${blk.header.version} is below 4`);
  if (!equihashValid(blk.header.raw)) bad('equihash', 'the Equihash solution is not valid for this header');
  if (!powHashBelowTarget(blk.header.raw)) bad('pow-target', 'the header hash is above its target, or the target is above the Mainnet limit');

  const root = merkleRoot(blk.txs.map((t) => Uint8Array.from(Buffer.from(t.txid, 'hex')).reverse()));
  if (toHex(root) !== toHex(blk.header.merkleRoot)) {
    bad('merkle-root', `txids give ${display(root)}, the header has ${display(blk.header.merkleRoot)}`);
  }

  const seen = new Set<string>();
  for (const t of blk.txs) {
    if (seen.has(t.txid)) bad('duplicate-txid', `txid ${t.txid} appears twice`);
    seen.add(t.txid);
  }

  blk.txs.forEach((t, i) => {
    if (i === 0 && !t.coinbase) bad('coinbase-position', 'the first transaction is not a coinbase');
    if (i > 0 && t.coinbase) bad('coinbase-position', `transaction ${i} is a coinbase but is not first`);
  });

  const cb = blk.txs[0];
  if (cb.coinbase && h !== undefined) {
    if (cb.tx.version === 7) {
      if (cb.tx.coinbase!.blockHeight !== h) bad('coinbase-height', `coinbase blockHeight ${cb.tx.coinbase!.blockHeight} != ${h}`);
    } else {
      const sh = coinbaseScriptHeight(cb.tx.vin[0].scriptSig);
      if (sh !== h) bad('coinbase-height', `coinbase script height ${sh} != ${h}`);
      const exp = new DataView(cb.tx.expiryHeight.buffer, cb.tx.expiryHeight.byteOffset, 4).getUint32(0, true);
      if (exp !== h) bad('coinbase-expiry', `coinbase nExpiryHeight ${exp} != ${h}`);
    }
  }

  // Nothing may be spent twice inside one block: transparent outpoints, and each shielded pool's nullifiers.
  const spends: Record<string, Set<string>> = { prevout: new Set(), sapling: new Set(), orchard: new Set(), ironwood: new Set() };
  const once = (kind: string, key: Uint8Array, i: number) => {
    const k = toHex(key);
    if (spends[kind].has(k)) bad(`duplicate-${kind}`, `transaction ${i} repeats a ${kind === 'prevout' ? 'spent outpoint' : `${kind} nullifier`} ${k}`);
    spends[kind].add(k);
  };
  blk.txs.forEach((t, i) => {
    const tx = t.tx;
    if (tx.version === 7) {
      if (tx.transparent) for (const x of [...tx.transparent.inputs, ...tx.transparent.pqInputs]) once('prevout', x.prevout, i);
      tx.sapling?.spends.forEach((s) => once('sapling', s.nullifier, i));
      tx.orchard?.actions.forEach((a) => once('orchard', a.nullifier, i));
      tx.ironwood?.actions.forEach((a) => once('ironwood', a.nullifier, i));
    } else {
      if (!t.coinbase) tx.vin.forEach((x) => once('prevout', x.prevout, i));
      tx.sapling?.spends.forEach((s) => once('sapling', s.nullifier, i));
      tx.orchard?.actions.forEach((a) => once('orchard', a.nullifier, i));
      tx.ironwood?.actions.forEach((a) => once('ironwood', a.nullifier, i));
    }
  });

  // Every transaction signs for the block's epoch.
  const epoch = h !== undefined ? epochAt(h) : null;
  if (epoch) {
    const hex = (n: number) => `0x${n.toString(16).padStart(8, '0')}`;
    blk.txs.forEach((t, i) => {
      const id = t.tx.version === 7 ? t.tx.consensusBranchId
        : new DataView(t.tx.consensusBranchId.buffer, t.tx.consensusBranchId.byteOffset, 4).getUint32(0, true);
      if (id >>> 0 !== epoch.branchId) bad('branch-id', `transaction ${i} has branch ID ${hex(id >>> 0)}; ${epoch.name} at height ${h} needs ${hex(epoch.branchId)}`);
    });
  }

  // Encoding validity of v5/v6 transactions (v7's run inside its consensus report below).
  blk.txs.forEach((t, i) => {
    if (t.tx.version === 7) return;
    for (const v of encodingViolations(t.tx)) bad(v.rule, `transaction ${i}: ${v.detail}`);
  });

  // Each v7 transaction's own rules, with the block's height.
  blk.txs.forEach((t, i) => {
    if (t.tx.version !== 7) return;
    for (const v of checkConsensusV7(t.tx, { height: h })) bad(v.rule, `transaction ${i}: ${v.detail}`);
  });

  // Sapling zk-SNARK proofs (Groth16). Orchard and Ironwood proofs (Halo2) are not verified yet.
  let sapling = 0;
  if (ctx.proofs !== false) {
    blk.txs.forEach((t, i) => {
      const r = t.tx.version === 7 ? checkSaplingProofsV7(t.tx) : checkSaplingProofsV5(t.tx);
      sapling += r.verified;
      for (const v of r.violations) bad(v.rule, `transaction ${i}: ${v.detail}`);
    });
  }

  const versions: Record<string, number> = {};
  for (const t of blk.txs) versions[`v${t.version}`] = (versions[`v${t.version}`] ?? 0) + 1;
  const unchecked = [
    'hashBlockCommitments: needs the chain history root (ZIP 221), which the explorers do not publish; the auth data root is computed',
    'whether bits is the right difficulty for this height (needs the previous blocks)',
    'Orchard and Ironwood proofs (Halo2); Sapling proofs are verified',
    'signatures and fees (need the spent coins)',
    "the miner's reward, funding streams and lockbox deposits against the block subsidy",
  ];
  const sigops = blockSigOps(blk.txs, ctx.spentScripts);
  if (sigops.overLimit) bad('block-sigops', `${sigops.total}${sigops.p2sh === null ? ' or more' : ''} signature operations, above ${MAX_BLOCK_SIGOPS}`);
  if (sigops.p2sh === null) unchecked.push('P2SH redeem-script signature operations of some inputs (need the spent coins), so the signature-operation count is a lower bound');
  if (ctx.proofs === false) unchecked.push('Sapling proofs (turned off by the caller)');
  if (blk.txs.some((t) => t.version !== 7)) unchecked.push('the consensus rules of v5 and v6 transactions beyond parsing and the checks above');
  if (h === undefined) unchecked.push('the coinbase height and the branch ID (no block height supplied)');
  else if (!epoch) unchecked.push('the branch ID (this code knows the Mainnet epochs from NU6.3 on)');
  return {
    hash: blk.hash, height: h, txCount: blk.txs.length, versions,
    authDataRoot: display(authDataRoot(blk.txs.map((t) => t.authDigest))),
    proofs: { sapling },
    sigops,
    violations: out, unchecked,
  };
}
