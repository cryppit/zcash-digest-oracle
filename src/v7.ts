// v7 transactions (ZIP 248, NU8): parser, txid and authorizing-data digests, and variant 0 signature
// digests, written from spec/zip-0248.rst and spec/zip-0273.md. Every intermediate node is recorded.
import { blake2b } from '@noble/hashes/blake2b';
import { Reader, compactSize, concat, i64le, toHex, u32le } from './bytes.ts';

export const V7_VERSION_GROUP_ID = 0x8787a320;
const MAX_MONEY = 2_100_000_000_000_000n;

// ---------- types ----------
export interface MapEntry { bundleType: number; bundleVariant: number; data: Uint8Array }
export interface ValuePoolDelta { bundleType: number; bundleVariant: number; value: bigint }
export interface SighashInfo { variant: number; associatedData: Uint8Array; field: Uint8Array /* with compactSize */ }
export interface Sig { sighashInfo: SighashInfo; signature: Uint8Array; field: Uint8Array /* full field encoding */ }

export interface TInput { prevout: Uint8Array; sequence: Uint8Array }
export interface TOutput { value: Uint8Array; scriptPubKey: Uint8Array /* with compactSize */ }
export interface PqOutput { value: bigint; format: number; scheme: number; commitment: Uint8Array }
export interface InputAuth { sighashInfo: SighashInfo; scriptSig: Uint8Array /* with compactSize */ }
export interface TransparentBundle {
  inputs: TInput[]; outputs: TOutput[]; pqInputs: TInput[]; pqOutputs: PqOutput[];
  pqEffectsRaw: Uint8Array; lockTime: Uint8Array | null;
  auth: { inputs: InputAuth[]; pqInputs: InputAuth[]; pqAuthRaw: Uint8Array } | null;
}
export interface CoinbaseBundle {
  blockHeight: number; blockSubsidy: bigint; lockboxDeposits: Array<{ id: number; value: bigint }>;
  coinbaseData: Uint8Array; minerSignals: Array<{ code: number; level: number }>; pollDigest: Uint8Array | null; raw: Uint8Array;
}
export interface SaplingSpendV7 { cv: Uint8Array; nullifier: Uint8Array; rk: Uint8Array }
export interface SaplingOutputV7 { cv: Uint8Array; cmu: Uint8Array; ephemeralKey: Uint8Array; encCiphertext: Uint8Array; outCiphertext: Uint8Array }
export interface SaplingBundleV7 {
  spends: SaplingSpendV7[]; outputs: SaplingOutputV7[];
  auth: { anchor: Uint8Array | null; spendProofs: Uint8Array[]; spendAuthSigs: Sig[]; outputProofs: Uint8Array[]; bindingSig: Sig } | null;
}
export interface ActionV7 {
  cv: Uint8Array; nullifier: Uint8Array; rk: Uint8Array; cmx: Uint8Array; ephemeralKey: Uint8Array; encCiphertext: Uint8Array; outCiphertext: Uint8Array;
}
export interface OrchardBundleV7 {
  actions: ActionV7[]; flags: number;
  auth: { anchor: Uint8Array; proofs: Uint8Array; spendAuthSigs: Sig[]; bindingSig: Sig } | null;
}
export interface TxV7 {
  version: 7;
  header: number; versionGroupId: number; consensusBranchId: number; expiryHeight: number;
  headerRaw: Uint8Array; /* the 16 common-field bytes */
  valuePoolDeltas: ValuePoolDelta[]; effects: MapEntry[]; auths: MapEntry[];
  transparent: TransparentBundle | null; coinbase: CoinbaseBundle | null;
  sapling: SaplingBundleV7 | null; orchard: OrchardBundleV7 | null; ironwood: OrchardBundleV7 | null;
}

export interface ParseV7Options {
  /** Decode the payloads of bundles this implementation understands (types 0-4, variant 0). Default true. */
  decodeBundles?: boolean;
  /** Accept this version group id instead of 0x8787A320 (for test fixtures with local identifiers only). */
  versionGroupId?: number;
}

// ---------- parsing ----------
function readMap(r: Reader, what: string, withData: boolean): MapEntry[] {
  const n = r.compactSize();
  const out: MapEntry[] = [];
  for (let i = 0; i < n; i++) {
    const bundleType = r.compactSize();
    const bundleVariant = r.compactSize();
    const data = withData ? r.bytes(r.compactSize()) : new Uint8Array();
    if (out.length > 0 && bundleType <= out[out.length - 1].bundleType) {
      throw new Error(`${what}: bundleType ${bundleType} not in strictly increasing order`);
    }
    out.push({ bundleType, bundleVariant, data });
  }
  return out;
}

function readSighashInfo(r: Reader): SighashInfo {
  const start = r.pos;
  const n = r.compactSize();
  if (n === 0) throw new Error('sighashInfo has zero bytes');
  const b = r.bytes(n);
  const info = { variant: b[0], associatedData: b.subarray(1), field: r.buf.subarray(start, r.pos) };
  if (info.variant === 0 && info.associatedData.length > 0) throw new Error('sighash variant 0 with nonempty associatedData');
  return info;
}

function readSig(r: Reader): Sig {
  const start = r.pos;
  const sighashInfo = readSighashInfo(r);
  const signature = r.bytes(64);
  return { sighashInfo, signature, field: r.buf.subarray(start, r.pos) };
}

function finish(r: Reader, what: string): void {
  if (r.remaining !== 0) throw new Error(`${what}: ${r.remaining} trailing bytes in bundle payload`);
}

function i64(b: Uint8Array): bigint { return new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true); }
function u64(b: Uint8Array): bigint { return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true); }

function isNullOutpoint(p: Uint8Array): boolean {
  return p.subarray(0, 32).every((x) => x === 0) && p.subarray(32).every((x) => x === 0xff);
}

function decodeTransparent(effects: Uint8Array, auth: Uint8Array | null): TransparentBundle {
  const r = new Reader(effects);
  const inputs: TInput[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) inputs.push({ prevout: r.bytes(36), sequence: r.bytes(4) });
  const outputs: TOutput[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) outputs.push({ value: r.bytes(8), scriptPubKey: r.varField() });
  const pqStart = r.pos;
  const pqInputs: TInput[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) {
    const inp = { prevout: r.bytes(36), sequence: r.bytes(4) };
    if (isNullOutpoint(inp.prevout)) throw new Error('PQ input references the null outpoint');
    pqInputs.push(inp);
  }
  const pqOutputs: PqOutput[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) {
    const value = i64(r.bytes(8));
    pqOutputs.push({ value, format: r.u8(), scheme: r.u8(), commitment: r.bytes(32) });
  }
  const pqEffectsRaw = effects.subarray(pqStart, r.pos);
  const nIn = inputs.length + pqInputs.length;
  if (nIn + outputs.length + pqOutputs.length === 0) throw new Error('transparent effecting bundle with no inputs or outputs');
  const lockTime = nIn > 0 ? r.bytes(4) : null;
  finish(r, 'transparent effects');

  let a: TransparentBundle['auth'] = null;
  if (auth !== null) {
    if (nIn === 0) throw new Error('transparent authorizing bundle without inputs');
    const ra = new Reader(auth);
    const readAuth = (): InputAuth => ({ sighashInfo: readSighashInfo(ra), scriptSig: ra.varField() });
    const ins = inputs.map(readAuth);
    const pqAuthStart = ra.pos;
    const pqs = pqInputs.map(readAuth);
    a = { inputs: ins, pqInputs: pqs, pqAuthRaw: auth.subarray(pqAuthStart, ra.pos) };
    finish(ra, 'transparent auth');
  }
  return { inputs, outputs, pqInputs, pqOutputs, pqEffectsRaw, lockTime, auth: a };
}

function decodeCoinbase(effects: Uint8Array): CoinbaseBundle {
  const r = new Reader(effects);
  const blockHeight = r.u32();
  if (blockHeight === 0) throw new Error('coinbase blockHeight is 0');
  const blockSubsidy = u64(r.bytes(8));
  const lockboxDeposits: CoinbaseBundle['lockboxDeposits'] = [];
  let total = 0n;
  for (let i = 0, n = r.compactSize(); i < n; i++) {
    const id = r.compactSize();
    const value = u64(r.bytes(8));
    if (lockboxDeposits.length > 0 && id <= lockboxDeposits[lockboxDeposits.length - 1].id) throw new Error('lockboxId not strictly ascending');
    if (value < 1n || value > MAX_MONEY) throw new Error(`lockbox deposit ${value} outside 1..MAX_MONEY`);
    total += value;
    lockboxDeposits.push({ id, value });
  }
  if (total > blockSubsidy) throw new Error('lockbox deposits exceed blockSubsidy');
  const coinbaseData = r.bytes(r.compactSize());
  if (coinbaseData.length > 94) throw new Error('coinbaseData longer than 94 bytes');
  const minerSignals: CoinbaseBundle['minerSignals'] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) {
    const code = r.u8();
    const level = r.u8();
    if (minerSignals.length > 0 && code <= minerSignals[minerSignals.length - 1].code) throw new Error('miner signal codes not strictly ascending');
    minerSignals.push({ code, level });
  }
  const pollDigest = minerSignals.length > 0 ? r.bytes(16) : null;
  finish(r, 'coinbase effects');
  return { blockHeight, blockSubsidy, lockboxDeposits, coinbaseData, minerSignals, pollDigest, raw: effects };
}

function decodeSapling(effects: Uint8Array, auth: Uint8Array | null): SaplingBundleV7 {
  const r = new Reader(effects);
  const spends: SaplingSpendV7[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) spends.push({ cv: r.bytes(32), nullifier: r.bytes(32), rk: r.bytes(32) });
  const outputs: SaplingOutputV7[] = [];
  for (let i = 0, n = r.compactSize(); i < n; i++) {
    outputs.push({ cv: r.bytes(32), cmu: r.bytes(32), ephemeralKey: r.bytes(32), encCiphertext: r.bytes(580), outCiphertext: r.bytes(80) });
  }
  if (spends.length + outputs.length === 0) throw new Error('Sapling effecting bundle with no spends or outputs');
  finish(r, 'sapling effects');
  let a: SaplingBundleV7['auth'] = null;
  if (auth !== null) {
    const ra = new Reader(auth);
    const anchor = spends.length > 0 ? ra.bytes(32) : null;
    const spendProofs = spends.map(() => ra.bytes(192));
    const spendAuthSigs = spends.map(() => readSig(ra));
    const outputProofs = outputs.map(() => ra.bytes(192));
    const bindingSig = readSig(ra);
    finish(ra, 'sapling auth');
    a = { anchor, spendProofs, spendAuthSigs, outputProofs, bindingSig };
  }
  return { spends, outputs, auth: a };
}

function decodeOrchardProtocol(effects: Uint8Array, auth: Uint8Array | null, pool: string): OrchardBundleV7 {
  const r = new Reader(effects);
  const n = r.compactSize();
  if (n === 0) throw new Error(`${pool} effecting bundle with no actions`);
  const actions: ActionV7[] = [];
  for (let i = 0; i < n; i++) {
    actions.push({
      cv: r.bytes(32), nullifier: r.bytes(32), rk: r.bytes(32), cmx: r.bytes(32), ephemeralKey: r.bytes(32),
      encCiphertext: r.bytes(580), outCiphertext: r.bytes(80),
    });
  }
  const flags = r.u8();
  if ((flags & ~0x07) !== 0) throw new Error(`${pool} flagsOrchard has reserved bits set`);
  finish(r, `${pool} effects`);
  let a: OrchardBundleV7['auth'] = null;
  if (auth !== null) {
    const ra = new Reader(auth);
    const anchor = ra.bytes(32);
    const size = ra.compactSize();
    if (size !== 2720 + 2272 * n) throw new Error(`${pool} sizeProofsOrchard ${size} != 2720 + 2272 * ${n}`);
    const proofs = ra.bytes(size);
    const spendAuthSigs = actions.map(() => readSig(ra));
    const bindingSig = readSig(ra);
    finish(ra, `${pool} auth`);
    a = { anchor, proofs, spendAuthSigs, bindingSig };
  }
  return { actions, flags, auth: a };
}

export function parseV7(buf: Uint8Array, opts: ParseV7Options = {}): TxV7 {
  return parseV7At(buf, opts, false).tx;
}

/** Parse the v7 transaction at the start of `buf` and say how many bytes it takes (for reading a block). */
export function parseV7Prefix(buf: Uint8Array, opts: ParseV7Options = {}): { tx: TxV7; length: number } {
  return parseV7At(buf, opts, true);
}

function parseV7At(buf: Uint8Array, opts: ParseV7Options, trailing: boolean): { tx: TxV7; length: number } {
  const decode = opts.decodeBundles ?? true;
  const r = new Reader(buf);
  const headerRaw = buf.subarray(0, 16);
  const header = r.u32();
  if ((header >>> 31) !== 1) throw new Error('fOverwintered not set');
  if ((header & 0x7fffffff) !== 7) throw new Error(`not a v7 transaction (version ${header & 0x7fffffff})`);
  const versionGroupId = r.u32();
  if (versionGroupId !== (opts.versionGroupId ?? V7_VERSION_GROUP_ID)) throw new Error(`wrong v7 version group id 0x${versionGroupId.toString(16)}`);
  const consensusBranchId = r.u32();
  const expiryHeight = r.u32();

  const nDeltas = r.compactSize();
  const valuePoolDeltas: ValuePoolDelta[] = [];
  for (let i = 0; i < nDeltas; i++) {
    const bundleType = r.compactSize();
    const bundleVariant = r.compactSize();
    const value = i64(r.bytes(8));
    if (value === 0n) throw new Error('value pool delta with zero value');
    if (valuePoolDeltas.length > 0 && bundleType <= valuePoolDeltas[valuePoolDeltas.length - 1].bundleType) {
      throw new Error(`mValuePoolDeltas: bundleType ${bundleType} not in strictly increasing order`);
    }
    valuePoolDeltas.push({ bundleType, bundleVariant, value });
  }
  const effects = readMap(r, 'mEffectBundles', true);
  const auths = readMap(r, 'mAuthBundles', true);
  if (!trailing && r.remaining !== 0) throw new Error(`trailing ${r.remaining} bytes after transaction`);
  const length = r.pos;

  const variantOf = new Map<number, number>();
  for (const e of [...valuePoolDeltas, ...effects, ...auths]) {
    const v = variantOf.get(e.bundleType);
    if (v !== undefined && v !== e.bundleVariant) throw new Error(`bundleType ${e.bundleType} has variants ${v} and ${e.bundleVariant}`);
    variantOf.set(e.bundleType, e.bundleVariant);
  }
  for (const a of auths) {
    if (!effects.some((e) => e.bundleType === a.bundleType)) throw new Error(`mAuthBundles entry ${a.bundleType} has no mEffectBundles entry`);
  }

  const tx: TxV7 = {
    version: 7, header, versionGroupId, consensusBranchId, expiryHeight, headerRaw,
    valuePoolDeltas, effects, auths, transparent: null, coinbase: null, sapling: null, orchard: null, ironwood: null,
  };
  if (!decode) return { tx, length };
  const eff = (t: number) => effects.find((e) => e.bundleType === t && e.bundleVariant === 0)?.data ?? null;
  const aut = (t: number) => auths.find((e) => e.bundleType === t && e.bundleVariant === 0)?.data ?? null;
  const e0 = eff(0); if (e0) tx.transparent = decodeTransparent(e0, aut(0));
  const e1 = eff(1); if (e1) { if (aut(1)) throw new Error('coinbase bundle has no authorizing data'); tx.coinbase = decodeCoinbase(e1); }
  const e2 = eff(2); if (e2) tx.sapling = decodeSapling(e2, aut(2));
  const e3 = eff(3); if (e3) tx.orchard = decodeOrchardProtocol(e3, aut(3), 'Orchard');
  const e4 = eff(4); if (e4) tx.ironwood = decodeOrchardProtocol(e4, aut(4), 'Ironwood');
  return { tx, length };
}

// ---------- digests ----------
const enc = new TextEncoder();
function P(s: string): Uint8Array { if (s.length !== 16) throw new Error(`bad personalization ${s}`); return enc.encode(s); }
function H(pers: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
  return blake2b(concat(...parts), { dkLen: 32, personalization: pers });
}
const u16le = (n: number) => Uint8Array.of(n & 0xff, (n >> 8) & 0xff);
const tag = (t: number, v: number) => concat(compactSize(t), compactSize(v));

/** Every fixed personalization this module hashes with (prefixes for the branch-specific ones). */
export const PERSONALIZATIONS_V7: readonly string[] = [
  'ZcashTxHash_', 'ZTxAuthHash_', 'ZTxIdHeadersH_v7', 'ZTxIdVPDeltaHash', 'ZTxIdEffBnd_Hash', 'ZTxAuthBnd__Hash',
  'ZTxIdTranspaH_v7', 'ZTxIdPrevoutHash', 'ZTxIdSequencHash', 'ZTxIdOutputsHash', 'ZTxIdPqTrnspHash',
  'ZTxIdCoinbasHash', 'ZTxIdSaplingH_v7', 'ZTxIdSSpendsHash', 'ZTxIdSSpendCHash', 'ZTxIdSSpendNH_v6',
  'ZTxIdSOutputHash', 'ZTxIdSOutC__Hash', 'ZTxIdSOutM__Hash', 'ZTxIdSOutN__Hash',
  'ZTxIdOrchardH_v7', 'ZTxIdOrcActCHash', 'ZTxIdOrcActMHash', 'ZTxIdOrcActNHash',
  'ZTxIdIronwd_Hash', 'ZTxIdIrnActCH_v6', 'ZTxIdIrnActMH_v6', 'ZTxIdIrnActNH_v6',
  'ZTxAuthTransH_v7', 'ZTxAuthPqTrnHash', 'ZTxAuthSapliH_v7', 'ZTxAuthOrchaH_v7', 'ZTxAuthIrnwdHash',
  'ZcashSigHash_v7_', 'ZTxTrAmountsHash', 'ZTxTrScriptsHash', 'ZTxPqSpentOutHsh',
];

export interface DigestTree { digest: Uint8Array; nodes: Record<string, string> }
type Rec = (name: string, d: Uint8Array) => Uint8Array;
function recorder(): { nodes: Record<string, string>; rec: Rec } {
  const nodes: Record<string, string> = {};
  return { nodes, rec: (name, d) => { nodes[name] = toHex(d); return d; } };
}

const ORCHARD_PERS = { effects: 'ZTxIdOrchardH_v7', c: 'ZTxIdOrcActCHash', m: 'ZTxIdOrcActMHash', n: 'ZTxIdOrcActNHash', auth: 'ZTxAuthOrchaH_v7' };
const IRONWOOD_PERS = { effects: 'ZTxIdIronwd_Hash', c: 'ZTxIdIrnActCH_v6', m: 'ZTxIdIrnActMH_v6', n: 'ZTxIdIrnActNH_v6', auth: 'ZTxAuthIrnwdHash' };

function transparentEffects(t: TransparentBundle, rec: Rec): Uint8Array {
  const prevouts = rec('prevouts_digest', H(P('ZTxIdPrevoutHash'), ...t.inputs.map((i) => i.prevout)));
  const sequence = rec('sequence_digest', H(P('ZTxIdSequencHash'), ...t.inputs.map((i) => i.sequence)));
  const outputs = rec('outputs_digest', H(P('ZTxIdOutputsHash'), ...t.outputs.flatMap((o) => [o.value, o.scriptPubKey])));
  const pq = rec('pq_effects_digest', H(P('ZTxIdPqTrnspHash'), t.pqEffectsRaw));
  return rec('transparent_effects_digest', H(P('ZTxIdTranspaH_v7'), prevouts, sequence, outputs, pq, ...(t.lockTime ? [t.lockTime] : [])));
}

function saplingEffects(s: SaplingBundleV7, rec: Rec): Uint8Array {
  let spends: Uint8Array;
  if (s.spends.length === 0) spends = H(P('ZTxIdSSpendsHash'));
  else {
    const c = rec('sapling_spends_compact_digest', H(P('ZTxIdSSpendCHash'), ...s.spends.map((x) => x.nullifier)));
    const n = rec('sapling_spends_noncompact_digest', H(P('ZTxIdSSpendNH_v6'), ...s.spends.flatMap((x) => [x.cv, x.rk])));
    spends = H(P('ZTxIdSSpendsHash'), c, n);
  }
  rec('sapling_spends_digest', spends);
  let outputs: Uint8Array;
  if (s.outputs.length === 0) outputs = H(P('ZTxIdSOutputHash'));
  else {
    const c = rec('sapling_outputs_compact_digest', H(P('ZTxIdSOutC__Hash'), ...s.outputs.flatMap((o) => [o.cmu, o.ephemeralKey, o.encCiphertext.subarray(0, 52)])));
    const m = rec('sapling_outputs_memos_digest', H(P('ZTxIdSOutM__Hash'), ...s.outputs.map((o) => o.encCiphertext.subarray(52, 564))));
    const n = rec('sapling_outputs_noncompact_digest', H(P('ZTxIdSOutN__Hash'), ...s.outputs.flatMap((o) => [o.cv, o.encCiphertext.subarray(564), o.outCiphertext])));
    outputs = H(P('ZTxIdSOutputHash'), c, m, n);
  }
  rec('sapling_outputs_digest', outputs);
  return rec('sapling_effects_digest', H(P('ZTxIdSaplingH_v7'), spends, outputs));
}

function orchardEffects(o: OrchardBundleV7, pers: typeof ORCHARD_PERS, prefix: string, rec: Rec): Uint8Array {
  const c = rec(`${prefix}_actions_compact_digest`, H(P(pers.c), ...o.actions.flatMap((a) => [a.nullifier, a.cmx, a.ephemeralKey, a.encCiphertext.subarray(0, 52)])));
  const m = rec(`${prefix}_actions_memos_digest`, H(P(pers.m), ...o.actions.map((a) => a.encCiphertext.subarray(52, 564))));
  const n = rec(`${prefix}_actions_noncompact_digest`, H(P(pers.n), ...o.actions.flatMap((a) => [a.cv, a.rk, a.encCiphertext.subarray(564), a.outCiphertext])));
  return rec(`${prefix}_effects_digest`, H(P(pers.effects), c, m, n, Uint8Array.of(o.flags)));
}

/** Digests for bundles this implementation does not decode, keyed "type:variant" (see ZIP 248, Implications for Wallets). */
export type ExternalDigests = Map<string, Uint8Array>;

function bundleEffectsDigest(tx: TxV7, e: MapEntry, rec: Rec, external?: ExternalDigests): Uint8Array {
  if (e.bundleVariant === 0) {
    if (e.bundleType === 0 && tx.transparent) return transparentEffects(tx.transparent, rec);
    if (e.bundleType === 1 && tx.coinbase) return rec('coinbase_effects_digest', H(P('ZTxIdCoinbasHash'), tx.coinbase.raw));
    if (e.bundleType === 2 && tx.sapling) return saplingEffects(tx.sapling, rec);
    if (e.bundleType === 3 && tx.orchard) return orchardEffects(tx.orchard, ORCHARD_PERS, 'orchard', rec);
    if (e.bundleType === 4 && tx.ironwood) return orchardEffects(tx.ironwood, IRONWOOD_PERS, 'ironwood', rec);
  }
  const d = external?.get(`${e.bundleType}:${e.bundleVariant}`);
  if (!d) throw new Error(`unknown bundle (${e.bundleType}, ${e.bundleVariant}): its bundle_effects_digest must be supplied`);
  return d;
}

export function txidV7(tx: TxV7, external?: ExternalDigests): DigestTree {
  const { nodes, rec } = recorder();
  const header = rec('header_digest', H(P('ZTxIdHeadersH_v7'), tx.headerRaw));
  const vpd = rec('value_pool_deltas_digest', H(P('ZTxIdVPDeltaHash'),
    ...tx.valuePoolDeltas.map((d) => concat(tag(d.bundleType, d.bundleVariant), i64le(d.value)))));
  const effects = rec('effects_bundles_digest', H(P('ZTxIdEffBnd_Hash'),
    ...tx.effects.map((e) => concat(tag(e.bundleType, e.bundleVariant), bundleEffectsDigest(tx, e, rec, external)))));
  const digest = rec('txid_digest', H(concat(enc.encode('ZcashTxHash_'), u32le(tx.consensusBranchId)), header, vpd, effects));
  return { digest, nodes };
}

function bundleAuthDigest(tx: TxV7, a: MapEntry, rec: Rec, external?: ExternalDigests): Uint8Array {
  if (a.bundleVariant === 0) {
    const t = tx.transparent;
    if (a.bundleType === 0 && t?.auth) {
      const pq = rec('pq_auth_digest', H(P('ZTxAuthPqTrnHash'), t.auth.pqAuthRaw));
      return rec('transparent_auth_digest', H(P('ZTxAuthTransH_v7'), ...t.auth.inputs.flatMap((i) => [i.sighashInfo.field, i.scriptSig]), pq));
    }
    const s = tx.sapling;
    if (a.bundleType === 2 && s?.auth) {
      const x = s.auth;
      return rec('sapling_auth_digest', H(P('ZTxAuthSapliH_v7'), ...(x.anchor ? [x.anchor] : []), ...x.spendProofs,
        ...x.spendAuthSigs.map((g) => g.field), ...x.outputProofs, x.bindingSig.field));
    }
    for (const [b, t2, pers, name] of [[tx.orchard, 3, ORCHARD_PERS, 'orchard'], [tx.ironwood, 4, IRONWOOD_PERS, 'ironwood']] as const) {
      if (a.bundleType === t2 && b?.auth) {
        const x = b.auth;
        return rec(`${name}_auth_digest`, H(P(pers.auth), x.anchor, x.proofs, ...x.spendAuthSigs.map((g) => g.field), x.bindingSig.field));
      }
    }
  }
  const d = external?.get(`${a.bundleType}:${a.bundleVariant}`);
  if (!d) throw new Error(`unknown bundle (${a.bundleType}, ${a.bundleVariant}): its bundle_auth_digest must be supplied`);
  return d;
}

export function authV7(tx: TxV7, external?: ExternalDigests): DigestTree {
  const { nodes, rec } = recorder();
  const bundles = rec('auth_bundles_digest', H(P('ZTxAuthBnd__Hash'),
    ...tx.auths.map((a) => concat(tag(a.bundleType, a.bundleVariant), bundleAuthDigest(tx, a, rec, external)))));
  const digest = rec('auth_digest', H(concat(enc.encode('ZTxAuthHash_'), u32le(tx.consensusBranchId)), bundles));
  return { digest, nodes };
}

// ---------- variant 0 signature digests ----------
export interface SpentCoins {
  legacy: Array<{ value: bigint; scriptPubKey: Uint8Array /* raw, no prefix */ }>;
  pq: Array<{ value: bigint; format: number; scheme: number; commitment: Uint8Array }>;
}
export type Signer =
  | { kind: 'transparent'; index: number }
  | { kind: 'pq'; index: number }
  | { kind: 'spend'; bundleType: 2 | 3 | 4 | number; index: number }
  | { kind: 'binding'; bundleType: 2 | 3 | 4 | number };

export function sighashV7(tx: TxV7, spent: SpentCoins, signer: Signer, external?: ExternalDigests): DigestTree {
  const { nodes, rec } = recorder();
  const t = tx.transparent;
  const nLegacy = t?.inputs.length ?? 0;
  const nPq = t?.pqInputs.length ?? 0;
  if (spent.legacy.length !== nLegacy) throw new Error(`spent legacy coins: got ${spent.legacy.length}, need ${nLegacy}`);
  if (spent.pq.length !== nPq) throw new Error(`spent PQ coins: got ${spent.pq.length}, need ${nPq}`);

  const txid = rec('txid_digest', txidV7(tx, external).digest);
  const amounts = rec('amounts_sig_digest', H(P('ZTxTrAmountsHash'), ...spent.legacy.map((c) => i64le(c.value))));
  const scripts = rec('scriptpubkeys_sig_digest', H(P('ZTxTrScriptsHash'),
    ...spent.legacy.flatMap((c) => [compactSize(c.scriptPubKey.length), c.scriptPubKey])));
  const pqCoin = (c: SpentCoins['pq'][number]) => concat(i64le(c.value), Uint8Array.of(c.format, c.scheme), c.commitment);
  const pqSpent = rec('pq_spent_outputs_digest', H(P('ZTxPqSpentOutHsh'), ...spent.pq.map(pqCoin)));

  let bundleType: number;
  let info: SighashInfo;
  let context: Uint8Array;
  switch (signer.kind) {
    case 'transparent': {
      const i = signer.index;
      if (!t?.auth || i < 0 || i >= nLegacy) throw new Error(`no legacy transparent input ${i}`);
      const c = spent.legacy[i];
      bundleType = 0; info = t.auth.inputs[i].sighashInfo;
      context = concat(t.inputs[i].prevout, i64le(c.value), compactSize(c.scriptPubKey.length), c.scriptPubKey, t.inputs[i].sequence, u16le(i));
      break;
    }
    case 'pq': {
      const i = signer.index;
      if (!t?.auth || i < 0 || i >= nPq) throw new Error(`no PQ input ${i}`);
      bundleType = 0; info = t.auth.pqInputs[i].sighashInfo;
      context = concat(P('ZTxPqSigContext_'), t.pqInputs[i].prevout, pqCoin(spent.pq[i]), t.pqInputs[i].sequence, u16le(i));
      break;
    }
    case 'spend':
    case 'binding': {
      bundleType = signer.bundleType;
      const b = bundleType === 2 ? tx.sapling : bundleType === 3 ? tx.orchard : bundleType === 4 ? tx.ironwood : null;
      if (!b?.auth) throw new Error(`no authorized shielded bundle of type ${bundleType}`);
      if (signer.kind === 'binding') { info = b.auth.bindingSig.sighashInfo; context = new Uint8Array(); break; }
      const sigs = b.auth.spendAuthSigs;
      if (signer.index < 0 || signer.index >= sigs.length) throw new Error(`no spend ${signer.index} in bundle ${bundleType}`);
      info = sigs[signer.index].sighashInfo; context = u16le(signer.index);
      break;
    }
  }
  if (info.variant !== 0) throw new Error(`sighash variant ${info.variant} is not defined for v7 bundle ${bundleType}`);
  rec('signature_context', context);
  const digest = rec('signature_digest', H(P('ZcashSigHash_v7_'), Uint8Array.of(0), txid, amounts, scripts, pqSpent,
    tag(bundleType, 0), context));
  return { digest, nodes };
}
