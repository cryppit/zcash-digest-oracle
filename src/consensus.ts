// v7 consensus checks (ZIP 248 'Consensus Rules', the NU6.3 rules of ZIP 229 that apply to v7, and ZIP 273).
// Stateless rules need only the transaction. Chain-context rules run only for the values the caller supplies.
// Signatures are checked when the spent coins are supplied (empty lists for a transaction without transparent inputs):
// every legacy transparent input through the script interpreter (P2PKH, multisig, P2SH, HTLC/CLTV and any other
// script; with the SIGHASH_ALL hash_type rule), every PQ input (ZIP 273 body and Bonsai signatures, src/pq.ts), and the
// binding and spend authorization signatures of the Sapling,
// Orchard and Ironwood bundles. Not checked here: proofs, coin existence and coin kinds, lock time, and block-level rules (fee totals across a
// block, coinbase position). verdictV7 lists what it skipped.
import { encodingViolations } from './encoding.ts';
import { parseV7, txidV7, type OrchardBundleV7, type SpentCoins, type TxV7 } from './v7.ts';
import { toHex } from './bytes.ts';
import { checkTransparentSignaturesV7 } from './transparent.ts';
import { checkSaplingV7 } from './sapling.ts';
import { checkOrchardV7 } from './orchard.ts';

const MAX_MONEY = 2_100_000_000_000_000n;
const ASSIGNED_LOCKBOXES = new Set([0, 1]); // Lockbox Identifier Registry
const T = { transparent: 0, coinbase: 1, sapling: 2, orchard: 3, ironwood: 4, fee: 5, nsm: 6 } as const;

/** Which maps each registered v7 bundle type may appear in (registry table, ZIP 248). */
const REGISTRY: Record<number, { deltas: boolean; effects: boolean; auths: boolean }> = {
  0: { deltas: true, effects: true, auths: true },
  1: { deltas: true, effects: true, auths: false },
  2: { deltas: true, effects: true, auths: true },
  3: { deltas: true, effects: true, auths: true },
  4: { deltas: true, effects: true, auths: true },
  5: { deltas: true, effects: false, auths: false },
  6: { deltas: true, effects: false, auths: false },
};

export interface ChainContext {
  /** (bundleType, variant) pairs active in the block's epoch, as "type:variant". Default: all registered (NU8). */
  activeBundles?: Set<string>;
  height?: number;
  blockSubsidy?: bigint;
  /** LockboxDeposit(id, height) for every assigned id with a nonzero deposit. */
  lockboxDeposits?: Map<number, bigint>;
  nsmFeeContribution?: bigint;
  /** The coins spent by the transparent inputs, for the transparent value pool delta. */
  spent?: SpentCoins;
}

export interface Violation { rule: string; detail: string }

const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true);

export function checkConsensusV7(tx: TxV7, ctx: ChainContext = {}): Violation[] {
  return consensusReport(tx, ctx).violations;
}

function consensusReport(tx: TxV7, ctx: ChainContext): { violations: Violation[]; unchecked: string[] } {
  const out: Violation[] = [];
  const unchecked: string[] = [];
  const bad = (rule: string, detail: string) => out.push({ rule, detail });
  // Encoding validity first (src/encoding.ts): Zebra rejects these while parsing, before any consensus rule.
  out.push(...encodingViolations(tx));
  const delta = (t: number) => tx.valuePoolDeltas.find((d) => d.bundleType === t)?.value ?? 0n;
  const hasEffect = (t: number) => tx.effects.some((e) => e.bundleType === t);
  const hasAuth = (t: number) => tx.auths.some((e) => e.bundleType === t);
  const isCoinbase = hasEffect(T.coinbase);

  // Bundle availability and the registry's map columns.
  const active = ctx.activeBundles ?? new Set(Object.keys(REGISTRY).map((t) => `${t}:0`));
  for (const [map, entries] of [['deltas', tx.valuePoolDeltas], ['effects', tx.effects], ['auths', tx.auths]] as const) {
    for (const e of entries) {
      const key = `${e.bundleType}:${e.bundleVariant}`;
      const reg = e.bundleVariant === 0 ? REGISTRY[e.bundleType] : undefined;
      if (!reg) bad('unregistered-bundle', `(${key}) in ${map} is not registered for v7`);
      else if (!active.has(key)) bad('inactive-bundle', `(${key}) is not active in this epoch`);
      else if (!reg[map]) bad('bundle-not-allowed-in-map', `bundle type ${e.bundleType} may not appear in ${map}`);
    }
  }

  // Bundle-local rules.
  for (const d of tx.valuePoolDeltas) {
    if (d.bundleVariant === 0 && d.bundleType <= T.ironwood && !hasEffect(d.bundleType)) {
      bad('delta-without-effect', `value pool delta for bundle type ${d.bundleType} has no effecting bundle`);
    }
  }
  const t = tx.transparent;
  if (t) {
    const nIn = t.inputs.length + t.pqInputs.length;
    if (nIn > 0 && !hasAuth(T.transparent)) bad('transparent-auth-required', `${nIn} transparent inputs but no authorizing bundle`);
    t.outputs.forEach((o, i) => {
      const v = le64(o.value);
      if (v < 0n || v > MAX_MONEY) bad('output-value-range', `transparent output ${i} value ${v}`);
    });
    t.pqOutputs.forEach((o, i) => {
      if (!(o.format === 0 && o.scheme === 1)) bad('pq-output-undefined-scheme', `PQ output ${i} has (format ${o.format}, scheme ${o.scheme})`);
      if (o.value < 0n || o.value > MAX_MONEY) bad('output-value-range', `PQ output ${i} value ${o.value}`);
    });
  }
  const sighashInfos = [
    ...(t?.auth ? [...t.auth.inputs, ...t.auth.pqInputs].map((a) => ['transparent', a.sighashInfo] as const) : []),
    ...(tx.sapling?.auth ? [...tx.sapling.auth.spendAuthSigs, tx.sapling.auth.bindingSig].map((s) => ['Sapling', s.sighashInfo] as const) : []),
    ...([['Orchard', tx.orchard], ['Ironwood', tx.ironwood]] as const).flatMap(([n, b]) =>
      b?.auth ? [...b.auth.spendAuthSigs, b.auth.bindingSig].map((s) => [n, s.sighashInfo] as const) : []),
  ];
  for (const [pool, info] of sighashInfos) {
    if (info.variant !== 0) bad('sighash-variant-undefined', `${pool} sighashInfo specifies variant ${info.variant}; only 0 is defined`);
  }
  for (const [name, type] of [['Sapling', T.sapling], ['Orchard', T.orchard], ['Ironwood', T.ironwood]] as const) {
    if (hasEffect(type) && !hasAuth(type)) bad('shielded-auth-required', `${name} effecting bundle has no authorizing bundle`);
  }
  const s = tx.sapling;
  if (s && (s.spends.length >= 65536 || s.outputs.length >= 65536)) bad('count-limit', 'Sapling spends or outputs not below 2^16');
  for (const [name, b] of [['Orchard', tx.orchard], ['Ironwood', tx.ironwood]] as const) {
    if (!b) continue;
    if (b.actions.length >= 65536) bad('count-limit', `${name} actions not below 2^16`);
    if ((b.flags & 0x03) === 0) bad('orchard-protocol-flags', `${name} bundle has neither enableSpends nor enableOutputs`);
  }
  if (tx.orchard && (tx.orchard.flags & 0x04) !== 0) bad('orchard-cross-address', 'enableCrossAddress is set in an Orchard bundle');

  if (isCoinbase) {
    if (t && t.inputs.length + t.pqInputs.length > 0) bad('coinbase-transparent-input', 'coinbase transaction spends transparent outputs');
    if (s && s.spends.length > 0) bad('coinbase-sapling-spend', 'coinbase transaction has Sapling spends');
    if (tx.orchard) bad('coinbase-orchard-actions', 'coinbase transaction has Orchard-pool actions');
    for (const [name, b] of [['Orchard', tx.orchard], ['Ironwood', tx.ironwood]] as const) {
      if (b && (b.flags & 0x01) !== 0) bad('coinbase-enable-spends', `enableSpends is set in the ${name} bundle of a coinbase`);
    }
    for (const d of tx.coinbase?.lockboxDeposits ?? []) {
      if (!ASSIGNED_LOCKBOXES.has(d.id)) bad('lockbox-unassigned', `lockboxId ${d.id} is not assigned`);
    }
  }

  // Expiry (ZIP 203; protocol spec from NU5). A coinbase expiry must equal the block height, and so its own
  // blockHeight field; with a supplied height, coinbase-height covers the rest.
  if (isCoinbase) {
    const h = tx.coinbase?.blockHeight;
    if (h !== undefined && tx.expiryHeight !== h) bad('coinbase-expiry', `coinbase nExpiryHeight ${tx.expiryHeight} != blockHeight ${h}`);
  } else {
    if (tx.expiryHeight > 499_999_999) bad('expiry-range', `nExpiryHeight ${tx.expiryHeight} above 499999999`);
    if (ctx.height !== undefined && tx.expiryHeight !== 0 && ctx.height > tx.expiryHeight) {
      bad('tx-expired', `height ${ctx.height} is past nExpiryHeight ${tx.expiryHeight}`);
    }
  }

  // Shielded balance ranges and the NU6.3 Orchard rule.
  for (const [name, type] of [['Sapling', T.sapling], ['Orchard', T.orchard], ['Ironwood', T.ironwood]] as const) {
    const v = delta(type);
    if (v < -MAX_MONEY || v > MAX_MONEY) bad('balance-range', `${name} balancing value ${v} outside ±MAX_MONEY`);
  }
  if (delta(T.orchard) < 0n) bad('orchard-balance-negative', `Orchard balancing value ${delta(T.orchard)} is negative`);

  // Cross-bundle rules.
  const fee = delta(T.fee);
  if (isCoinbase && fee < 0n) bad('fee-sign', `coinbase fee entry ${fee} is negative`);
  if (!isCoinbase && fee > 0n) bad('fee-sign', `non-coinbase fee entry ${fee} is positive`);
  const sum = tx.valuePoolDeltas.reduce((a, d) => a + d.value, 0n);
  if (sum !== 0n) bad('deltas-unbalanced', `value pool deltas sum to ${sum}`);

  // Input-side and output-side conditions (effectiveVersion >= 6).
  const enabled = (b: OrchardBundleV7 | null, bit: number) => b !== null && b.actions.length > 0 && (b.flags & bit) !== 0;
  const inputSide = isCoinbase || (t !== null && t.inputs.length + t.pqInputs.length > 0) || (s !== null && s.spends.length > 0)
    || enabled(tx.orchard, 0x01) || enabled(tx.ironwood, 0x01);
  const outputSide = (t !== null && t.outputs.length + t.pqOutputs.length > 0) || (s !== null && s.outputs.length > 0)
    || enabled(tx.orchard, 0x02) || enabled(tx.ironwood, 0x02) || delta(T.nsm) < 0n;
  if (!inputSide) bad('no-inputs', 'no input-side condition is satisfied');
  if (!outputSide) bad('no-outputs', 'no output-side condition is satisfied');

  // Chain-context rules, each only when its value is supplied.
  const cb = tx.coinbase;
  if (cb && ctx.height !== undefined && cb.blockHeight !== ctx.height) bad('coinbase-height', `blockHeight ${cb.blockHeight} != ${ctx.height}`);
  if (cb && ctx.blockSubsidy !== undefined && cb.blockSubsidy !== ctx.blockSubsidy) bad('coinbase-subsidy', `blockSubsidy ${cb.blockSubsidy} != ${ctx.blockSubsidy}`);
  if (cb && ctx.lockboxDeposits) {
    const want = [...ctx.lockboxDeposits].filter(([, v]) => v !== 0n).sort(([a], [b]) => a - b);
    const got = cb.lockboxDeposits.map((d) => [d.id, d.value] as const);
    if (JSON.stringify(got.map(([i, v]) => [i, String(v)])) !== JSON.stringify(want.map(([i, v]) => [i, String(v)]))) {
      bad('coinbase-lockbox-deposits', 'mLockboxDeposits does not match LockboxDeposit(id, height)');
    }
  }
  if (cb && ctx.nsmFeeContribution !== undefined) {
    const expected = cb.blockSubsidy - cb.lockboxDeposits.reduce((a, d) => a + d.value, 0n) - ctx.nsmFeeContribution;
    if (delta(T.coinbase) !== expected) bad('coinbase-delta', `coinbase delta ${delta(T.coinbase)} != ${expected}`);
  }
  if (t && ctx.spent) {
    const ins = [...ctx.spent.legacy, ...ctx.spent.pq].reduce((a, c) => a + c.value, 0n);
    const outs = t.outputs.reduce((a, o) => a + le64(o.value), 0n) + t.pqOutputs.reduce((a, o) => a + o.value, 0n);
    if (delta(T.transparent) !== ins - outs) bad('transparent-delta', `transparent delta ${delta(T.transparent)} != inputs ${ins} - outputs ${outs}`);
  }

  // Signatures and what is left unchecked. Legacy and PQ inputs both: a transaction may have only PQ inputs.
  if (t && t.inputs.length + t.pqInputs.length > 0) {
    if (ctx.spent) {
      const sigs = checkTransparentSignaturesV7(tx, ctx.spent);
      out.push(...sigs.violations);
      unchecked.push(...sigs.unchecked);
    } else {
      if (t.inputs.length > 0) unchecked.push('transparent signatures (no spent coins supplied)');
      if (t.pqInputs.length > 0) unchecked.push(`PQ input signatures (${t.pqInputs.length})`);
    }
  }
  if (t && t.inputs.length + t.pqInputs.length > 0) unchecked.push('that the spent coins exist and are unspent');
  if (s?.auth) {
    if (ctx.spent) {
      const sap = checkSaplingV7(tx, ctx.spent);
      out.push(...sap.violations);
      unchecked.push(...sap.unchecked);
    } else {
      unchecked.push('Sapling binding and spend authorization signatures (no spent coins supplied)');
    }
  }
  for (const [name, pool] of [['Orchard', 'orchard'], ['Ironwood', 'ironwood']] as const) {
    if (!tx[pool]?.auth) continue;
    if (ctx.spent) {
      const r = checkOrchardV7(tx, ctx.spent, pool);
      out.push(...r.violations);
      unchecked.push(...r.unchecked);
    } else {
      unchecked.push(`${name} binding and spend authorization signatures (no spent coins supplied)`);
    }
  }
  if (s || tx.orchard || tx.ironwood) unchecked.push('proofs');
  return { violations: out, unchecked };
}

export interface VerdictV7 {
  parsed: boolean;
  stage: 'parse' | 'consensus' | 'accepted';
  accepted: boolean;
  error?: string;
  violations: Violation[];
  /** What this verdict did not check for this transaction (so 'accepted' means accepted by the checks that ran). */
  unchecked: string[];
  /** Hex txid as explorers and RPC show it (the hash's bytes reversed); empty if parsing failed or an unknown bundle needs a supplied digest. */
  txid: string;
}

/** One call for a differential run: where a transaction fails, why, and its txid if it has one. */
export function verdictV7(bytes: Uint8Array, ctx: ChainContext = {}): VerdictV7 {
  let tx: TxV7;
  try {
    parseV7(bytes, { decodeBundles: false });
    tx = parseV7(bytes);
  } catch (e) {
    return { parsed: false, stage: 'parse', accepted: false, error: (e as Error).message, violations: [], unchecked: [], txid: '' };
  }
  const { violations, unchecked } = consensusReport(tx, ctx);
  let txid = '';
  try { txid = toHex(txidV7(tx).digest.slice().reverse()); } catch { /* unknown bundle without a supplied digest */ }
  const accepted = violations.length === 0;
  return { parsed: true, stage: accepted ? 'accepted' : 'consensus', accepted, violations, unchecked, txid };
}
