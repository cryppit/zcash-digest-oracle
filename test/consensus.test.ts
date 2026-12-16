import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex } from '../src/bytes.ts';
import { parseV7 } from '../src/v7.ts';
import { checkConsensusV7, verdictV7 } from '../src/consensus.ts';

function load(name: string): Record<string, unknown>[] {
  const rows = JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url), 'utf8')) as unknown[][];
  const cols = (rows[1][0] as string).split(', ');
  return rows.slice(2).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])));
}
const rules = (hex: string, ctx = {}) => checkConsensusV7(parseV7(fromHex(hex)), ctx).map((v) => v.rule);

// Each consensus-stage invalid vector, and the rule that must reject it.
const EXPECTED: Record<string, string> = {
  transparent_inputs_without_auth: 'transparent-auth-required',
  transparent_undefined_sighash_variant: 'sighash-variant-undefined',
  sapling_effects_without_auth: 'shielded-auth-required',
  orchard_cross_address_flag: 'orchard-cross-address',
  orchard_effects_without_auth: 'shielded-auth-required',
  orchard_deposit: 'orchard-balance-negative',
  coinbase_lockbox_unassigned: 'lockbox-unassigned',
  coinbase_spends_transparent_input: 'coinbase-transparent-input',
  coinbase_sapling_spend: 'coinbase-sapling-spend',
  coinbase_ironwood_enable_spends: 'coinbase-enable-spends',
  coinbase_negative_fee: 'fee-sign',
  value_pool_deltas_unbalanced: 'deltas-unbalanced',
  non_coinbase_positive_fee: 'fee-sign',
  sapling_delta_without_effect: 'delta-without-effect',
};

const consensusVectors = load('zip_0248_invalid').filter((v) => v.stage === 'consensus');

test('every consensus-stage invalid vector has an expected rule here', () => {
  assert.deepEqual(consensusVectors.map((v) => v.name).sort(), Object.keys(EXPECTED).sort());
});

for (const v of consensusVectors) {
  test(`consensus: ${v.name} violates ${EXPECTED[v.name as string]}`, () => {
    assert.ok(rules(v.tx as string).includes(EXPECTED[v.name as string]), `got ${JSON.stringify(rules(v.tx as string))}`);
  });
}

for (const v of load('zip_0248_tx').concat(load('zip_0248_pq'))) {
  test(`valid vector ${(v.scenario ?? v.name) as string} has no stateless violations`, () => {
    assert.deepEqual(rules(v.tx as string), []);
  });
}

for (const v of load('zip_0248_parser')) {
  test(`parser vector ${v.name}: parses but consensus rejects (nu8_consensus_accepts = false)`, () => {
    const verdict = verdictV7(fromHex(v.tx as string));
    assert.equal(verdict.parsed, true);
    assert.equal(verdict.accepted, v.nu8_consensus_accepts);
    assert.ok(verdict.violations.some((x) => x.rule === 'unregistered-bundle'));
  });
}

test('verdict reports the stage at which a bad transaction fails', () => {
  const inv = load('zip_0248_invalid');
  const byName = (n: string) => fromHex(inv.find((v) => v.name === n)!.tx as string);
  assert.equal(verdictV7(byName('header_foverwintered_unset')).stage, 'parse');
  assert.equal(verdictV7(byName('orchard_wrong_proof_size')).stage, 'parse');
  assert.equal(verdictV7(byName('value_pool_deltas_unbalanced')).stage, 'consensus');
  const ok = load('zip_0248_tx')[0];
  const good = verdictV7(fromHex(ok.tx as string));
  assert.equal(good.accepted, true);
  assert.equal(good.stage, 'accepted');
  assert.equal(good.txid.length, 64);
});

// Chain-context rules: checked only when the caller supplies the block's values.
const coinbase = load('zip_0248_tx').find((v) => v.scenario === 'coinbase_fees_lockbox')!;
test('coinbase context: matching height, subsidy and deposits pass; each mismatch is reported', () => {
  const tx = parseV7(fromHex(coinbase.tx as string));
  const cb = tx.coinbase!;
  const deposits = new Map(cb.lockboxDeposits.map((d) => [d.id, d.value]));
  const ok = { height: cb.blockHeight, blockSubsidy: cb.blockSubsidy, lockboxDeposits: deposits };
  assert.deepEqual(checkConsensusV7(tx, ok).map((v) => v.rule), []);
  assert.ok(checkConsensusV7(tx, { ...ok, height: cb.blockHeight + 1 }).some((v) => v.rule === 'coinbase-height'));
  assert.ok(checkConsensusV7(tx, { ...ok, blockSubsidy: cb.blockSubsidy + 1n }).some((v) => v.rule === 'coinbase-subsidy'));
  const missing = new Map(deposits); missing.set(1, 5n);
  assert.ok(checkConsensusV7(tx, { ...ok, lockboxDeposits: missing }).some((v) => v.rule === 'coinbase-lockbox-deposits'));
});

test('coinbase delta = subsidy - deposits - NSM fee contribution, when the contribution is supplied', () => {
  const tx = parseV7(fromHex(coinbase.tx as string));
  const cb = tx.coinbase!;
  const delta = tx.valuePoolDeltas.find((d) => d.bundleType === 1)?.value ?? 0n;
  const deposits = cb.lockboxDeposits.reduce((s, d) => s + d.value, 0n);
  const nsm = cb.blockSubsidy - deposits - delta;
  assert.deepEqual(checkConsensusV7(tx, { nsmFeeContribution: nsm }).map((v) => v.rule), []);
  assert.ok(checkConsensusV7(tx, { nsmFeeContribution: nsm + 1n }).some((v) => v.rule === 'coinbase-delta'));
});

test('transparent delta = spent inputs - outputs, when the spent coins are supplied', () => {
  const v = load('zip_0248_tx').find((x) => x.scenario === 'transparent_2in_3out')!;
  const tx = parseV7(fromHex(v.tx as string));
  const t = tx.transparent!;
  const outs = t.outputs.reduce((s, o) => s + new DataView(o.value.buffer, o.value.byteOffset, 8).getBigInt64(0, true), 0n);
  const delta = tx.valuePoolDeltas.find((d) => d.bundleType === 0)?.value ?? 0n;
  const inputsTotal = delta + outs;
  const spent = { legacy: [{ value: inputsTotal - 1n, scriptPubKey: new Uint8Array() }, { value: 1n, scriptPubKey: new Uint8Array() }], pq: [] };
  // The vector's scriptSigs are random bytes and these coins have empty scripts, so only the delta rule is in scope.
  assert.ok(!checkConsensusV7(tx, { spent }).some((x) => x.rule === 'transparent-delta'));
  spent.legacy[1].value = 2n;
  assert.ok(checkConsensusV7(tx, { spent }).some((x) => x.rule === 'transparent-delta'));
});

// Rules with no official vector: hand-built transactions and edited parses.
const cs = (n: number) => (n < 0xfd ? n.toString(16).padStart(2, '0') : 'fd' + (n & 0xff).toString(16).padStart(2, '0') + (n >> 8).toString(16).padStart(2, '0'));
const i64h = (v: bigint) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, v, true); return Buffer.from(b).toString('hex'); };
const HEADER = '07000080' + '20a38787' + '9230e142' + '00000000';
function build(deltas: Array<[number, bigint]>, effects: Array<[number, string]>, auths: Array<[number, string]>): string {
  const map = (m: Array<[number, string]>) => cs(m.length) + m.map(([t, d]) => cs(t) + '00' + cs(d.length / 2) + d).join('');
  return HEADER + cs(deltas.length) + deltas.map(([t, v]) => cs(t) + '00' + i64h(v)).join('') + map(effects) + map(auths);
}
const PREVOUT = '01'.repeat(32) + '00000000';
const OUT_1000 = i64h(1000n) + '00';

test('built: a transaction with outputs but no inputs violates the input-side condition', () => {
  const tx = build([[0, -1000n], [5, 1000n]], [[0, '00' + '01' + OUT_1000 + '00' + '00']], []);
  assert.ok(rules(tx).includes('no-inputs'));
});

test('built: a transaction with an input but no outputs violates only the output-side condition', () => {
  const tx = build([[0, 1000n], [5, -1000n]], [[0, '01' + PREVOUT + 'ffffffff' + '00' + '00' + '00' + '00000000']], [[0, '0100' + '00']]);
  assert.deepEqual(rules(tx), ['no-outputs']);
});

test('built: a PQ output with an undefined (format, scheme) pair is rejected; (0, 1) is accepted', () => {
  const pq = (scheme: string) => build([[0, 1000n], [5, -1000n]],
    [[0, '01' + PREVOUT + 'ffffffff' + '00' + '00' + '01' + i64h(1000n) + '00' + scheme + '22'.repeat(32) + '00000000']], [[0, '0100' + '00']]);
  assert.ok(rules(pq('02')).includes('pq-output-undefined-scheme'));
  assert.ok(!rules(pq('01')).includes('pq-output-undefined-scheme'));
});

test('built: a negative transparent output value is out of range', () => {
  const tx = build([[0, 1001n], [5, -1001n]], [[0, '01' + PREVOUT + 'ffffffff' + '01' + i64h(-1n) + '00' + '00' + '00' + '00000000']], [[0, '0100' + '00']]);
  assert.ok(rules(tx).includes('output-value-range'));
});

const byScenario = (n: string) => parseV7(fromHex(load('zip_0248_tx').find((v) => v.scenario === n)!.tx as string));

test('edited: an Orchard-protocol bundle with neither enableSpends nor enableOutputs is rejected', () => {
  const tx = byScenario('orchard_2actions');
  assert.ok(checkConsensusV7({ ...tx, orchard: { ...tx.orchard!, flags: 0 } }).some((v) => v.rule === 'orchard-protocol-flags'));
});

test('edited: a shielded balancing value beyond MAX_MONEY is out of range', () => {
  const tx = byScenario('orchard_2actions');
  const big = 2_100_000_000_000_001n;
  const deltas = tx.valuePoolDeltas.map((d) => (d.bundleType === 3 ? { ...d, value: big } : d));
  assert.ok(checkConsensusV7({ ...tx, valuePoolDeltas: deltas }).some((v) => v.rule === 'balance-range'));
});

test('edited: a coinbase with Orchard-pool actions is rejected (NU6.3 onward)', () => {
  const cb = byScenario('coinbase_shielded_outputs');
  const orch = byScenario('orchard_2actions');
  const effects = [...cb.effects, orch.effects.find((e) => e.bundleType === 3)!].sort((a, b) => a.bundleType - b.bundleType);
  assert.ok(checkConsensusV7({ ...cb, orchard: orch.orchard, effects }).some((v) => v.rule === 'coinbase-orchard-actions'));
});

test('a registered bundle type in a map its registry column forbids is rejected', () => {
  // Fee bundle (type 5) carrying effecting data.
  const tx = build([[0, 1000n], [5, -1000n]], [[0, '01' + PREVOUT + 'ffffffff' + '01' + OUT_1000 + '00' + '00' + '00000000'], [5, 'aa']], [[0, '0100' + '00']]);
  assert.ok(rules(tx).includes('bundle-not-allowed-in-map'));
});

// Expiry (ZIP 203 and the protocol spec's NU5 coinbase rule; ZIP 248 keeps nExpiryHeight as a common field).
const u32h = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return Buffer.from(b).toString('hex'); };
const withExpiry = (hex: string, n: number) => hex.slice(0, 24) + u32h(n) + hex.slice(32);
const SPEND_1000 = build([[0, 1000n], [5, -1000n]], [[0, '01' + PREVOUT + 'ffffffff' + '01' + OUT_1000 + '00' + '00' + '00000000']], [[0, '0100' + '00']]);

test('expiry: a non-coinbase expiry height above 499999999 is rejected; 499999999 is accepted', () => {
  assert.deepEqual(rules(SPEND_1000), []);
  assert.deepEqual(rules(withExpiry(SPEND_1000, 499_999_999)), []);
  assert.ok(rules(withExpiry(SPEND_1000, 500_000_000)).includes('expiry-range'));
});

test('expiry: with a height, a transaction past its nonzero expiry height is expired; at it, or with 0, it is not', () => {
  const tx = withExpiry(SPEND_1000, 3_500_000);
  assert.ok(rules(tx, { height: 3_500_001 }).includes('tx-expired'));
  assert.deepEqual(rules(tx, { height: 3_500_000 }), []);
  assert.deepEqual(rules(SPEND_1000, { height: 3_500_001 }), []);
});

test('expiry: a coinbase expiry height must equal its block height, and the 499999999 bound does not apply', () => {
  const hex = coinbase.tx as string;
  const h = parseV7(fromHex(hex)).coinbase!.blockHeight;
  assert.ok(!rules(hex).includes('coinbase-expiry'));
  assert.ok(rules(withExpiry(hex, h + 1)).includes('coinbase-expiry'));
  const big = rules(withExpiry(hex, 600_000_000));
  assert.ok(big.includes('coinbase-expiry') && !big.includes('expiry-range'));
  assert.ok(!rules(hex, { height: h }).includes('tx-expired'));
});
