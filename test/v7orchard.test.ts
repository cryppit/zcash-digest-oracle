import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pallas } from '@noble/curves/misc';
import { blake2b } from '@noble/hashes/blake2b';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseV7, sighashV7, type SpentCoins } from '../src/v7.ts';
import { checkConsensusV7, verdictV7 } from '../src/consensus.ts';
import { orchardGenerators, pallasToBytes } from '../src/orchard.ts';

// The official v7 vectors carry random value commitments, keys and signatures. Here we take orchard_2actions and
// ironwood_3actions_cross_address, put in value commitments that balance against the bundle's value pool delta and
// randomized keys we hold, sign over our variant 0 digests, and check them through the consensus layer.
const enc = new TextEncoder();
const q = pallas.CURVE.n;
const { G, V, R } = orchardGenerators();
const le = (x: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++, x >>= 8n) b[i] = Number(x & 0xffn); return b; };
const leInt = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const mod = (x: bigint) => ((x % q) + q) % q;
const cv = (v: bigint, rcv: bigint) => pallasToBytes(V.multiplyUnsafe(mod(v)).add(R.multiply(rcv)));

function sign(base: typeof G, sk: bigint, msg: Uint8Array): Uint8Array {
  const vk = pallasToBytes(base.multiply(sk));
  const nonce = 0x7654321n;
  const rBar = pallasToBytes(base.multiply(nonce));
  const c = leInt(blake2b(new Uint8Array([...rBar, ...vk, ...msg]), { dkLen: 64, personalization: enc.encode('Zcash_RedPallasH') })) % q;
  return new Uint8Array([...rBar, ...le(mod(nonce + c * sk))]);
}

const rows = JSON.parse(readFileSync(new URL('../vectors/zip_0248_tx.json', import.meta.url), 'utf8')) as unknown[][];
const cols = (rows[1][0] as string).split(', ');
const vecs = rows.slice(2).map((x) => Object.fromEntries(cols.map((c, i) => [c, x[i]])));
const NO_COINS: SpentCoins = { legacy: [], pq: [] };

type Pool = 'orchard' | 'ironwood';
const CASES: Array<[Pool, string, 3 | 4]> = [['orchard', 'orchard_2actions', 3], ['ironwood', 'ironwood_3actions_cross_address', 4]];

function signed(pool: Pool, scenario: string, bundleType: 3 | 4, opts: { balanceOff?: bigint; spendKey?: (i: number) => bigint } = {}): string {
  let hex = vecs.find((v) => v.scenario === scenario)!.tx as string;
  const tx0 = parseV7(fromHex(hex));
  const b0 = tx0[pool]!;
  const delta = tx0.valuePoolDeltas.find((d) => d.bundleType === bundleType)?.value ?? 0n;
  const n = b0.actions.length;
  // Net values: action 0 carries the pool balance plus 700 * (n - 1); the others carry -700 each.
  const vals = b0.actions.map((_, i) => (i === 0 ? delta + 700n * BigInt(n - 1) + (opts.balanceOff ?? 0n) : -700n));
  const rcv = b0.actions.map((_, i) => 1000n + BigInt(i));
  const ask = (i: number) => 5000n + BigInt(i);
  b0.actions.forEach((a, i) => {
    hex = hex.replace(toHex(a.cv), toHex(cv(vals[i], rcv[i])));
    hex = hex.replace(toHex(a.rk), toHex(pallasToBytes(G.multiply(ask(i)))));
  });
  const tx1 = parseV7(fromHex(hex));
  const a1 = tx1[pool]!.auth!;
  const bsk = mod(rcv.reduce((x, y) => x + y, 0n));
  hex = hex.replace(toHex(a1.bindingSig.signature), toHex(sign(R, bsk, sighashV7(tx1, NO_COINS, { kind: 'binding', bundleType }).digest)));
  a1.spendAuthSigs.forEach((s, i) => {
    const d = sighashV7(tx1, NO_COINS, { kind: 'spend', bundleType, index: i }).digest;
    hex = hex.replace(toHex(s.signature), toHex(sign(G, (opts.spendKey ?? ask)(i), d)));
  });
  return hex;
}

for (const [pool, scenario, type] of CASES) {
  const P = pool[0].toUpperCase() + pool.slice(1);

  test(`v7 ${P}: binding and spend authorization signatures verify when signatures are checked`, () => {
    const hex = signed(pool, scenario, type);
    assert.deepEqual(checkConsensusV7(parseV7(fromHex(hex)), { spent: NO_COINS }).map((v) => v.rule), []);
    const v = verdictV7(fromHex(hex), { spent: NO_COINS });
    assert.equal(v.accepted, true);
    assert.deepEqual(v.unchecked.filter((u) => /signature/i.test(u)), []);
  });

  test(`v7 ${P}: commitments that do not balance against the value pool delta fail the binding signature`, () => {
    const rules = checkConsensusV7(parseV7(fromHex(signed(pool, scenario, type, { balanceOff: 1n }))), { spent: NO_COINS }).map((v) => v.rule);
    assert.deepEqual(rules, [`${pool}-binding-signature`]);
  });

  test(`v7 ${P}: a spend authorization signature by a key other than rk is rejected for that action only`, () => {
    const rules = checkConsensusV7(parseV7(fromHex(signed(pool, scenario, type, { spendKey: (i) => 5000n + BigInt(i) + (i === 1 ? 1n : 0n) }))), { spent: NO_COINS });
    assert.deepEqual(rules.map((v) => v.rule), [`${pool}-spend-auth-signature`]);
    assert.match(rules[0].detail, /action 1/);
  });

  test(`v7 ${P}: without spent coins the signatures are not checked, and the verdict says so`, () => {
    const bad = fromHex(signed(pool, scenario, type, { balanceOff: 1n }));
    assert.deepEqual(checkConsensusV7(parseV7(bad)).map((v) => v.rule), []);
    assert.ok(verdictV7(bad).unchecked.some((u) => u.startsWith(`${P} binding and spend authorization signatures`)));
  });

  test(`v7 ${P}: the official vector's random signatures are rejected once signatures are checked`, () => {
    const hex = vecs.find((v) => v.scenario === scenario)!.tx as string;
    assert.ok(checkConsensusV7(parseV7(fromHex(hex)), { spent: NO_COINS }).some((v) => v.rule === `${pool}-binding-signature`));
  });
}

test('v7: Orchard and Ironwood binding digests differ (the bundle type is in the digest)', () => {
  const hex = vecs.find((v) => v.scenario === 'orchard_to_ironwood')!.tx as string;
  const tx = parseV7(fromHex(hex));
  assert.notDeepEqual(sighashV7(tx, NO_COINS, { kind: 'binding', bundleType: 3 }).digest, sighashV7(tx, NO_COINS, { kind: 'binding', bundleType: 4 }).digest);
});
