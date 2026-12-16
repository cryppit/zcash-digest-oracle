import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { describe, type SpentJson } from '../tools/describe.ts';

// The command-line tool the README shows: one raw transaction in, its version, txid as explorers show it, digests and
// (for v7) the verdict out; with the spent coins, the signatures too.
const v5 = (JSON.parse(readFileSync(new URL('../vectors/mainnet_v5.json', import.meta.url), 'utf8')) as { rows: Array<{ txid: string; tx: string }> }).rows[0];
const tn = JSON.parse(readFileSync(new URL('../vectors/testnet_pq.json', import.meta.url), 'utf8')) as {
  transactions: Array<{ txid: string; hex: string }>; prevouts: Array<{ txid: string; hex: string }>;
};
const pqTx = tn.transactions.find((t) => t.txid.startsWith('b409d43e'))!;

test('describe: a Mainnet v5 transaction gives its explorer txid', () => {
  const d = describe(v5.tx);
  assert.equal(d.version, 5);
  assert.equal(d.txid, v5.txid);
  assert.equal(d.authDigest.length, 64);
});

test('describe: a Testnet v7 PQ spend without its spent coins is accepted, with the signatures listed as unchecked', () => {
  const d = describe(pqTx.hex);
  assert.equal(d.version, 7);
  assert.equal(d.txid, pqTx.txid);
  assert.equal(d.verdict?.stage, 'accepted');
  assert.equal(d.verdict?.txid, pqTx.txid); // verdictV7 gives the txid as explorers show it
  assert.ok(d.verdict?.unchecked.some((u) => u.includes('PQ input signatures')));
});

test('describe: with the spent coins, its Bonsai signature is checked; a wrong coin value is a violation', () => {
  // The coin it spends: output 0 of its only PQ input's prevout, read from the fixture.
  const spent: SpentJson = JSON.parse(execFileSync('node', [new URL('../tools/describe.ts', import.meta.url).pathname, '--spent-for', pqTx.hex,
    ...tn.prevouts.flatMap((p) => ['--prevout', p.hex]), ...tn.transactions.flatMap((p) => ['--prevout', p.hex])], { maxBuffer: 1 << 26 }).toString());
  assert.equal(spent.pq.length, 1);
  const ok = describe(pqTx.hex, spent);
  assert.deepEqual(ok.verdict?.violations, []);
  assert.ok(!ok.verdict?.unchecked.some((u) => /PQ|signature/.test(u)));
  const bad = describe(pqTx.hex, { ...spent, pq: [{ ...spent.pq[0], value: String(BigInt(spent.pq[0].value) + 1n) }] });
  assert.ok(bad.verdict?.violations.some((v) => v.rule === 'pq-spend-failed'));
});
