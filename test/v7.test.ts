import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseV7, txidV7, authV7, sighashV7, PERSONALIZATIONS_V7, type Signer, type SpentCoins } from '../src/v7.ts';

function load(name: string): Record<string, unknown>[] {
  const rows = JSON.parse(readFileSync(new URL(`../vectors/${name}.json`, import.meta.url), 'utf8')) as unknown[][];
  const cols = (rows[1][0] as string).split(', ');
  return rows.slice(2).map((r) => Object.fromEntries(cols.map((c, i) => [c, r[i]])));
}

function spentFrom(v: Record<string, unknown>, pqKey: string): SpentCoins {
  return {
    legacy: (v.amounts as number[]).map((a, i) => ({ value: BigInt(a), scriptPubKey: fromHex((v.script_pubkeys as string[])[i]) })),
    pq: ((v[pqKey] as string[] | undefined) ?? []).map((h) => {
      const b = fromHex(h);
      return { value: new DataView(b.buffer).getBigInt64(0, true), format: b[8], scheme: b[9], commitment: b.subarray(10, 42) };
    }),
  };
}

function signerFromLabel(label: string): Signer {
  const p = label.split(' ');
  if (p[0] === 't') return { kind: 'transparent', index: Number(p[1]) };
  if (p[0] === 'pq') return { kind: 'pq', index: Number(p[1]) };
  const bundleType = Number(p[1]);
  return p[2] === 'b' ? { kind: 'binding', bundleType } : { kind: 'spend', bundleType, index: Number(p[2]) };
}

// zip_0248_tx: scenario vectors with per-signer digests.
for (const v of load('zip_0248_tx')) {
  const name = v.scenario as string;
  test(`tx ${name}: txid, auth digest and every signature digest`, () => {
    const tx = parseV7(fromHex(v.tx as string));
    assert.deepEqual(tx.effects.map((b) => b.bundleType).concat(tx.valuePoolDeltas.map((d) => d.bundleType))
      .filter((x, i, a) => a.indexOf(x) === i).sort((a, b) => a - b), v.bundle_types);
    assert.equal(toHex(txidV7(tx).digest), v.txid, 'txid');
    assert.equal(toHex(authV7(tx).digest), v.auth_digest, 'auth');
    const spent = spentFrom(v, 'pq_spent_coins');
    (v.transparent_sighashes as string[]).forEach((d, i) =>
      assert.equal(toHex(sighashV7(tx, spent, { kind: 'transparent', index: i }).digest), d, `transparent ${i}`));
    for (const [pool, t] of [['sapling', 2], ['orchard', 3], ['ironwood', 4]] as const) {
      (v[`${pool}_spend_sighashes`] as string[]).forEach((d, i) =>
        assert.equal(toHex(sighashV7(tx, spent, { kind: 'spend', bundleType: t, index: i }).digest), d, `${pool} spend ${i}`));
      const b = v[`${pool}_binding_sighash`] as string | null;
      if (b !== null) assert.equal(toHex(sighashV7(tx, spent, { kind: 'binding', bundleType: t }).digest), b, `${pool} binding`);
    }
  });
}

// zip_0248_zakura and zip_0248_pq: labelled signer digests.
// zip_0248_zakura.py: "Local NU8 fixture identifiers, not protocol assignments" (version group 0x6E755F38).
const ZAKURA_FIXTURE_VGID = 0x6e755f38;

test('the Zakura fixture version group id is rejected unless explicitly allowed', () => {
  assert.throws(() => parseV7(fromHex(load('zip_0248_zakura')[0].tx as string)), /version group/);
});

for (const [file, pqKey] of [['zip_0248_pq', 'pq_spent_outputs']] as const) {
  load(file).forEach((v, n) => {
    test(`${file} ${(v.name as string | undefined) ?? n}: txid, auth and labelled signature digests`, () => {
      const tx = parseV7(fromHex(v.tx as string));
      assert.equal(toHex(txidV7(tx).digest), v.txid);
      assert.equal(toHex(authV7(tx).digest), v.auth_digest);
      const spent = spentFrom(v, pqKey);
      const labels = (v.signature_labels as string).split(';').filter((s) => s.length > 0);
      assert.equal(labels.length, (v.signature_digests as string[]).length);
      labels.forEach((l, i) => assert.equal(toHex(sighashV7(tx, spent, signerFromLabel(l)).digest), (v.signature_digests as string[])[i], l));
    });
  });
}

// zip_0248_parser: envelope parsing of unregistered bundles (opaque), and the parsed fields.
for (const v of load('zip_0248_parser')) {
  test(`parser ${v.name}: parses opaquely with the expected envelope`, () => {
    const tx = parseV7(fromHex(v.tx as string), { decodeBundles: false });
    assert.equal(v.parse_success, true);
    assert.equal(tx.header, v.version_header);
    assert.equal(tx.versionGroupId, v.version_group_id);
    assert.equal(tx.consensusBranchId, v.consensus_branch_id);
    assert.equal(tx.expiryHeight, v.expiry_height);
    assert.deepEqual(tx.valuePoolDeltas.map((d) => [d.bundleType, d.bundleVariant, Number(d.value)]), v.value_pool_deltas);
    assert.deepEqual(tx.effects.map((b) => [b.bundleType, b.bundleVariant, toHex(b.data)]), v.effect_bundles);
    assert.deepEqual(tx.auths.map((b) => [b.bundleType, b.bundleVariant, toHex(b.data)]), v.auth_bundles);
    // An unknown effecting bundle needs its digest supplied; a delta-only unknown bundle does not.
    if (tx.effects.some((e) => e.bundleType > 4 || e.bundleVariant !== 0)) {
      assert.throws(() => txidV7(tx), /unknown bundle/);
      const ext = new Map(tx.effects.map((e) => [`${e.bundleType}:${e.bundleVariant}`, new Uint8Array(32)]));
      assert.equal(txidV7(tx, ext).digest.length, 32);
    } else {
      assert.equal(txidV7(tx).digest.length, 32);
    }
  });
}

// zip_0248_invalid: parse-stage and bundle-parse-stage vectors must be rejected at that stage.
for (const v of load('zip_0248_invalid')) {
  const stage = v.stage as string;
  if (stage === 'consensus') continue; // consensus checks are a separate layer
  test(`invalid (${stage}) ${v.name} is rejected`, () => {
    if (stage === 'parse') assert.throws(() => parseV7(fromHex(v.tx as string), { decodeBundles: false }));
    assert.throws(() => parseV7(fromHex(v.tx as string)));
  });
}

test('consensus-stage invalid vectors still parse (they need the consensus layer)', () => {
  for (const v of load('zip_0248_invalid').filter((x) => x.stage === 'consensus' && x.name !== 'orchard_effects_with_ironwood_auth')) {
    assert.doesNotThrow(() => parseV7(fromHex(v.tx as string)), v.name as string);
  }
});

// zip_0248.json lists intermediate digests with their personalization and preimage.
const nodes = load('zip_0248');
test('every intermediate vector is BLAKE2b-256(personalization, preimage) = digest', async () => {
  const { blake2b } = await import('@noble/hashes/blake2b');
  for (const n of nodes) {
    assert.equal(toHex(blake2b(fromHex(n.preimage as string), { dkLen: 32, personalization: fromHex(n.personalization as string) })), n.digest, n.name as string);
  }
});

test('every fixed personalization in the v7 intermediate vectors is one this implementation uses', () => {
  const ours = new Set(PERSONALIZATIONS_V7);
  for (const n of nodes) {
    const p = new TextDecoder().decode(fromHex(n.personalization as string));
    const fixed = p.startsWith('ZcashTxHash_') || p.startsWith('ZTxAuthHash_') ? p.slice(0, 12) : p;
    assert.ok(ours.has(fixed), `${n.name}: personalization ${JSON.stringify(p)} not used`);
  }
});

test('the intermediate vectors compose as our tree does: txid = header || deltas || effects, auth = auth bundles', () => {
  const by = new Map<string, Map<string, Record<string, unknown>>>();
  for (const n of nodes) {
    const [sc, node] = (n.name as string).split('.');
    if (!by.has(sc)) by.set(sc, new Map());
    by.get(sc)!.set(node, n);
  }
  let checked = 0;
  for (const [sc, m] of by) {
    const d = (k: string) => m.get(k)?.digest as string | undefined;
    if (m.has('txid') && d('header') && d('value-pool-deltas') && d('effects-bundles')) {
      assert.equal(m.get('txid')!.preimage, d('header')! + d('value-pool-deltas')! + d('effects-bundles')!, sc);
      checked++;
    }
    if (m.has('auth') && d('auth-bundles')) { assert.equal(m.get('auth')!.preimage, d('auth-bundles'), sc); checked++; }
  }
  assert.ok(checked > 10);
});

test('Zakura frozen vectors predate the PQ transparent lists, so the current-spec parser rejects them', () => {
  // zip_0248_zakura.py builds them with current_draft_oracle (no pq_in_count/pq_out_count), not pq_draft_oracle.
  for (const v of load('zip_0248_zakura')) {
    assert.throws(() => parseV7(fromHex(v.tx as string), { versionGroupId: ZAKURA_FIXTURE_VGID }), /truncated/);
  }
});
