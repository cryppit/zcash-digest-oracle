// Bonsai key health over real transactions: every PQ (Bonsai) signature in a fixture file, checked for the two ZIP 274
// signer rules verifiers skip (src/bonsai-health.ts). Keyless and read-only: it reads transactions and the coins they
// spend, nothing else.
//
//   node tools/bonsai-health.ts vectors/mainnet_nu8.json [vectors/testnet_pq.json ...]
//
// A fixture is { transactions: [{ txid, hex }], prevouts: [{ txid, hex }] }, as in vectors/. A signature counts only
// if the coins it spends are in the file. If a real key is ever flagged, treat it as a security finding: report it
// privately to the wallet first, never publicly.
import { readFileSync } from 'node:fs';
import { fromHex, toHex } from '../src/bytes.ts';
import { bonsaiVerify } from '../src/bonsai.ts';
import { keyHealth, signatureHealth, type SignatureRecord } from '../src/bonsai-health.ts';
import { checkTransparentSignaturesV7 } from '../src/transparent.ts';
import { parseTx } from '../src/tx.ts';
import { parseV7, type SpentCoins } from '../src/v7.ts';

const CONTEXT_T = new TextEncoder().encode('ZcashT');

/** Every Bonsai signature in a fixture, exactly as the consensus check sees it (through its verify hook). */
export function signaturesFromFixture(path: string | URL): SignatureRecord[] {
  const V = JSON.parse(readFileSync(path, 'utf8')) as {
    transactions: Array<{ txid: string; hex: string }>; prevouts: Array<{ txid: string; hex: string }>;
  };
  const isV7 = (hex: string) => hex.startsWith('07000080');
  const display = (d: Uint8Array) => toHex(d.slice().reverse());
  const le32 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true);
  const outputs = new Map<string, { legacy: Array<{ value: Uint8Array; scriptPubKey: Uint8Array }>; pq: SpentCoins['pq'] }>();
  for (const x of [...V.prevouts, ...V.transactions]) {
    if (isV7(x.hex)) {
      const t = parseV7(fromHex(x.hex)).transparent;
      outputs.set(x.txid, { legacy: t?.outputs ?? [], pq: t?.pqOutputs ?? [] });
    } else outputs.set(x.txid, { legacy: parseTx(fromHex(x.hex)).vout, pq: [] });
  }
  const records: SignatureRecord[] = [];
  for (const x of V.transactions) {
    if (!isV7(x.hex)) continue;
    const tx = parseV7(fromHex(x.hex));
    const t = tx.transparent;
    if (!t || t.pqInputs.length === 0) continue;
    const coin = (prevout: Uint8Array) => ({ src: outputs.get(display(prevout.subarray(0, 32))), idx: le32(prevout.subarray(32)) });
    if (![...t.inputs, ...t.pqInputs].every((i) => coin(i.prevout).src)) continue;
    const spent: SpentCoins = {
      legacy: t.inputs.map((i) => { const { src, idx } = coin(i.prevout); const o = src!.legacy[idx]; return { value: le64(o.value), scriptPubKey: o.scriptPubKey.subarray(1) }; }),
      pq: t.pqInputs.map((i) => { const { src, idx } = coin(i.prevout); return { ...src!.pq[idx - src!.legacy.length] }; }),
    };
    checkTransparentSignaturesV7(tx, spent, {
      pqVerify: (signature, publicKey, message) => {
        records.push({ publicKey, message, context: CONTEXT_T, signature });
        return bonsaiVerify(publicKey, message, CONTEXT_T, signature);
      },
    });
  }
  return records;
}

if (import.meta.main) {
  const files = process.argv.slice(2);
  if (files.length === 0) {
    console.error('usage: node tools/bonsai-health.ts <fixture.json> [...]');
    process.exit(2);
  }
  const records = files.flatMap((f) => signaturesFromFixture(f));
  let nonCanonical = 0;
  for (const r of records) if (signatureHealth(r.publicKey, r.message, r.context, r.signature).canonical === false) nonCanonical++;
  const keys = keyHealth(records);
  console.log(`${records.length} Bonsai signatures from ${keys.length} keys in ${files.join(', ')}`);
  console.log(`  not the smallest counter: ${nonCanonical}`);
  for (const k of keys) {
    const flags = [k.invalid && `${k.invalid} invalid`, k.nonCanonical && `${k.nonCanonical} not smallest counter`,
      k.signedTwice.length && `one-time key signed twice at ${k.signedTwice.map((p) => `layer ${p.layer} tree ${p.tree} leaf ${p.leaf}`).join('; ')}`]
      .filter(Boolean);
    console.log(`  ${k.publicKey.slice(0, 16)}…  ${k.signatures} signatures, ${k.regularPositions} at regular positions, ${k.positionsSeen} positions` +
      (flags.length ? `  FLAG: ${flags.join(', ')}` : '  ok'));
  }
  process.exit(keys.some((k) => k.nonCanonical || k.signedTwice.length) ? 1 : 0);
}
