// Describe one raw Zcash transaction: version, txid (in the byte order explorers show), authorizing digest, and for v7
// the full verdict. With the coins it spends, v7 signatures are checked too.
//
//   node tools/describe.ts <raw tx hex | file holding it> [--spent spent.json]
//   node tools/describe.ts --spent-for <raw tx hex | file> --prevout <raw hex | file> [--prevout ...]
//
// The second form builds the spent.json for a transaction from the raw transactions whose outputs it spends.
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { fromHex, toHex } from '../src/bytes.ts';
import { parseTx } from '../src/tx.ts';
import { txidTree, authTree } from '../src/zip244.ts';
import { parseV7, txidV7, authV7, type SpentCoins } from '../src/v7.ts';
import { verdictV7, type VerdictV7 } from '../src/consensus.ts';

/** Spent coins as JSON: values as decimal strings (zatoshi), scripts and commitments as hex. */
export interface SpentJson {
  legacy: Array<{ value: string; scriptPubKey: string }>;
  pq: Array<{ value: string; format: number; scheme: number; commitment: string }>;
}
export interface Description {
  version: number;
  /** As explorers and RPC show it (the reverse of the hash's byte order). */
  txid: string;
  /** The authorizing data digest, in the hash's own byte order. */
  authDigest: string;
  /** v7 only. `unchecked` lists what the verdict could not check (for example signatures, without the spent coins). */
  verdict?: VerdictV7;
}

const reverse = (hex: string) => hex.match(/../g)!.reverse().join('');
const read = (arg: string) => (existsSync(arg) ? readFileSync(arg, 'utf8') : arg).trim();
const isV7 = (b: Uint8Array) => (b[0] | (b[1] << 8) | (b[2] << 16) | ((b[3] & 0x7f) << 24)) === 7;

export function describe(hex: string, spent?: SpentJson): Description {
  const raw = fromHex(hex);
  if (isV7(raw)) {
    let tx;
    try { tx = parseV7(raw); } catch { return { version: 7, txid: '', authDigest: '', verdict: verdictV7(raw) }; } // the verdict says why
    const coins: SpentCoins | undefined = spent && {
      legacy: spent.legacy.map((c) => ({ value: BigInt(c.value), scriptPubKey: fromHex(c.scriptPubKey) })),
      pq: spent.pq.map((c) => ({ value: BigInt(c.value), format: c.format, scheme: c.scheme, commitment: fromHex(c.commitment) })),
    };
    return {
      version: 7,
      txid: reverse(toHex(txidV7(tx).digest)),
      authDigest: toHex(authV7(tx).digest),
      verdict: verdictV7(raw, coins ? { spent: coins } : {}),
    };
  }
  const tx = parseTx(raw);
  return { version: tx.version, txid: reverse(toHex(txidTree(tx).digest)), authDigest: toHex(authTree(tx).digest) };
}

/** The coins a transaction spends, read from the raw transactions that created them. */
export function spentFor(hex: string, prevouts: string[]): SpentJson {
  const byId = new Map(prevouts.map((p) => [describe(p).txid, fromHex(p)]));
  const tx = parseV7(fromHex(hex));
  const t = tx.transparent;
  const find = (prevout: Uint8Array) => {
    const id = reverse(toHex(prevout.subarray(0, 32)));
    const src = byId.get(id);
    if (!src) throw new Error(`no --prevout given for ${id}`);
    return { src, index: new DataView(prevout.buffer, prevout.byteOffset + 32, 4).getUint32(0, true) };
  };
  const le64 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true).toString();
  const legacyOut = (src: Uint8Array, index: number) => {
    // scriptPubKey fields keep their compactSize prefix; strip it.
    const strip = (s: Uint8Array) => s.subarray(s[0] < 0xfd ? 1 : s[0] === 0xfd ? 3 : 5);
    if (isV7(src)) { const o = parseV7(src).transparent!.outputs[index]; return { value: le64(o.value), scriptPubKey: toHex(strip(o.scriptPubKey)) }; }
    const o = parseTx(src).vout[index];
    return { value: le64(o.value), scriptPubKey: toHex(strip(o.scriptPubKey)) };
  };
  return {
    legacy: (t?.inputs ?? []).map((i) => { const { src, index } = find(i.prevout); return legacyOut(src, index); }),
    // ZIP 248: legacy and PQ outputs share one outpoint space, legacy first.
    pq: (t?.pqInputs ?? []).map((i) => {
      const { src, index } = find(i.prevout);
      const st = parseV7(src).transparent!;
      const o = st.pqOutputs[index - st.outputs.length];
      if (!o) throw new Error(`output ${index} of ${reverse(toHex(i.prevout.subarray(0, 32)))} is not a PQ output`);
      return { value: o.value.toString(), format: o.format, scheme: o.scheme, commitment: toHex(o.commitment) };
    }),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const opt = (name: string) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
  const forTx = opt('--spent-for');
  if (forTx) {
    const prevouts = args.flatMap((a, i) => (a === '--prevout' ? [read(args[i + 1])] : []));
    console.log(JSON.stringify(spentFor(read(forTx), prevouts), null, 2));
  } else if (args[0] && !args[0].startsWith('--')) {
    const spentFile = opt('--spent');
    const d = describe(read(args[0]), spentFile ? JSON.parse(readFileSync(spentFile, 'utf8')) as SpentJson : undefined);
    console.log(JSON.stringify(d, null, 2));
  } else {
    console.error('usage: node tools/describe.ts <raw tx hex | file> [--spent spent.json]\n       node tools/describe.ts --spent-for <raw tx hex | file> --prevout <raw hex | file> ...');
    process.exitCode = 2;
  }
}
