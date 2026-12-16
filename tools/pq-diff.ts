// Differential test of src/pq.ts against zcash_script 0.7.0's src/pq.rs (the crate Zebra 8.0.0 pins), through the harness
// in tools/pq-diff-harness (build it with cargo; pass the binary's path). Both sides use the stand-in scheme of
// zcash_script's own tests at Bonsai's sizes. Generates spends from a fixed seed, biased toward the ZIP 273 rules, and
// compares the three-way verdict: valid, false (one false item left), or error.
// Usage: node tools/pq-diff.ts <harness binary> [count] [seed]
import { spawnSync } from 'node:child_process';
import { sha256 } from '@noble/hashes/sha256';
import { toHex, concat } from '../src/bytes.ts';
import { pqCommitment, verifyPqSpend } from '../src/pq.ts';

const [bin, countArg, seedArg] = process.argv.slice(2);
const COUNT = Number(countArg ?? 20000);
let state = BigInt(seedArg ?? 1) * 2n + 1n;
const rnd = () => { state ^= state << 13n; state &= (1n << 64n) - 1n; state ^= state >> 7n; state ^= state << 17n; state &= (1n << 64n) - 1n; return Number(state % 1_000_000_007n) / 1_000_000_007; };
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
const int = (n: number) => Math.floor(rnd() * n);
const fill = (n: number, b: number) => new Uint8Array(n).fill(b);

function push(b: Uint8Array, minimal = true): Uint8Array {
  if (minimal) {
    if (b.length === 0) return Uint8Array.of(0);
    if (b.length === 1 && b[0] >= 1 && b[0] <= 16) return Uint8Array.of(0x50 + b[0]);
    if (b.length === 1 && b[0] === 0x81) return Uint8Array.of(0x4f);
  }
  if (b.length <= 75 && (minimal || rnd() < 0.5) && b.length > 0) return concat(Uint8Array.of(b.length), b);
  if (b.length <= 255) return concat(Uint8Array.of(0x4c, b.length), b);
  if (b.length <= 0xffff) return concat(Uint8Array.of(0x4d, b.length & 0xff, b.length >> 8), b);
  return concat(Uint8Array.of(0x4e, b.length & 0xff, (b.length >> 8) & 0xff, b.length >> 16, 0), b);
}

const KEYBYTES = [1, 2, 3];
const COMMON = [0x61, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x7a, 0x7b, 0x7c,
  0x82, 0x87, 0x88, 0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa3, 0xa5, 0xa8, 0xaa, 0xb1];
const PQ_OPS = [0xba, 0xbb, 0xbc];
const RARE = [0xac, 0xad, 0xae, 0xaf, 0xa6, 0xa7, 0xa9, 0x6e, 0x6f, 0x70, 0x78, 0x79, 0x7d, 0xb9, 0xbd, 0xbf, 0x50, 0x62, 0x65, 0x66, 0x7e, 0xab, 0x89];

function item(): Uint8Array {
  const r = rnd();
  if (r < 0.15) return new Uint8Array();
  if (r < 0.3) return Uint8Array.of(pick([0x00, 0x01, 0x02, 0x80, 0x81, 0x7f, 0xff]));
  if (r < 0.4) return pick([Uint8Array.of(1, 0), Uint8Array.of(0xff, 0), Uint8Array.of(0, 0x80), Uint8Array.of(0x64), Uint8Array.of(0x10, 0x27)]);
  if (r < 0.55) return fill(7812, pick(KEYBYTES)); // a stand-in signature
  if (r < 0.6) return fill(pick([100, 7811, 7813]), pick(KEYBYTES));
  if (r < 0.7) return fill(40, pick(KEYBYTES)); // a key
  if (r < 0.78) return fill(pick([520, 521, 600]), int(3));
  return fill(int(40), int(256));
}

function body(): Uint8Array {
  const parts: Uint8Array[] = [];
  const n = 1 + int(14);
  for (let i = 0; i < n; i++) {
    const r = rnd();
    if (r < 0.2) parts.push(push(fill(40, pick(KEYBYTES))));
    else if (r < 0.35) parts.push(Uint8Array.of(pick(PQ_OPS)));
    else if (r < 0.5) parts.push(push(item().subarray(0, rnd() < 0.9 ? 75 : 600), rnd() < 0.9));
    else if (r < 0.58) parts.push(Uint8Array.of(pick([0x00, 0x4f, 0x51, 0x52, 0x53, 0x60])));
    else if (r < 0.63) parts.push(Uint8Array.of(pick(RARE)));
    else parts.push(Uint8Array.of(pick(COMMON)));
  }
  return concat(...parts);
}

// Spends built from templates a wallet would use, so that many are valid, then mutated at one random point.
const key = (b: number) => fill(40, b);
const sig = (b: number) => fill(7812, b);
const OPS = (...xs: Array<number | Uint8Array>) => concat(...xs.map((x) => (typeof x === 'number' ? Uint8Array.of(x) : x)));
function template(): { args: Uint8Array[]; body: Uint8Array } {
  const t = int(7);
  if (t === 0) { const k = pick(KEYBYTES); return { args: [rnd() < 0.8 ? sig(k) : new Uint8Array()], body: OPS(push(key(k)), 0xba) }; }
  if (t === 1) { // k-of-n with CHECKPQSIGADD
    const n = 1 + int(4); const ks = Array.from({ length: n }, () => pick(KEYBYTES)); const signs = ks.map(() => rnd() < 0.6);
    const k = signs.filter(Boolean).length + (rnd() < 0.2 ? 1 : 0);
    return { args: ks.map((kb, i) => (signs[i] ? sig(kb) : new Uint8Array())).reverse(),
      body: OPS(push(key(ks[0])), 0xba, ...ks.slice(1).flatMap((kb) => [push(key(kb)), 0xbc]), push(Uint8Array.of(k).subarray(0, k === 0 ? 0 : 1)), 0x9c) };
  }
  if (t === 2) { // hash lock or key: IF <hash> preimage path ELSE key path
    const pre = fill(1 + int(40), 7); const h = sha256(pre); const k = pick(KEYBYTES);
    return rnd() < 0.5 ? { args: [pre, Uint8Array.of(1)], body: OPS(0x63, 0xa8, push(h), 0x87, 0x67, push(key(k)), 0xba, 0x68) }
      : { args: [sig(k), new Uint8Array()], body: OPS(0x63, 0xa8, push(h), 0x87, 0x67, push(key(k)), 0xba, 0x68) };
  }
  if (t === 3) { const lt = pick([50, 100, 600_000_000]); const k = pick(KEYBYTES); return { args: [sig(k)], body: OPS(push(new Uint8Array(new Uint32Array([lt]).buffer).subarray(0, lt < 128 ? 1 : 4)), 0xb1, 0x75, push(key(k)), 0xba) }; }
  if (t === 4) { const k = pick(KEYBYTES); return { args: [sig(k), Uint8Array.of(5)], body: OPS(0x6b, push(key(k)), 0xbb, 0x6c, 0x55, 0x9c) }; }
  if (t === 5) { const k = pick(KEYBYTES); return { args: [sig(k), fill(pick([10, 520, 521]), 1), Uint8Array.of(2)], body: OPS(pick([0x7a, 0x7c, 0x75, 0x7b]), 0x75, push(key(k)), 0xba) }; }
  const k = pick(KEYBYTES); return { args: [sig(k), Uint8Array.of(1)], body: OPS(0x76, 0x63, 0x75, push(key(k)), 0xbb, 0x51, 0x67, 0x00, 0x68) };
}
function mutate(b: Uint8Array): Uint8Array {
  if (rnd() < 0.4 || b.length === 0) return b;
  const at = int(b.length); const r = rnd();
  if (r < 0.35) return concat(b.subarray(0, at), Uint8Array.of(rnd() < 0.5 ? pick(COMMON) : pick([...PQ_OPS, ...RARE])), b.subarray(at));
  if (r < 0.6) return concat(b.subarray(0, at), b.subarray(at + 1));
  const c = b.slice(); c[at] = rnd() < 0.5 ? pick(COMMON) : int(256); return c;
}

const MSG = sha256(new TextEncoder().encode('pq diff'));
const standIn = (sig: Uint8Array, pk: Uint8Array) => sig.every((b) => b === pk[0]);
const cls = (v: string) => v.split(' ')[0];
const tally = new Map<string, number>();
const kinds = new Map<string, number>();
const mismatches: string[] = [];
const BATCH = 500;
for (let done = 0; done < COUNT; done += BATCH) {
  const lines: string[] = [];
  const ours: string[] = [];
  for (let i = done; i < Math.min(COUNT, done + BATCH); i++) {
    let b: Uint8Array; let args: Uint8Array[];
    if (rnd() < 0.6) { const t = template(); b = mutate(t.body); args = rnd() < 0.3 ? t.args.map((x, k) => (k === int(t.args.length) ? item() : x)) : t.args; }
    else { b = body(); args = Array.from({ length: int(6) }, item); }
    const script = concat(...args.map((a) => push(a, rnd() < 0.97)), push(b, rnd() < 0.99));
    const lockTime = pick([0, 50, 100, 600_000_000]);
    const isFinal = rnd() < 0.3;
    lines.push(`${toHex(script)} ${lockTime} ${isFinal ? 1 : 0}`);
    const v = verifyPqSpend(script, { format: 0, scheme: 1, commitment: pqCommitment(b) }, { message: MSG, verify: standIn, lockTime, isFinal });
    ours.push(v.status === 'valid' ? 'valid' : v.status === 'invalid' ? (v.error === 'eval-false' ? 'false' : `err ${v.error}`) : `unsupported ${v.detail}`);
  }
  const res = spawnSync(bin, { input: lines.join('\n') + '\n', maxBuffer: 1 << 28 });
  if (res.status !== 0) throw new Error(`harness failed: ${res.stderr}`);
  const theirs = res.stdout.toString().trimEnd().split('\n');
  if (theirs.length !== lines.length) throw new Error(`harness returned ${theirs.length} lines for ${lines.length}`);
  for (let j = 0; j < lines.length; j++) {
    tally.set(cls(ours[j]), (tally.get(cls(ours[j])) ?? 0) + 1);
    const names = (theirs[j].match(/[A-Z][A-Za-z0-9]+/g) ?? []).filter((w) => !/^(Some|None|Good|Bad|Operation|Control|PushValue|Interpreter|Script|Unknown|LargeValue|SmallValue|Opcode|PushdataBytelength|OP_[A-Z0-9_]+)$/.test(w) && !w.startsWith('OP_'));
    const k = `${cls(theirs[j])} ${names[names.length - 1] ?? ''}`;
    kinds.set(k, (kinds.get(k) ?? 0) + 1);
    if (cls(ours[j]) !== cls(theirs[j])) mismatches.push(`#${done + j} ours=${ours[j]} theirs=${theirs[j]} case=${lines[j].slice(0, 240)}`);
  }
}
console.log(JSON.stringify({ count: COUNT, verdicts: Object.fromEntries(tally), mismatches: mismatches.length }));
console.log([...kinds.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n}\t${k}`).join('\n'));
for (const m of mismatches.slice(0, 15)) console.log(m);
process.exitCode = mismatches.length === 0 ? 0 : 1;
