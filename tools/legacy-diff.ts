// Differential test of our legacy transparent script checking against zcash_script 0.7.0 as Zebra 8.0.0 runs it (flags
// P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly for v7), through the harness tools/pq-diff-harness/src/bin/legacy.rs.
// Each generated spend goes through both our interpreter (verifyScript) and the full input checker with its P2PKH and
// multisig fast paths (checkTransparentInput). Real ECDSA signatures over one digest; the digest callback on both sides
// answers for the hash types ZIP 244 defines and refuses the rest.
// Usage: node tools/legacy-diff.ts <legacy harness binary> [count] [seed]
import { spawnSync } from 'node:child_process';
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { toHex, concat } from '../src/bytes.ts';
import { verifyScript, type ScriptEnv } from '../src/script.ts';
import { checkTransparentInput } from '../src/transparent.ts';

const [bin, countArg, seedArg] = process.argv.slice(2);
const COUNT = Number(countArg ?? 20000);
let state = BigInt(seedArg ?? 1) * 2n + 1n;
const rnd = () => { state ^= state << 13n; state &= (1n << 64n) - 1n; state ^= state >> 7n; state ^= state << 17n; state &= (1n << 64n) - 1n; return Number(state % 1_000_000_007n) / 1_000_000_007; };
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
const int = (n: number) => Math.floor(rnd() * n);
const MSG = sha256(new TextEncoder().encode('legacy diff'));
const hash160 = (b: Uint8Array) => ripemd160(sha256(b));

function push(b: Uint8Array): Uint8Array {
  if (b.length === 0) return Uint8Array.of(0);
  if (b.length === 1 && b[0] >= 1 && b[0] <= 16 && rnd() < 0.7) return Uint8Array.of(0x50 + b[0]);
  if (b.length <= 75 && rnd() < 0.95) return concat(Uint8Array.of(b.length), b);
  if (b.length <= 255) return concat(Uint8Array.of(0x4c, b.length), b);
  return concat(Uint8Array.of(0x4d, b.length & 0xff, b.length >> 8), b);
}
const ops = (...xs: Array<number | Uint8Array>) => concat(...xs.map((x) => (typeof x === 'number' ? Uint8Array.of(x) : x)));
const num = (n: number) => { const out: number[] = []; let a = Math.abs(n); while (a) { out.push(a % 256); a = Math.floor(a / 256); } if (out.length && out[out.length - 1] & 0x80) out.push(n < 0 ? 0x80 : 0); else if (n < 0) out[out.length - 1] |= 0x80; return Uint8Array.from(out); };

// Keys, in every public key form, and a pool of signatures over MSG.
const PRIVS = [0x11, 0x22, 0x33, 0x44].map((b) => new Uint8Array(32).fill(b));
function keyForm(i: number, form = pick(['c', 'c', 'c', 'u', 'h', 'hbad', 'bad', 'empty'] as const)): Uint8Array {
  const priv = PRIVS[i];
  if (form === 'c') return secp256k1.getPublicKey(priv, true);
  const u = secp256k1.getPublicKey(priv, false).slice();
  if (form === 'u') return u;
  if (form === 'h' || form === 'hbad') { u[0] = 0x06 | (u[64] & 1); if (form === 'hbad') u[0] ^= 1; return u; }
  if (form === 'bad') { const c = secp256k1.getPublicKey(priv, true).slice(); c[0] = 0x05; return c; }
  return new Uint8Array();
}
const HASH_TYPES = [0x01, 0x01, 0x01, 0x02, 0x03, 0x81, 0x83, 0x04, 0x00, 0x41];
const sigPool = new Map<string, Uint8Array>();
function sigBy(i: number): Uint8Array {
  const ht = pick(HASH_TYPES);
  const variant = pick(['low', 'low', 'low', 'high', 'pad', 'other', 'junk', 'empty'] as const);
  const k = `${i}/${ht}/${variant}`;
  const hit = sigPool.get(k);
  if (hit) return hit;
  let der: Uint8Array;
  const s = secp256k1.sign(variant === 'other' ? sha256(MSG) : MSG, PRIVS[i], { lowS: true, prehash: false });
  if (variant === 'high') der = new secp256k1.Signature(s.r, secp256k1.CURVE.n - s.s).toDERRawBytes();
  else if (variant === 'pad') { const d = s.toDERRawBytes(); const lenR = d[3]; der = concat(Uint8Array.of(0x30, d[1] + 1, 0x02, lenR + 1, 0x00), d.subarray(4, 4 + lenR), d.subarray(4 + lenR)); }
  else if (variant === 'junk') der = Uint8Array.from({ length: 8 + int(70) }, () => int(256));
  else der = s.toDERRawBytes();
  const out = variant === 'empty' ? new Uint8Array() : concat(der, Uint8Array.of(ht));
  sigPool.set(k, out);
  return out;
}

function multisig(): { redeem: Uint8Array; args: Uint8Array[] } {
  const n = 1 + int(3); const m = int(n + 1) + (rnd() < 0.1 ? 1 : 0);
  const idx = Array.from({ length: n }, (_, j) => (rnd() < 0.85 ? j : int(4)));
  const keys = idx.map((i) => keyForm(i, rnd() < 0.8 ? 'c' : undefined));
  const chosen = idx.map((i, j) => [i, j] as const).filter(() => rnd() < 0.7).slice(0, m);
  const sigs = chosen.map(([i]) => sigBy(rnd() < 0.9 ? i : int(4)));
  if (rnd() < 0.1) sigs.reverse();
  return { redeem: ops(0x50 + m === 0x50 ? 0x00 : 0x50 + m, ...keys.map(push), 0x50 + n, rnd() < 0.9 ? 0xae : 0xaf, ...(rnd() < 0.1 ? [0x51] : [])), args: [rnd() < 0.9 ? new Uint8Array() : Uint8Array.of(int(3)), ...sigs] };
}
const COMMON = [0x61, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
  0x7a, 0x7b, 0x7c, 0x7d, 0x82, 0x87, 0x88, 0x8b, 0x8c, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0xa0, 0xa1,
  0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb9];
const RARE = [0x50, 0x62, 0x65, 0x66, 0x7e, 0x80, 0x83, 0x8d, 0x95, 0x99, 0xab, 0x89, 0x8a, 0xba, 0xbc, 0xff, 0x4f, 0x00];
function random(len: number): Uint8Array {
  const parts: Uint8Array[] = [];
  for (let i = 0; i < len; i++) {
    const r = rnd();
    if (r < 0.25) parts.push(push(pick([new Uint8Array(), Uint8Array.of(1), Uint8Array.of(2), Uint8Array.of(0x81), num(int(600) - 100), keyForm(int(4)), sigBy(int(4))])));
    else if (r < 0.3) parts.push(Uint8Array.of(pick(RARE)));
    else parts.push(Uint8Array.of(pick(COMMON)));
  }
  return concat(...parts);
}

// Spends at the interpreter's limits: 201 counted operations, 1,000 stack items, 10,000-byte scripts, 520-byte pushes
// (also in a branch that does not run), and P2SH without a redeem script.
function limits(): { sig: Uint8Array; spk: Uint8Array } {
  const t = int(6);
  const d = int(3) - 1; // -1, 0 or +1 around each boundary
  if (t === 0) return { sig: ops(0x51), spk: ops(...new Array(201 + d).fill(0x61)) }; // NOPs count as operations
  if (t === 1) return { sig: ops(...new Array(999 + d).fill(0x51)), spk: ops(0x51, ...(rnd() < 0.5 ? [0x76] : [])) };
  if (t === 2) { // 19 pushes of 520 bytes, each dropped, then one short push and OP_1: 10,000 + d bytes in all
    const big = concat(...Array.from({ length: 19 }, () => concat(Uint8Array.of(0x4d, 0x08, 0x02), new Uint8Array(520).fill(2), Uint8Array.of(0x75))));
    const len = 41 + d;
    const spk = concat(big, Uint8Array.of(len), new Uint8Array(len).fill(3), Uint8Array.of(0x75, 0x51));
    return { sig: ops(0x51), spk };
  }
  if (t === 3) { const n = 520 + d; return { sig: ops(0x51), spk: rnd() < 0.5 ? ops(push(new Uint8Array(n).fill(1)), 0x75) : ops(0x00, 0x63, push(new Uint8Array(n).fill(1)), 0x68) } }
  if (t === 4) return { sig: rnd() < 0.5 ? new Uint8Array() : ops(0x00), spk: ops(0xa9, push(hash160(new Uint8Array())), 0x87) };
  return { sig: ops(0x51), spk: ops(...new Array(200 + d).fill(0x61), 0x52, push(keyForm(0, 'c')), push(keyForm(1, 'c')), 0x52, 0xae) };
}

// Edge values a random script rarely reaches: negative zero and other false encodings left as the result, rare and
// disabled opcodes inside a branch that does not run, and multisig with badly encoded signatures.
function edges(): { sig: Uint8Array; spk: Uint8Array } {
  const t = int(3);
  if (t === 0) return { sig: push(pick([Uint8Array.of(0x80), Uint8Array.of(0, 0x80), Uint8Array.of(0, 0), Uint8Array.of(0x81), Uint8Array.of(0, 1)])), spk: rnd() < 0.5 ? new Uint8Array() : ops(pick([0x61, 0x69, 0x73, 0x91, 0x92])) };
  if (t === 1) return { sig: ops(0x51), spk: ops(0x00, 0x63, pick([...RARE, 0xab, 0x65, 0x66, 0x62, 0x89, 0x8a, 0xba, 0xfe]), 0x68, 0x51) };
  const variant = pick(['pad', 'junk', 'low'] as const);
  const s = secp256k1.sign(MSG, PRIVS[0], { lowS: true, prehash: false }).toDERRawBytes();
  const der = variant === 'pad' ? concat(Uint8Array.of(0x30, s[1] + 1, 0x02, s[3] + 1, 0x00), s.subarray(4, 4 + s[3]), s.subarray(4 + s[3])) : variant === 'junk' ? Uint8Array.of(0x30, 0x01, 0x02) : s;
  const keys = [keyForm(1, 'c'), keyForm(0, 'c')];
  return { sig: ops(0x00, push(concat(der, Uint8Array.of(1)))), spk: ops(0x51, ...keys.map(push), 0x52, 0xae) };
}

function spend(): { sig: Uint8Array; spk: Uint8Array } {
  if (rnd() < 0.08) return limits();
  if (rnd() < 0.08) return edges();
  const t = int(9);
  if (t === 0) { const i = int(4); const pk = keyForm(i); return { sig: ops(push(sigBy(rnd() < 0.9 ? i : int(4))), push(pk)), spk: ops(0x76, 0xa9, push(hash160(pk)), 0x88, 0xac) }; }
  if (t === 1) { const i = int(4); return { sig: push(sigBy(i)), spk: ops(push(keyForm(i)), pick([0xac, 0xac, 0xad])) }; }
  if (t === 2) { const ms = multisig(); return { sig: concat(...ms.args.map(push)), spk: ms.redeem }; }
  const p2sh = (redeem: Uint8Array, args: Uint8Array[]) => ({ sig: concat(...args.map(push), push(redeem)), spk: ops(0xa9, push(hash160(redeem)), 0x87) });
  if (t === 3) { const ms = multisig(); return p2sh(ms.redeem, ms.args); }
  if (t === 4) { // HTLC: hash lock with key A, or timeout with key B
    const pre = new Uint8Array(1 + int(40)).fill(7); const a = int(4), b = int(4); const lt = pick([100, 600, 500_000_100, 2_999_999_999, 4_294_967_295, 4_294_967_296]);
    const redeem = ops(0x63, 0xa8, push(sha256(pre)), 0x88, push(keyForm(a, 'c')), 0x67, push(num(lt)), 0xb1, 0x75, push(keyForm(b, 'c')), 0x68, 0xac);
    return rnd() < 0.5 ? p2sh(redeem, [sigBy(a), pre, Uint8Array.of(1)]) : p2sh(redeem, [sigBy(b), new Uint8Array()]);
  }
  if (t === 5) { const i = int(4); return p2sh(ops(push(keyForm(i)), 0xac), [sigBy(i)]); }
  if (t === 6) return p2sh(random(1 + int(8)), Array.from({ length: int(4) }, () => pick([new Uint8Array(), Uint8Array.of(1), sigBy(int(4)), keyForm(int(4))])));
  if (t === 7) return { sig: rnd() < 0.8 ? concat(...Array.from({ length: int(4) }, () => push(pick([Uint8Array.of(1), new Uint8Array(), num(int(300)), sigBy(int(4))])))) : random(1 + int(4)), spk: random(1 + int(12)) };
  return { sig: random(int(4)), spk: ops(0x51) };
}
function mutate(b: Uint8Array): Uint8Array {
  if (rnd() < 0.6 || b.length === 0) return b;
  const at = int(b.length); const r = rnd();
  if (r < 0.35) return concat(b.subarray(0, at), Uint8Array.of(rnd() < 0.7 ? pick(COMMON) : pick(RARE)), b.subarray(at));
  if (r < 0.6) return concat(b.subarray(0, at), b.subarray(at + 1));
  const c = b.slice(); c[at] = rnd() < 0.5 ? pick(COMMON) : int(256); return c;
}

const DEFINED = new Set([0x01, 0x02, 0x03, 0x81, 0x82, 0x83]);
const cls = (v: string) => v.split(' ')[0];
const tally = new Map<string, number>();
const kinds = new Map<string, number>();
const mismatches: string[] = [];
let checkerMismatches = 0;
const BATCH = 1000;
for (let done = 0; done < COUNT; done += BATCH) {
  const lines: string[] = [];
  const ours: string[] = [];
  const fast: boolean[] = [];
  for (let i = done; i < Math.min(COUNT, done + BATCH); i++) {
    const s = spend();
    const sig = rnd() < 0.5 ? mutate(s.sig) : s.sig;
    const spk = rnd() < 0.5 ? mutate(s.spk) : s.spk;
    const v7 = rnd() < 0.6;
    const lockTime = pick([0, 99, 100, 700, 500_000_000, 500_000_200, 3_000_000_000, 4_294_967_295]);
    const isFinal = rnd() < 0.3;
    lines.push(`${toHex(sig)} ${toHex(spk)} ${lockTime} ${isFinal ? 1 : 0} ${v7 ? 'v7' : 'v5'} ${toHex(MSG)}`);
    const sighash = v7 ? MSG : (ht: number) => { if (!DEFINED.has(ht)) throw new Error(`undefined hash_type ${ht}`); return MSG; };
    const env: ScriptEnv = { sighash, sigHashAllOnly: v7, lockTime, isFinal };
    const v = verifyScript(sig, spk, env);
    ours.push(v.status === 'valid' ? 'valid' : v.status === 'invalid' ? (v.error === 'eval-false' ? 'false' : `err ${v.error}`) : `unsupported ${v.detail}`);
    fast.push(checkTransparentInput(sig, spk, sighash, v7, { lockTime, isFinal }).status === 'verified');
  }
  const res = spawnSync(bin, { input: lines.join('\n') + '\n', maxBuffer: 1 << 28 });
  if (res.status !== 0) throw new Error(`harness failed: ${res.stderr}`);
  const theirs = res.stdout.toString().trimEnd().split('\n');
  if (theirs.length !== lines.length) throw new Error(`harness returned ${theirs.length} lines for ${lines.length}`);
  for (let j = 0; j < lines.length; j++) {
    tally.set(cls(ours[j]), (tally.get(cls(ours[j])) ?? 0) + 1);
    const names = (theirs[j].match(/[A-Z][A-Za-z0-9]+/g) ?? []).filter((w) => !/^(Some|None|Good|Bad|Operation|Control|PushValue|Interpreter|Script|Unknown|LargeValue|SmallValue|Opcode|Sig|PubKey|Redeem|Num|Disabled)$/.test(w) && !w.startsWith('OP_'));
    const k = `${cls(theirs[j])} ${names[names.length - 1] ?? ''}`;
    kinds.set(k, (kinds.get(k) ?? 0) + 1);
    if (cls(ours[j]) !== cls(theirs[j])) mismatches.push(`#${done + j} ours=${ours[j]} theirs=${theirs[j]} case=${lines[j].slice(0, 300)}`);
    if (fast[j] !== (cls(theirs[j]) === 'valid')) { checkerMismatches++; if (checkerMismatches <= 5) mismatches.push(`#${done + j} CHECKER verified=${fast[j]} theirs=${theirs[j]} case=${lines[j].slice(0, 300)}`); }
  }
}
console.log(JSON.stringify({ count: COUNT, verdicts: Object.fromEntries(tally), interpreterMismatches: mismatches.length - Math.min(checkerMismatches, 5), checkerMismatches }));
console.log([...kinds.entries()].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n}\t${k}`).join('\n'));
for (const m of mismatches.slice(0, 15)) console.log(m);
process.exitCode = mismatches.length === 0 ? 0 : 1;
