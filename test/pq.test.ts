import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256 } from '@noble/hashes/sha256';
import { fromHex, toHex, concat } from '../src/bytes.ts';
import { pqCommitment, verifyPqSpend, pqCheckBudget, type PqEnv } from '../src/pq.ts';
import { regularSigner } from '../tools/bonsai-signer.ts';

// ZIP 273 spends of PQ coins (format 0, scheme 1 = Bonsai), as zcash_script 0.7.0's src/pq.rs runs them.
const PK_BYTES = 40, SIG_BYTES = 7812;
const OP = { IF: 0x63, NOTIF: 0x64, ELSE: 0x67, ENDIF: 0x68, VERIFY: 0x69, DROP: 0x75, DUP: 0x76, IFDUP: 0x73, SWAP: 0x7c, ROT: 0x7b,
  ROLL: 0x7a, SIZE: 0x82, EQUAL: 0x87, ADD: 0x93, NUMEQUAL: 0x9c, SHA256: 0xa8, CHECKSIG: 0xac, HASH160: 0xa9, PICK: 0x79,
  CHECKPQSIG: 0xba, CHECKPQSIGVERIFY: 0xbb, CHECKPQSIGADD: 0xbc, CLTV: 0xb1, TOALT: 0x6b, FROMALT: 0x6c, 2: 0x52 } as const;
/** The shortest push of `b`. */
function push(b: Uint8Array): Uint8Array {
  if (b.length === 0) return Uint8Array.of(0x00);
  if (b.length === 1 && b[0] >= 1 && b[0] <= 16) return Uint8Array.of(0x50 + b[0]);
  if (b.length === 1 && b[0] === 0x81) return Uint8Array.of(0x4f);
  if (b.length <= 75) return concat(Uint8Array.of(b.length), b);
  if (b.length <= 255) return concat(Uint8Array.of(0x4c, b.length), b);
  return concat(Uint8Array.of(0x4d, b.length & 0xff, b.length >> 8), b);
}
const ops = (...xs: Array<number | Uint8Array>) => concat(...xs.map((x) => (typeof x === 'number' ? Uint8Array.of(x) : x)));
const coinFor = (body: Uint8Array) => ({ format: 0, scheme: 1, commitment: pqCommitment(body) });
const spend = (args: Uint8Array[], body: Uint8Array) => concat(...args.map(push), push(body));
const MSG = sha256(new TextEncoder().encode('pq sighash'));

// Stand-in scheme, as in zcash_script's tests: a signature is valid when every byte equals the key's first byte.
const STAND_IN: PqEnv = { message: MSG, verify: (sig, pk) => sig.every((b) => b === pk[0]) };
const key = (b: number) => new Uint8Array(PK_BYTES).fill(b);
const sigBy = (b: number) => new Uint8Array(SIG_BYTES).fill(b);
const run = (args: Uint8Array[], body: Uint8Array, env: PqEnv = STAND_IN) => verifyPqSpend(spend(args, body), coinFor(body), env);
const err = (r: ReturnType<typeof verifyPqSpend>) => (r.status === 'invalid' ? r.error : r.status);

test('ZIP 273 worked example: the single-key body, its commitment and the 42-byte PQ output', () => {
  const pk = fromHex('c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12');
  const body = ops(push(pk), OP.CHECKPQSIG);
  assert.equal(toHex(body), '28c7dafd90b356690c2fc2e5f89bbe5174172acde07a43fca7707acc43382bdc05806b20424cc28f12ba');
  assert.equal(toHex(pqCommitment(body)), '17dd8d3d7131697cd5ed50ee385fa59086385a1ae1297a4c4f90edd7b0608ac2');
  const script = spend([sigBy(1)], body);
  assert.equal(script.length, 7858);
  assert.equal(toHex(script.subarray(0, 3)), '4d841e');
  assert.equal(pqCheckBudget(script.length), 1);
  assert.equal(pqCheckBudget(15_761), 2);
  assert.equal(pqCheckBudget(200 * SIG_BYTES), 20);
});

const signer = regularSigner(fromHex('42'.repeat(40)), fromHex('24'.repeat(20)));
const REAL: PqEnv = { message: MSG };

test('a single-key spend with a real Bonsai signature over the digest (context ZcashT) is valid', () => {
  const body = ops(push(signer.publicKey), OP.CHECKPQSIG);
  const sig = signer.sign(MSG, new TextEncoder().encode('ZcashT'));
  assert.deepEqual(run([sig], body, REAL), { status: 'valid' });
  // Signed without the context, or over another digest, it is not a signature of this spend: the spend is invalid.
  assert.equal(err(run([signer.sign(MSG, new Uint8Array())], body, REAL)), 'pq-null-fail');
  assert.equal(err(run([sig], body, { message: sha256(MSG) })), 'pq-null-fail');
  // A key that declines with an empty signature leaves false: the spend fails without an abort.
  assert.equal(err(run([new Uint8Array()], body, REAL)), 'eval-false');
});

test('the body must hash to the coin\'s commitment, and the coin must be format 0 scheme 1', () => {
  const body = ops(push(key(7)), OP.CHECKPQSIG);
  const other = ops(push(key(8)), OP.CHECKPQSIG);
  assert.equal(err(verifyPqSpend(spend([sigBy(7)], body), coinFor(other), STAND_IN)), 'pq-commitment');
  assert.equal(err(verifyPqSpend(spend([sigBy(7)], body), { ...coinFor(body), scheme: 2 }, STAND_IN)), 'pq-undefined-scheme');
  assert.deepEqual(run([sigBy(7)], body), { status: 'valid' });
});

test('input script: push-only, minimal pushes, at least one push, at most 7,812 bytes per argument', () => {
  const body = ops(OP.DROP, 0x51);
  const coin = coinFor(body);
  const check = (s: Uint8Array) => err(verifyPqSpend(s, coin, STAND_IN));
  assert.equal(check(concat(push(new Uint8Array(SIG_BYTES)), push(body))), 'valid');
  assert.equal(check(concat(push(new Uint8Array(SIG_BYTES + 1)), push(body))), 'pq-push-size');
  assert.equal(check(concat(Uint8Array.of(0x01, 0x05), push(body))), 'pq-push-encoding'); // OP_5 is shorter
  assert.equal(check(concat(Uint8Array.of(0x4c, 0x02, 0xaa, 0xbb), push(body))), 'pq-push-encoding');
  assert.equal(check(concat(Uint8Array.of(0x01, 0x00), push(body))), 'valid'); // one zero byte: a direct push is minimal
  assert.equal(check(concat(Uint8Array.of(0x4c, 0x4c), new Uint8Array(76), push(body))), 'valid'); // PUSHDATA1 from 76 bytes
  assert.equal(check(concat(Uint8Array.of(0x4c, 0x4b), new Uint8Array(75), push(body))), 'pq-push-encoding');
  assert.equal(check(concat(Uint8Array.of(0x4d, 0xff, 0x00), new Uint8Array(255), push(body))), 'pq-push-encoding');
  // At most 1,000 pushes, the body's included.
  assert.equal(check(concat(new Uint8Array(1000), push(body))), 'stack-size');
  assert.notEqual(check(concat(new Uint8Array(999), push(body))), 'stack-size');
  assert.equal(check(concat(Uint8Array.of(0x76), push(body))), 'pq-not-push-only');
  assert.equal(check(concat(Uint8Array.of(0x50), push(body))), 'pq-not-push-only'); // OP_RESERVED
  assert.equal(check(new Uint8Array()), 'pq-missing-body');
  assert.equal(check(concat(push(new Uint8Array(3)), Uint8Array.of(0x4d, 0x01))), 'pq-truncated-push');
});

test('the spend must end with exactly one item, and it must be true', () => {
  assert.equal(err(run([Uint8Array.of(1), Uint8Array.of(1)], ops(OP.DROP))), 'valid');
  assert.equal(err(run([Uint8Array.of(1), Uint8Array.of(1)], ops(0x61))), 'pq-clean-stack');
  assert.equal(err(run([], ops(0x00))), 'eval-false');
  assert.equal(err(run([], ops(0x61))), 'pq-clean-stack'); // nothing left
  // Items on the alternate stack are allowed.
  assert.equal(err(run([Uint8Array.of(9), Uint8Array.of(1)], ops(OP.SWAP, OP.TOALT))), 'valid');
});

test('legacy signature checks, 160-bit hashes and copy opcodes other than DUP/IFDUP are invalid even when not executed', () => {
  for (const bad of [0xac, 0xad, 0xae, 0xaf, 0xa6, 0xa7, 0xa9, 0x6e, 0x6f, 0x70, 0x78, 0x79, 0x7d]) {
    assert.equal(err(run([], ops(0x00, OP.IF, bad, OP.ENDIF, 0x51))), 'pq-refused-opcode', bad.toString(16));
  }
  assert.equal(err(run([], ops(0x00, OP.IF, OP.SHA256, OP.DUP, OP.IFDUP, OP.ENDIF, 0x51))), 'valid');
  // A refused byte inside pushed data is not an opcode.
  assert.equal(err(run([], ops(push(Uint8Array.of(0xac, 0xa9)), OP.DROP, 0x51))), 'valid');
});

test('IF and NOTIF take only an empty item or 0x01', () => {
  assert.equal(err(run([Uint8Array.of(1)], ops(OP.IF, 0x51, OP.ELSE, 0x00, OP.ENDIF))), 'valid');
  assert.equal(err(run([new Uint8Array()], ops(OP.NOTIF, 0x51, OP.ELSE, 0x00, OP.ENDIF))), 'valid');
  assert.equal(err(run([Uint8Array.of(2)], ops(OP.IF, 0x51, OP.ELSE, 0x00, OP.ENDIF))), 'pq-minimal-if');
  assert.equal(err(run([Uint8Array.of(0x00)], ops(OP.NOTIF, 0x51, OP.ELSE, 0x00, OP.ENDIF))), 'pq-minimal-if');
  // Unexecuted, it reads nothing.
  assert.equal(err(run([Uint8Array.of(2)], ops(0x00, OP.IF, OP.IF, OP.ENDIF, OP.ENDIF))), 'valid');
});

test('executed pushes in the body and numbers read by opcodes must be minimal', () => {
  assert.equal(err(run([], ops(0x4c, 0x01, 0x07, OP.DROP, 0x51))), 'minimal-data');
  assert.equal(err(run([], ops(0x00, OP.IF, 0x4c, 0x01, 0x07, OP.DROP, OP.ENDIF, 0x51))), 'valid'); // not executed
  assert.equal(err(run([Uint8Array.of(1, 0)], ops(0x51, OP.ADD, OP[2], OP.NUMEQUAL))), 'num'); // 0x0100 is a non-minimal 1
  assert.equal(err(run([Uint8Array.of(1)], ops(0x51, OP.ADD, OP[2], OP.NUMEQUAL))), 'valid');
});

test('DUP, IFDUP, SHA256, EQUAL, SWAP, ROT and ROLL refuse items over 520 bytes; SIZE and DROP do not', () => {
  const big = new Uint8Array(521).fill(1);
  const ok = new Uint8Array(520).fill(1);
  assert.equal(err(run([big], ops(OP.SIZE, 0x02, 0x09, 0x02, OP.NUMEQUAL, OP.SWAP))), 'pq-operand-size');
  assert.equal(err(run([big], ops(OP.SIZE, 0x02, 0x09, 0x02, OP.NUMEQUAL, OP.TOALT, OP.DROP, OP.FROMALT))), 'valid');
  assert.equal(err(run([big], ops(OP.DUP, OP.DROP))), 'pq-dup-size');
  assert.equal(err(run([ok], ops(OP.DUP, OP.EQUAL))), 'valid');
  assert.equal(err(run([new Uint8Array(521)], ops(OP.IFDUP, OP.DROP, 0x51))), 'pq-dup-size'); // false, still refused
  assert.equal(err(run([big], ops(OP.SHA256, OP.DROP, 0x51))), 'pq-operand-size');
  assert.equal(err(run([big, big], ops(OP.EQUAL))), 'pq-operand-size');
  assert.equal(err(run([big, Uint8Array.of(1), Uint8Array.of(1)], ops(OP.ROT, OP.DROP, OP.DROP))), 'pq-operand-size');
  assert.equal(err(run([big, Uint8Array.of(1)], ops(0x51, OP.ROLL, OP.DROP, OP.DROP, 0x51))), 'pq-operand-size');
  assert.equal(err(run([big, Uint8Array.of(1)], ops(0x00, OP.ROLL, OP.DROP, OP.DROP, 0x51))), 'valid'); // 0 ROLL moves nothing
  assert.equal(err(run([Uint8Array.of(1), big], ops(0x00, OP.ROLL, OP.DROP, OP.DROP, 0x51))), 'valid'); // not even the item under it
});

test('CHECKPQSIG family: sizes, empty signatures, failures and CHECKPQSIGADD', () => {
  const body = ops(push(key(3)), OP.CHECKPQSIG);
  assert.equal(err(run([sigBy(3)], body)), 'valid');
  assert.equal(err(run([sigBy(4)], body)), 'pq-null-fail'); // a non-empty signature that fails aborts the spend
  // A 100-byte signature in a script of under 7,812 bytes buys no check: the budget is charged before the size is read.
  assert.equal(err(run([sigBy(3).subarray(0, 100)], body)), 'pq-check-budget');
  // With a full-size argument paying for one check, the short signature reaches the size rule.
  assert.equal(err(run([sigBy(3), sigBy(3).subarray(0, 100)], body)), 'pq-signature-size');
  assert.equal(err(run([sigBy(3), sigBy(3).subarray(0, 100)], ops(OP.DROP, push(key(3)), OP.CHECKPQSIG))), 'valid');
  assert.equal(err(run([new Uint8Array()], ops(push(new Uint8Array(39)), OP.CHECKPQSIG, 0x51))), 'pq-pubkey-size'); // even when declining
  assert.equal(err(run([sigBy(3)], ops(push(key(3)), OP.CHECKPQSIGVERIFY, 0x51))), 'valid');
  assert.equal(err(run([new Uint8Array()], ops(push(key(3)), OP.CHECKPQSIGVERIFY, 0x51))), 'verify');
  // 2-of-3 with CHECKPQSIGADD (ZIP 273 "Single-key body"): arguments in reverse key order, an empty item for the key that does not sign.
  const t23 = ops(push(key(0x0a)), OP.CHECKPQSIG, push(key(0x0b)), OP.CHECKPQSIGADD, push(key(0x0c)), OP.CHECKPQSIGADD, OP[2], OP.NUMEQUAL);
  assert.equal(t23.length, 128);
  assert.equal(err(run([sigBy(0x0c), new Uint8Array(), sigBy(0x0a)], t23)), 'valid');
  assert.equal(spend([sigBy(0x0c), new Uint8Array(), sigBy(0x0a)], t23).length, 15_761);
  assert.equal(err(run([new Uint8Array(), sigBy(0x0b), new Uint8Array()], t23)), 'eval-false');
  assert.equal(err(run([sigBy(0x0c), new Uint8Array(), sigBy(0x0b)], t23)), 'pq-null-fail');
});

test('the check budget is floor(L / 7,812), capped at 20, charged only for non-empty signatures', () => {
  const n = 21;
  const keys = Array.from({ length: n }, (_, i) => key(i + 1));
  const body = ops(push(keys[0]), OP.CHECKPQSIG, ...keys.slice(1).flatMap((k) => [push(k), OP.CHECKPQSIGADD]), push(Uint8Array.of(n - 1)), OP.NUMEQUAL);
  // 20 signatures and one empty item (for the first key, which is checked first, so its argument is on top): valid.
  const args20 = keys.map((k, i) => (i === 0 ? new Uint8Array() : sigBy(k[0]))).reverse();
  assert.equal(err(run(args20, body)), 'valid');
  // 21 signatures: the input pays for 21, but the cap is 20.
  const args21 = keys.map((k) => sigBy(k[0])).reverse();
  assert.equal(err(run(args21, ops(body.subarray(0, body.length - 3), push(Uint8Array.of(n)), OP.NUMEQUAL))), 'pq-check-budget');
});

test('CHECKLOCKTIMEVERIFY runs against the transaction lock time and the input\'s finality', () => {
  const body = ops(push(Uint8Array.of(100)), OP.CLTV, OP.DROP, 0x51);
  assert.equal(err(run([], body, { ...STAND_IN, lockTime: 150, isFinal: false })), 'valid');
  assert.equal(err(run([], body, { ...STAND_IN, lockTime: 99, isFinal: false })), 'unsatisfied-locktime');
  assert.equal(err(run([], body, { ...STAND_IN, lockTime: 150, isFinal: true })), 'unsatisfied-locktime');
});
