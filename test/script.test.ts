import { test } from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { sha1 } from '@noble/hashes/sha1';
import { ripemd160 } from '@noble/hashes/ripemd160';
import { fromHex, toHex, concat } from '../src/bytes.ts';
import { evalScript, verifyScript, scriptNum, serializeNum, ScriptError, type ScriptEnv } from '../src/script.ts';

// The general script interpreter, written from zcash_script 0.7.0 (the crate Zebra pins) with Zebra's flags
// P2SH | CHECKLOCKTIMEVERIFY, plus SigHashAllOnly for v7. Expected values follow Bitcoin's legacy script semantics.
const MSG = sha256(new TextEncoder().encode('script sighash'));
const ENV: ScriptEnv = { sighash: MSG, sigHashAllOnly: false, lockTime: 150, isFinal: false };
const b = (...x: number[]) => Uint8Array.of(...x);
const push = (d: Uint8Array) => (d.length === 0 ? b(0) : d.length <= 75 ? concat(b(d.length), d) : d.length <= 255 ? concat(b(0x4c, d.length), d) : concat(b(0x4d, d.length & 0xff, d.length >> 8), d));
const S = (...parts: Array<number | Uint8Array>) => concat(...parts.map((p) => (typeof p === 'number' ? b(p) : push(p))));
const run = (script: Uint8Array, stack: Uint8Array[] = [], env: ScriptEnv = ENV) => evalScript(script, stack, env).map(toHex);
const fails = (script: Uint8Array, code: string, stack: Uint8Array[] = [], env: ScriptEnv = ENV) =>
  assert.throws(() => evalScript(script, stack, env), (e: unknown) => e instanceof ScriptError && e.code === code);
const n = (x: number) => toHex(serializeNum(BigInt(x)));

const OP = {
  0: 0x00, PUSHDATA1: 0x4c, NEG1: 0x4f, RESERVED: 0x50, 1: 0x51, 2: 0x52, 3: 0x53, 16: 0x60, NOP: 0x61, VER: 0x62, IF: 0x63,
  NOTIF: 0x64, VERIF: 0x65, VERNOTIF: 0x66, ELSE: 0x67, ENDIF: 0x68, VERIFY: 0x69, RETURN: 0x6a, TOALT: 0x6b, FROMALT: 0x6c,
  DROP2: 0x6d, DUP2: 0x6e, DUP3: 0x6f, OVER2: 0x70, ROT2: 0x71, SWAP2: 0x72, IFDUP: 0x73, DEPTH: 0x74, DROP: 0x75, DUP: 0x76,
  NIP: 0x77, OVER: 0x78, PICK: 0x79, ROLL: 0x7a, ROT: 0x7b, SWAP: 0x7c, TUCK: 0x7d, CAT: 0x7e, SIZE: 0x82, EQUAL: 0x87,
  EQUALVERIFY: 0x88, ADD1: 0x8b, SUB1: 0x8c, MUL2: 0x8d, NEGATE: 0x8f, ABS: 0x90, NOT: 0x91, NOTEQ0: 0x92, ADD: 0x93, SUB: 0x94,
  MUL: 0x95, BOOLAND: 0x9a, BOOLOR: 0x9b, NUMEQUAL: 0x9c, NUMEQUALVERIFY: 0x9d, NUMNOTEQUAL: 0x9e, LT: 0x9f, GT: 0xa0,
  LTE: 0xa1, GTE: 0xa2, MIN: 0xa3, MAX: 0xa4, WITHIN: 0xa5, RIPEMD160: 0xa6, SHA1: 0xa7, SHA256: 0xa8, HASH160: 0xa9,
  HASH256: 0xaa, CODESEP: 0xab, CHECKSIG: 0xac, CHECKSIGVERIFY: 0xad, CHECKMULTISIG: 0xae, CHECKMULTISIGVERIFY: 0xaf,
  NOP1: 0xb0, CLTV: 0xb1, NOP3: 0xb2, NOP10: 0xb9, UNKNOWN: 0xba,
} as const;

test('script numbers: little-endian sign-magnitude, minimal encoding not required, at most 4 bytes by default', () => {
  for (const [hex, v] of [['', 0n], ['01', 1n], ['81', -1n], ['7f', 127n], ['8000', 128n], ['8080', -128n], ['ff00', 255n],
    ['ffffff7f', 2147483647n], ['ffffffff', -2147483647n], ['80', 0n], ['0000', 0n], ['0100', 1n]] as const) {
    assert.equal(scriptNum(fromHex(hex)), v, hex);
  }
  for (const [v, hex] of [[0n, ''], [1n, '01'], [-1n, '81'], [127n, '7f'], [128n, '8000'], [-128n, '8080'], [2147483648n, '0000008000']] as const) {
    assert.equal(toHex(serializeNum(v)), hex);
  }
  assert.throws(() => scriptNum(fromHex('0000000001')), ScriptError);
  assert.equal(scriptNum(fromHex('0000000001'), 5), 4294967296n);
});

test('arithmetic may produce a 5-byte result, but a 5-byte operand fails', () => {
  assert.deepEqual(run(S(fromHex('ffffff7f'), OP[1], OP.ADD)), [n(2147483648)]);
  fails(S(fromHex('ffffff7f'), OP[1], OP.ADD, OP.ADD1), 'num');
});

test('push opcodes: OP_0, OP_1NEGATE, OP_1..OP_16, direct pushes and PUSHDATA1/2/4', () => {
  assert.deepEqual(run(S(OP[0], OP.NEG1, OP[1], OP[16])), ['', '81', '01', '10']);
  assert.deepEqual(run(concat(b(0x4c, 2, 0xaa, 0xbb), b(0x4d, 1, 0, 0xcc), b(0x4e, 1, 0, 0, 0, 0xdd))), ['aabb', 'cc', 'dd']);
  fails(b(0x02, 0xaa), 'read');
});

test('stack operations', () => {
  const [x1, x2, x3, x4, x5, x6] = ['01', '02', '03', '04', '05', '06'].map(fromHex);
  assert.deepEqual(run(S(OP.DUP), [x1]), ['01', '01']);
  assert.deepEqual(run(S(OP.DROP), [x1, x2]), ['01']);
  assert.deepEqual(run(S(OP.SWAP), [x1, x2]), ['02', '01']);
  assert.deepEqual(run(S(OP.ROT), [x1, x2, x3]), ['02', '03', '01']);
  assert.deepEqual(run(S(OP.OVER), [x1, x2]), ['01', '02', '01']);
  assert.deepEqual(run(S(OP.NIP), [x1, x2]), ['02']);
  assert.deepEqual(run(S(OP.TUCK), [x1, x2]), ['02', '01', '02']);
  assert.deepEqual(run(S(OP[2], OP.PICK), [x1, x2, x3]), ['01', '02', '03', '01']);
  assert.deepEqual(run(S(OP[2], OP.ROLL), [x1, x2, x3]), ['02', '03', '01']);
  assert.deepEqual(run(S(OP.DUP2), [x1, x2]), ['01', '02', '01', '02']);
  assert.deepEqual(run(S(OP.DUP3), [x1, x2, x3]), ['01', '02', '03', '01', '02', '03']);
  assert.deepEqual(run(S(OP.OVER2), [x1, x2, x3, x4]), ['01', '02', '03', '04', '01', '02']);
  assert.deepEqual(run(S(OP.ROT2), [x1, x2, x3, x4, x5, x6]), ['03', '04', '05', '06', '01', '02']);
  assert.deepEqual(run(S(OP.SWAP2), [x1, x2, x3, x4]), ['03', '04', '01', '02']);
  assert.deepEqual(run(S(OP.DROP2), [x1, x2, x3]), ['01']);
  assert.deepEqual(run(S(OP.IFDUP), [x1]), ['01', '01']);
  assert.deepEqual(run(S(OP.IFDUP), [new Uint8Array()]), ['']);
  assert.deepEqual(run(S(OP.DEPTH), [x1, x2]), ['01', '02', '02']);
  assert.deepEqual(run(S(OP.SIZE), [fromHex('aabbcc')]), ['aabbcc', '03']);
  assert.deepEqual(run(S(OP.TOALT, OP.DUP, OP.FROMALT), [x1, x2]), ['01', '01', '02']);
  fails(S(OP.FROMALT), 'invalid-stack-operation', [x1]);
  fails(S(OP.DUP), 'invalid-stack-operation');
  fails(S(OP[3], OP.PICK), 'invalid-stack-operation', [x1, x2, x3]);
  fails(S(OP.NEG1, OP.PICK), 'invalid-stack-operation', [x1]);
  fails(S(OP.ROT), 'invalid-stack-operation', [x1, x2]);
});

test('conditionals: IF/NOTIF/ELSE/ENDIF, nesting, and the unexecuted branch does not pop', () => {
  assert.deepEqual(run(S(OP[1], OP.IF, OP[2], OP.ELSE, OP[3], OP.ENDIF)), ['02']);
  assert.deepEqual(run(S(OP[0], OP.IF, OP[2], OP.ELSE, OP[3], OP.ENDIF)), ['03']);
  assert.deepEqual(run(S(OP[0], OP.NOTIF, OP[2], OP.ENDIF)), ['02']);
  assert.deepEqual(run(S(OP[0], OP.IF, OP.IF, OP[2], OP.ENDIF, OP.ELSE, OP[3], OP.ENDIF)), ['03']);
  // A second ELSE flips again (Bitcoin semantics).
  assert.deepEqual(run(S(OP[1], OP.IF, OP[2], OP.ELSE, OP[3], OP.ELSE, OP[16], OP.ENDIF)), ['02', '10']);
  // Any nonzero value is true; negative zero is false.
  assert.deepEqual(run(S(fromHex('0080'), OP.IF, OP[2], OP.ELSE, OP[3], OP.ENDIF)), ['03']);
  assert.deepEqual(run(S(fromHex('0001'), OP.IF, OP[2], OP.ENDIF)), ['02']);
  fails(S(OP.IF, OP.ENDIF), 'invalid-stack-operation');
  fails(S(OP.ELSE), 'unbalanced-conditional');
  fails(S(OP.ENDIF), 'unbalanced-conditional');
  fails(S(OP[1], OP.IF), 'unbalanced-conditional');
});

test('bad, disabled and reserved opcodes', () => {
  assert.deepEqual(run(S(OP[0], OP.IF, OP.RESERVED, OP.VER, OP.UNKNOWN, OP.RETURN, OP.ENDIF)), []);
  fails(S(OP.RESERVED), 'bad-opcode');
  fails(S(OP.VER), 'bad-opcode');
  fails(S(OP.UNKNOWN), 'bad-opcode');
  fails(S(OP[0], OP.IF, OP.VERIF, OP.ENDIF), 'bad-opcode');
  fails(S(OP[0], OP.IF, OP.VERNOTIF, OP.ENDIF), 'bad-opcode');
  for (const op of [OP.CAT, OP.MUL2, OP.MUL, OP.CODESEP]) fails(S(OP[0], OP.IF, op, OP.ENDIF), 'disabled-opcode');
  fails(S(OP.RETURN), 'op-return');
  assert.deepEqual(run(S(OP.NOP, OP.NOP1, OP.NOP3, OP.NOP10)), []);
});

test('limits: 201 counted opcodes, 1000 stack items (with the altstack), 520-byte pushes, 10000-byte scripts', () => {
  assert.deepEqual(run(new Uint8Array(201).fill(OP.NOP)), []);
  fails(new Uint8Array(202).fill(OP.NOP), 'op-count');
  // Pushes and OP_RESERVED in an unexecuted branch do not count; other bad opcodes do.
  assert.deepEqual(run(concat(S(OP[0], OP.IF), new Uint8Array(300).fill(OP.RESERVED), new Uint8Array(199).fill(OP.NOP), S(OP.ENDIF))), []);
  fails(concat(S(OP[0], OP.IF), new Uint8Array(200).fill(OP.VER), S(OP.ENDIF)), 'op-count');
  assert.equal(run(new Uint8Array(1000).fill(OP[1])).length, 1000);
  fails(new Uint8Array(1001).fill(OP[1]), 'stack-size');
  fails(concat(new Uint8Array(999).fill(OP[1]), S(OP.TOALT, OP[1], OP[1])), 'stack-size');
  assert.equal(run(S(new Uint8Array(520))).length, 1);
  fails(S(OP[0], OP.IF, new Uint8Array(521), OP.ENDIF), 'push-size');
  // 19 pushes of 520 bytes (523 bytes each) and 63 NOPs: exactly 10000 bytes.
  assert.equal(run(concat(...Array.from({ length: 19 }, () => S(new Uint8Array(520))), new Uint8Array(63).fill(OP.NOP))).length, 19);
  fails(new Uint8Array(10001).fill(OP[0]), 'script-size');
});

test('hash opcodes', () => {
  const x = fromHex('616263');
  assert.deepEqual(run(S(OP.SHA256), [x]), [toHex(sha256(x))]);
  assert.deepEqual(run(S(OP.SHA1), [x]), [toHex(sha1(x))]);
  assert.deepEqual(run(S(OP.RIPEMD160), [x]), [toHex(ripemd160(x))]);
  assert.deepEqual(run(S(OP.HASH160), [x]), [toHex(ripemd160(sha256(x)))]);
  assert.deepEqual(run(S(OP.HASH256), [x]), [toHex(sha256(sha256(x)))]);
});

test('numeric opcodes', () => {
  const N = (x: number) => serializeNum(BigInt(x));
  const one = (op: number, a: number) => run(S(op), [N(a)]);
  const two = (op: number, a: number, c: number) => run(S(op), [N(a), N(c)]);
  assert.deepEqual(one(OP.ADD1, 5), [n(6)]);
  assert.deepEqual(one(OP.SUB1, 0), [n(-1)]);
  assert.deepEqual(one(OP.NEGATE, 5), [n(-5)]);
  assert.deepEqual(one(OP.ABS, -5), [n(5)]);
  assert.deepEqual(one(OP.NOT, 0), ['01']);
  assert.deepEqual(one(OP.NOT, 7), ['']);
  assert.deepEqual(one(OP.NOTEQ0, 7), ['01']);
  assert.deepEqual(two(OP.ADD, 5, -7), [n(-2)]);
  assert.deepEqual(two(OP.SUB, 5, 7), [n(-2)]);
  assert.deepEqual(two(OP.BOOLAND, 5, 0), ['']);
  assert.deepEqual(two(OP.BOOLOR, 5, 0), ['01']);
  assert.deepEqual(two(OP.NUMEQUAL, 5, 5), ['01']);
  assert.deepEqual(two(OP.NUMNOTEQUAL, 5, 5), ['']);
  assert.deepEqual(two(OP.LT, 4, 5), ['01']);
  assert.deepEqual(two(OP.GT, 4, 5), ['']);
  assert.deepEqual(two(OP.LTE, 5, 5), ['01']);
  assert.deepEqual(two(OP.GTE, 4, 5), ['']);
  assert.deepEqual(two(OP.MIN, 4, -5), [n(-5)]);
  assert.deepEqual(two(OP.MAX, 4, -5), [n(4)]);
  assert.deepEqual(run(S(OP.WITHIN), [N(5), N(5), N(6)]), ['01']);
  assert.deepEqual(run(S(OP.WITHIN), [N(6), N(5), N(6)]), ['']);
  assert.deepEqual(run(S(OP.NUMEQUALVERIFY), [N(3), N(3)]), []);
  fails(S(OP.NUMEQUALVERIFY), 'verify', [N(3), N(4)]);
  // Non-minimal operands are accepted (MINIMALDATA is policy).
  assert.deepEqual(run(S(OP.ADD), [fromHex('0500'), fromHex('01')]), [n(6)]);
  assert.deepEqual(run(S(OP.EQUAL), [fromHex('0500'), fromHex('05')]), ['']);
  fails(S(OP.EQUALVERIFY), 'verify', [fromHex('01'), fromHex('02')]);
  fails(S(OP.VERIFY), 'verify', [new Uint8Array()]);
});

test('CHECKLOCKTIMEVERIFY (BIP 65): same kind of lock time, not later than the transaction lock time, input not final', () => {
  const N = (x: number) => serializeNum(BigInt(x));
  assert.deepEqual(run(S(N(150), OP.CLTV)), [n(150)]);
  assert.deepEqual(run(S(N(0), OP.CLTV)), ['']);
  fails(S(N(151), OP.CLTV), 'unsatisfied-locktime');
  fails(S(N(500_000_000), OP.CLTV), 'unsatisfied-locktime');
  fails(S(N(100), OP.CLTV), 'unsatisfied-locktime', [], { ...ENV, isFinal: true });
  assert.deepEqual(run(S(N(500_000_001), OP.CLTV), [], { ...ENV, lockTime: 600_000_000 }), [n(500_000_001)]);
  fails(S(N(100), OP.CLTV), 'unsatisfied-locktime', [], { ...ENV, lockTime: 600_000_000 });
  fails(S(N(-1), OP.CLTV), 'negative-locktime');
  fails(S(OP.CLTV), 'invalid-stack-operation');
  // A 5-byte argument is allowed (lock times above 2^31); 6 bytes is not.
  fails(S(fromHex('0000000001'), OP.CLTV), 'unsatisfied-locktime');
  fails(S(fromHex('000000000001'), OP.CLTV), 'num');
  // Without the transaction lock time, a CLTV that runs cannot be checked.
  assert.throws(() => evalScript(S(N(1), OP.CLTV), [], { sighash: MSG, sigHashAllOnly: false }), (e: unknown) => e instanceof ScriptError && e.code === 'unsupported');
  assert.deepEqual(evalScript(S(OP[0], OP.IF, OP.CLTV, OP.ENDIF), [], { sighash: MSG, sigHashAllOnly: false }), []);
});

const K1 = fromHex('11'.repeat(32)), K2 = fromHex('22'.repeat(32));
const P1 = secp256k1.getPublicKey(K1, true), P2 = secp256k1.getPublicKey(K2, true);
const sig = (k: Uint8Array, ht = 0x01) => concat(secp256k1.sign(MSG, k, { lowS: true, prehash: false }).toDERRawBytes(), b(ht));

test('CHECKSIG / CHECKSIGVERIFY / CHECKMULTISIGVERIFY inside general scripts', () => {
  assert.deepEqual(run(S(OP.CHECKSIG), [sig(K1), P1]), ['01']);
  assert.deepEqual(run(S(OP.CHECKSIG), [sig(K2), P1]), ['']);
  assert.deepEqual(run(S(OP.CHECKSIG), [new Uint8Array(), P1]), ['']);
  assert.deepEqual(run(S(OP.CHECKSIG), [sig(K1), new Uint8Array()]), ['']);
  fails(S(OP.CHECKSIGVERIFY), 'verify', [sig(K2), P1]);
  const bad = sig(K1); bad[0] = 0x31;
  fails(S(OP.CHECKSIG), 'signature-encoding', [bad, P1]);
  fails(S(OP.CHECKSIG), 'hash-type-not-all', [sig(K1, 0x02), P1], { ...ENV, sigHashAllOnly: true });
  assert.deepEqual(run(S(OP.CHECKSIG), [sig(K1, 0x02), P1]), ['01']);
  assert.deepEqual(run(S(OP[2], P1, P2, OP[2], OP.CHECKMULTISIGVERIFY, OP[1]), [new Uint8Array(), sig(K1), sig(K2)]), ['01']);
  fails(S(OP[2], P2, P1, OP[2], OP.CHECKMULTISIGVERIFY), 'verify', [new Uint8Array(), sig(K1), sig(K2)]);
  // CHECKMULTISIG adds its key count to the opcode count: 0-of-20 after 180 NOPs is 180 + 1 + 20 = 201 (allowed);
  // after 181 NOPs it is 202.
  const ms = concat(S(OP[0], OP[0]), new Uint8Array(20).fill(OP[0]), S(serializeNum(20n), OP.CHECKMULTISIG));
  assert.deepEqual(run(concat(new Uint8Array(180).fill(OP.NOP), ms)), ['01']);
  fails(concat(new Uint8Array(181).fill(OP.NOP), ms), 'op-count');
  fails(S(OP[0], fromHex('15'), OP.CHECKMULTISIG), 'pubkey-count', [new Uint8Array()]);
  // More signatures than keys fails the script (SIG_COUNT); it is not a false result that OP_NOT could turn true.
  // Found by the head-to-head with zcash_script (tools/legacy-diff.ts), which no earlier test covered.
  fails(S(OP[2], P1, OP[1], OP.CHECKMULTISIG, OP.NOT), 'sig-count', [new Uint8Array(), sig(K1), sig(K1)]);
  fails(S(OP[2], P1, OP[1], OP.CHECKMULTISIG, OP.NOT), 'sig-count', [new Uint8Array(), new Uint8Array(), new Uint8Array()]);
});

// An atomic-swap HTLC, the shape seen on Mainnet: IF <lock> CLTV DROP <refund key> CHECKSIG ELSE SIZE 32 EQUALVERIFY
// HASH160 <h> EQUALVERIFY <claim key> CHECKSIG ENDIF.
const SECRET = fromHex('42'.repeat(32));
const HTLC = S(OP.IF, serializeNum(140n), OP.CLTV, OP.DROP, P1, OP.CHECKSIG, OP.ELSE, OP.SIZE, b(0x20), OP.EQUALVERIFY, OP.HASH160,
  ripemd160(sha256(SECRET)), OP.EQUALVERIFY, P2, OP.CHECKSIG, OP.ENDIF);
const P2SH = concat(b(0xa9, 0x14), ripemd160(sha256(HTLC)), b(0x87));

test('P2SH HTLC: the claim path with the secret and the refund path after the lock time both verify', () => {
  assert.deepEqual(verifyScript(S(sig(K2), SECRET, OP[0], HTLC), P2SH, ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(sig(K1), OP[1], HTLC), P2SH, ENV), { status: 'valid' });
});

test('P2SH HTLC: a wrong secret, a short secret, the refund before the lock time, or the wrong key fail', () => {
  assert.deepEqual(verifyScript(S(sig(K2), fromHex('43'.repeat(32)), OP[0], HTLC), P2SH, ENV), { status: 'invalid', error: 'verify' });
  assert.deepEqual(verifyScript(S(sig(K2), fromHex('42'.repeat(31)), OP[0], HTLC), P2SH, ENV), { status: 'invalid', error: 'verify' });
  assert.deepEqual(verifyScript(S(sig(K1), OP[1], HTLC), P2SH, { ...ENV, lockTime: 139 }), { status: 'invalid', error: 'unsatisfied-locktime' });
  assert.deepEqual(verifyScript(S(sig(K2), OP[1], HTLC), P2SH, ENV), { status: 'invalid', error: 'eval-false' });
});

test('verifyScript: scriptSig runs first (non-push allowed outside P2SH); the result must be true; P2SH needs push-only and a redeem script', () => {
  assert.deepEqual(verifyScript(S(OP[1], OP.DUP), S(OP.EQUAL), ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(OP[1]), S(OP[2], OP.EQUAL), ENV), { status: 'invalid', error: 'eval-false' });
  assert.deepEqual(verifyScript(new Uint8Array(), new Uint8Array(), ENV), { status: 'invalid', error: 'eval-false' });
  const redeem = S(OP[1]);
  const p2sh = concat(b(0xa9, 0x14), ripemd160(sha256(redeem)), b(0x87));
  assert.deepEqual(verifyScript(S(redeem), p2sh, ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(OP[1], OP.DROP, redeem), p2sh, ENV), { status: 'invalid', error: 'sig-push-only' });
  // The scriptSig's stack is what the redeem script runs on; conditionals do not carry over between scripts.
  assert.deepEqual(verifyScript(S(OP[1], OP.IF), S(OP[1], OP.ENDIF), ENV), { status: 'invalid', error: 'unbalanced-conditional' });
  // A P2SH-shaped script whose 20-byte push is not a direct push is not P2SH.
  const notP2sh = concat(b(0xa9, 0x4c, 0x14), ripemd160(sha256(redeem)), b(0x87));
  assert.deepEqual(verifyScript(S(redeem), notP2sh, ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(OP[0], redeem), notP2sh, ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(OP[0], redeem), p2sh, ENV), { status: 'valid' });
  assert.deepEqual(verifyScript(S(OP[0], S(OP[0])), concat(b(0xa9, 0x14), ripemd160(sha256(S(OP[0]))), b(0x87)), ENV), { status: 'invalid', error: 'eval-false' });
});

test('hybrid public keys are read as libsecp256k1 reads them: matching parity verifies, the other prefix is false', () => {
  const hy = secp256k1.getPublicKey(K1, false).slice(); hy[0] = 0x06 | (hy[64] & 1);
  assert.deepEqual(verifyScript(S(sig(K1)), S(hy, OP.CHECKSIG), ENV), { status: 'valid' });
  const wrong = hy.slice(); wrong[0] ^= 1;
  assert.deepEqual(verifyScript(S(sig(K1)), S(wrong, OP.CHECKSIG), ENV), { status: 'invalid', error: 'eval-false' });
});

test('CHECKMULTISIG in a general script: under SigHashAllOnly a signature the loop never reaches still fails the script', () => {
  // 2-of-2: the last signature (by K1) is tried against P2 first and fails, so the loop stops before the first one.
  const ms = S(OP[2], P1, P2, OP[2], OP.CHECKMULTISIG);
  const stack = [new Uint8Array(), sig(K1, 0x02), sig(K1)];
  assert.deepEqual(run(ms, stack), ['']);
  fails(ms, 'hash-type-not-all', stack, { ...ENV, sigHashAllOnly: true });
});
