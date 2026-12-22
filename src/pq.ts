// Spending a PQ coin (ZIP 273 "Spending a PQ output"), as zcash_script 0.7.0's src/pq.rs runs it and Zebra 8.0.0 calls it:
// the input script is push-only with minimal pushes (1 to 1,000 of them, at most 174,080 bytes); its last push is the
// body, at most 10,000 bytes, which must hash to the coin's commitment (BLAKE2b-256, "ZcashIP273Script"); the other
// pushes are the arguments, at most 7,812 bytes each, which start the stack. The body then runs under the PQ rules of
// src/script.ts with a check budget of min(floor(L / 7,812), 20) for an input script of L bytes, and must leave exactly
// one item, which must be true. Scheme 1 is Bonsai (src/bonsai.ts) over the input's ZIP 248 signature digest with the
// context "ZcashT".
import { blake2b } from '@noble/hashes/blake2b';
import { bonsaiVerify, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from './bonsai.ts';
import { evalScript, ScriptError, type ScriptVerdict } from './script.ts';

export const MAX_INPUT_SCRIPT_BYTES = 170 * 1024;
export const MAX_ARGUMENT_BYTES = 7_812;
export const MAX_BODY_BYTES = 10_000;
export const MAX_INPUT_CHECKS = 20;
const MAX_PUSHES = 1000;
const CONTEXT = new TextEncoder().encode('ZcashT');

export interface PqCoin { format: number; scheme: number; commitment: Uint8Array }
export interface PqEnv {
  /** The input's ZIP 248 variant 0 signature digest. */
  message: Uint8Array;
  lockTime?: number;
  isFinal?: boolean;
  /** The scheme's verification; Bonsai with the context "ZcashT" unless a test supplies a stand-in. */
  verify?: (sig: Uint8Array, pk: Uint8Array, message: Uint8Array) => boolean;
}

/** A format 0 commitment: BLAKE2b-256 of the body, personalization "ZcashIP273Script". */
export function pqCommitment(body: Uint8Array): Uint8Array {
  return blake2b(body, { dkLen: 32, personalization: new TextEncoder().encode('ZcashIP273Script') });
}

/** ZIP 273 "Check budget" for an input script of `len` bytes. */
export function pqCheckBudget(len: number): number {
  return Math.min(Math.floor(len / SIGNATURE_BYTES), MAX_INPUT_CHECKS);
}

class PqError extends Error {
  readonly code: string;
  constructor(code: string, detail?: string) { super(detail ?? code); this.code = code; }
}

/** Reads one push of a PQ input script; every push must be in its shortest encoding (pq.rs read_push). */
function readPush(s: Uint8Array, at: number, limit: number): { value: Uint8Array; next: number } {
  const op = s[at];
  if (op === 0x00) return { value: new Uint8Array(), next: at + 1 };
  if (op === 0x4f) return { value: Uint8Array.of(0x81), next: at + 1 };
  if (op >= 0x51 && op <= 0x60) return { value: Uint8Array.of(op - 0x50), next: at + 1 };
  if (op < 0x01 || op > 0x4e) throw new PqError('pq-not-push-only');
  let i = at + 1;
  let len = op;
  if (op >= 0x4c) {
    const w = op === 0x4c ? 1 : op === 0x4d ? 2 : 4;
    if (i + w > s.length) throw new PqError('pq-truncated-push');
    len = 0;
    for (let k = w - 1; k >= 0; k--) len = len * 256 + s[i + k];
    i += w;
  }
  if (len > limit) throw new PqError('pq-push-size');
  if (i + len > s.length) throw new PqError('pq-truncated-push');
  const value = s.subarray(i, i + len);
  const minimal = op === 0x4c ? len >= 0x4c : op === 0x4d ? len >= 0x100 : op === 0x4e ? len >= 0x10000
    : !(len === 1 && (value[0] === 0x81 || (value[0] >= 1 && value[0] <= 16)));
  if (!minimal) throw new PqError('pq-push-encoding');
  return { value, next: i + len };
}

/**
 * SpendingInput::scan: the pushes of a PQ input script, the body last. Throws when the script is not a well-formed PQ
 * input script (too long, a non-push or non-minimal push, too many pushes, no body, a body over 10,000 bytes).
 */
function scanPqInput(inputScript: Uint8Array): Uint8Array[] {
  if (inputScript.length > MAX_INPUT_SCRIPT_BYTES) throw new PqError('pq-input-size');
  const items: Uint8Array[] = [];
  for (let at = 0; at < inputScript.length;) {
    if (items.length === MAX_PUSHES) throw new PqError('stack-size');
    const { value, next } = readPush(inputScript, at, MAX_INPUT_SCRIPT_BYTES);
    items.push(value);
    at = next;
  }
  if (items.length === 0) throw new PqError('pq-missing-body');
  if (items[items.length - 1].length > MAX_BODY_BYTES) throw new PqError('script-size');
  return items;
}

/** The body a PQ input script reveals (its last push), or null when the script is not a well-formed PQ input script. */
export function pqInputBody(inputScript: Uint8Array): Uint8Array | null {
  try {
    const items = scanPqInput(inputScript);
    return items[items.length - 1];
  } catch (e) {
    if (e instanceof PqError || e instanceof ScriptError) return null;
    throw e;
  }
}

/** Verify a PQ input's script against the PQ coin it spends. */
export function verifyPqSpend(inputScript: Uint8Array, coin: PqCoin, env: PqEnv): ScriptVerdict {
  try {
    if (!(coin.format === 0 && coin.scheme === 1)) throw new PqError('pq-undefined-scheme', `(format ${coin.format}, scheme ${coin.scheme})`);
    const items = scanPqInput(inputScript);
    const body = items[items.length - 1];
    const commitment = pqCommitment(body);
    if (!(commitment.length === coin.commitment.length && commitment.every((x, i) => x === coin.commitment[i]))) {
      throw new PqError('pq-commitment', 'the body does not hash to the coin\'s commitment');
    }
    // parse_input_stack: the arguments, each at most 7,812 bytes.
    const args = items.slice(0, -1);
    if (args.some((a) => a.length > MAX_ARGUMENT_BYTES)) throw new PqError('pq-push-size');
    const verify = env.verify ?? ((sig, pk, msg) => bonsaiVerify(pk, msg, CONTEXT, sig));
    const stack = evalScript(body, args, { sighash: env.message, sigHashAllOnly: true, lockTime: env.lockTime, isFinal: env.isFinal }, {
      verify: (sig, pk) => verify(sig, pk, env.message),
      publicKeyBytes: PUBLIC_KEY_BYTES,
      signatureBytes: SIGNATURE_BYTES,
      checksLeft: pqCheckBudget(inputScript.length),
    });
    if (stack.length !== 1) return { status: 'invalid', error: 'pq-clean-stack' };
    const top = stack[0];
    const truthy = top.some((b, i) => b !== 0 && !(i === top.length - 1 && b === 0x80));
    return truthy ? { status: 'valid' } : { status: 'invalid', error: 'eval-false' };
  } catch (e) {
    if (e instanceof PqError) return { status: 'invalid', error: e.code };
    if (e instanceof ScriptError) return e.code === 'unsupported' ? { status: 'unsupported', detail: e.message } : { status: 'invalid', error: e.code };
    throw e;
  }
}
