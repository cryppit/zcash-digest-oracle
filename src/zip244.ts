// ZIP 244 transaction identifier and authorizing data digests, written from the ZIP text
// (spec/zip-0244.rst), recording every intermediate node so a mismatch can be located.
import { blake2b } from '@noble/hashes/blake2b';
import { concat, toHex } from './bytes.ts';
import type { TxV5 } from './tx.ts';

const enc = new TextEncoder();

function H(personalization: Uint8Array, ...parts: Uint8Array[]): Uint8Array {
  if (personalization.length !== 16) throw new Error('personalization must be 16 bytes');
  return blake2b(concat(...parts), { dkLen: 32, personalization });
}
const P = (s: string) => enc.encode(s);

export interface DigestTree { digest: Uint8Array; nodes: Record<string, string> }

export function txidTree(tx: TxV5): DigestTree {
  const nodes: Record<string, string> = {};
  const rec = (name: string, d: Uint8Array) => { nodes[name] = toHex(d); return d; };

  const header = rec('header_digest', H(P('ZTxIdHeadersHash'),
    tx.header, tx.versionGroupId, tx.consensusBranchId, tx.lockTime, tx.expiryHeight));

  let transparent: Uint8Array;
  if (tx.vin.length + tx.vout.length === 0) {
    transparent = H(P('ZTxIdTranspaHash'));
  } else {
    const prevouts = rec('prevouts_digest', H(P('ZTxIdPrevoutHash'), ...tx.vin.map((i) => i.prevout)));
    const sequence = rec('sequence_digest', H(P('ZTxIdSequencHash'), ...tx.vin.map((i) => i.sequence)));
    const outputs = rec('outputs_digest', H(P('ZTxIdOutputsHash'), ...tx.vout.flatMap((o) => [o.value, o.scriptPubKey])));
    transparent = H(P('ZTxIdTranspaHash'), prevouts, sequence, outputs);
  }
  rec('transparent_digest', transparent);

  let sapling: Uint8Array;
  const s = tx.sapling;
  if (!s) {
    sapling = H(P('ZTxIdSaplingHash'));
  } else {
    let spends: Uint8Array;
    if (s.spends.length === 0) {
      spends = H(P('ZTxIdSSpendsHash'));
    } else {
      const anchor = s.anchor!;
      const c = rec('sapling_spends_compact_digest', H(P('ZTxIdSSpendCHash'), ...s.spends.map((x) => x.nullifier)));
      const n = rec('sapling_spends_noncompact_digest',
        H(P('ZTxIdSSpendNHash'), ...s.spends.flatMap((x) => [x.cv, anchor, x.rk])));
      spends = H(P('ZTxIdSSpendsHash'), c, n);
    }
    rec('sapling_spends_digest', spends);
    let outputs: Uint8Array;
    if (s.outputs.length === 0) {
      outputs = H(P('ZTxIdSOutputHash'));
    } else {
      const c = rec('sapling_outputs_compact_digest', H(P('ZTxIdSOutC__Hash'),
        ...s.outputs.flatMap((o) => [o.cmu, o.ephemeralKey, o.encCiphertext.subarray(0, 52)])));
      const m = rec('sapling_outputs_memos_digest', H(P('ZTxIdSOutM__Hash'),
        ...s.outputs.map((o) => o.encCiphertext.subarray(52, 564))));
      const n = rec('sapling_outputs_noncompact_digest', H(P('ZTxIdSOutN__Hash'),
        ...s.outputs.flatMap((o) => [o.cv, o.encCiphertext.subarray(564), o.outCiphertext])));
      outputs = H(P('ZTxIdSOutputHash'), c, m, n);
    }
    rec('sapling_outputs_digest', outputs);
    sapling = H(P('ZTxIdSaplingHash'), spends, outputs, s.valueBalance);
  }
  rec('sapling_digest', sapling);

  let orchard: Uint8Array;
  const o = tx.orchard;
  if (!o) {
    orchard = H(P('ZTxIdOrchardHash'));
  } else {
    const c = rec('orchard_actions_compact_digest', H(P('ZTxIdOrcActCHash'),
      ...o.actions.flatMap((a) => [a.nullifier, a.cmx, a.ephemeralKey, a.encCiphertext.subarray(0, 52)])));
    const m = rec('orchard_actions_memos_digest', H(P('ZTxIdOrcActMHash'),
      ...o.actions.map((a) => a.encCiphertext.subarray(52, 564))));
    const n = rec('orchard_actions_noncompact_digest', H(P('ZTxIdOrcActNHash'),
      ...o.actions.flatMap((a) => [a.cv, a.rk, a.encCiphertext.subarray(564), a.outCiphertext])));
    orchard = H(P('ZTxIdOrchardHash'), c, m, n, o.flags, o.valueBalance, o.anchor);
  }
  rec('orchard_digest', orchard);

  const digest = H(concat(P('ZcashTxHash_'), tx.consensusBranchId), header, transparent, sapling, orchard);
  rec('txid_digest', digest);
  return { digest, nodes };
}

export function authTree(tx: TxV5): DigestTree {
  const nodes: Record<string, string> = {};
  const rec = (name: string, d: Uint8Array) => { nodes[name] = toHex(d); return d; };

  const scripts = rec('transparent_scripts_digest', H(P('ZTxAuthTransHash'), ...tx.vin.map((i) => i.scriptSig)));

  const s = tx.sapling;
  const sapling = rec('sapling_auth_digest', s
    ? H(P('ZTxAuthSapliHash'), ...s.spends.map((x) => x.zkproof), ...s.spends.map((x) => x.spendAuthSig),
      ...s.outputs.map((x) => x.zkproof), s.bindingSig)
    : H(P('ZTxAuthSapliHash')));

  const o = tx.orchard;
  const orchard = rec('orchard_auth_digest', o
    ? H(P('ZTxAuthOrchaHash'), o.proofs, ...o.actions.map((a) => a.spendAuthSig), o.bindingSig)
    : H(P('ZTxAuthOrchaHash')));

  const digest = H(concat(P('ZTxAuthHash_'), tx.consensusBranchId), scripts, sapling, orchard);
  rec('auth_digest', digest);
  return { digest, nodes };
}
