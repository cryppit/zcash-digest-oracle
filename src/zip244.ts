// ZIP 244 transaction identifier and authorizing data digests, written from the ZIP text
// (spec/zip-0244.rst), recording every intermediate node so a mismatch can be located.
import { blake2b } from '@noble/hashes/blake2b';
import { compactSize, concat, fromHex, i64le, toHex } from './bytes.ts';
import type { OrchardBundle, TxV5 } from './tx.ts';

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
      // v6 (ZIP 229) moves the anchor to authorizing data and changes the personalization.
      const n = rec('sapling_spends_noncompact_digest', tx.version === 6
        ? H(P('ZTxIdSSpendNH_v6'), ...s.spends.flatMap((x) => [x.cv, x.rk]))
        : H(P('ZTxIdSSpendNHash'), ...s.spends.flatMap((x) => [x.cv, anchor, x.rk])));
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

  const orchard = rec('orchard_digest', orchardProtocolDigest(tx.orchard, tx.version === 6 ? ORCHARD_V6 : ORCHARD_V5, 'orchard', rec));
  const ironwood = tx.version === 6
    ? [rec('ironwood_digest', orchardProtocolDigest(tx.ironwood, IRONWOOD_V6, 'ironwood', rec))] : [];

  const digest = H(concat(P('ZcashTxHash_'), tx.consensusBranchId), header, transparent, sapling, orchard, ...ironwood);
  rec('txid_digest', digest);
  return { digest, nodes };
}

export function authTree(tx: TxV5): DigestTree {
  const nodes: Record<string, string> = {};
  const rec = (name: string, d: Uint8Array) => { nodes[name] = toHex(d); return d; };

  const scripts = rec('transparent_scripts_digest', H(P('ZTxAuthTransHash'), ...tx.vin.map((i) => i.scriptSig)));

  const s = tx.sapling;
  const v6 = tx.version === 6;
  const sPers = P(v6 ? 'ZTxAuthSapliH_v6' : 'ZTxAuthSapliHash');
  const sapling = rec('sapling_auth_digest', s
    ? H(sPers, ...s.spends.map((x) => x.zkproof), ...s.spends.map((x) => x.spendAuthSig),
      ...s.outputs.map((x) => x.zkproof), s.bindingSig, ...(v6 && s.anchor ? [s.anchor] : []))
    : H(sPers));

  const orchardAuth = (b: OrchardBundle | null, pers: string) => b
    ? H(P(pers), b.proofs, ...b.actions.map((a) => a.spendAuthSig), b.bindingSig, ...(v6 ? [b.anchor] : []))
    : H(P(pers));
  const orchard = rec('orchard_auth_digest', orchardAuth(tx.orchard, v6 ? 'ZTxAuthOrchaH_v6' : 'ZTxAuthOrchaHash'));
  const ironwood = v6 ? [rec('ironwood_auth_digest', orchardAuth(tx.ironwood, 'ZTxAuthIrnwdH_v6'))] : [];

  const digest = H(concat(P('ZTxAuthHash_'), tx.consensusBranchId), scripts, sapling, orchard, ...ironwood);
  rec('auth_digest', digest);
  return { digest, nodes };
}

/** The coin a transparent input spends: needed for the amounts and scriptPubKey commitments. */
export interface SpentOutput { value: bigint; scriptPubKey: Uint8Array /* raw script, no length prefix */ }

const VALID_HASH_TYPES = new Set([0x01, 0x02, 0x03, 0x81, 0x82, 0x83]);
const ANYONECANPAY = 0x80;

function isCoinbase(tx: TxV5): boolean {
  if (tx.vin.length !== 1) return false;
  const p = tx.vin[0].prevout;
  return p.subarray(0, 32).every((b) => b === 0) && p.subarray(32).every((b) => b === 0xff);
}

/**
 * ZIP 244 signature digest. `input` null means the digest for a Sapling Spend or Orchard Action
 * (hash_type SIGHASH_ALL, empty txin_sig_digest); otherwise the transparent input being signed.
 */
export function signatureDigest(
  tx: TxV5, spent: SpentOutput[], input: { index: number; hashType: number } | null,
): DigestTree {
  const id = txidTree(tx);
  const nodes: Record<string, string> = {};
  const rec = (name: string, d: Uint8Array) => { nodes[name] = toHex(d); return d; };
  const node = (name: string) => fromHex(id.nodes[name]);
  const header = rec('header_digest', node('header_digest'));
  const sapling = rec('sapling_digest', node('sapling_digest'));
  const orchard = rec('orchard_digest', node('orchard_digest'));
  const ironwood = tx.version === 6 ? [rec('ironwood_digest', node('ironwood_digest'))] : [];

  let transparent: Uint8Array;
  if (isCoinbase(tx) || tx.vin.length === 0) {
    if (input !== null) throw new Error('no signable transparent input in this transaction');
    transparent = node('transparent_digest');
  } else {
    if (spent.length !== tx.vin.length) throw new Error(`spent outputs: got ${spent.length}, need ${tx.vin.length}`);
    const hashType = input === null ? 0x01 : input.hashType;
    if (!VALID_HASH_TYPES.has(hashType)) throw new Error(`undefined hash_type 0x${hashType.toString(16)}`);
    if (input !== null && (input.index < 0 || input.index >= tx.vin.length)) throw new Error(`no transparent input ${input.index}`);
    const anyone = (hashType & ANYONECANPAY) !== 0;
    const base = hashType & 0x1f;

    const prevouts = rec('prevouts_sig_digest', anyone ? H(P('ZTxIdPrevoutHash')) : node('prevouts_digest'));
    const amounts = rec('amounts_sig_digest', anyone ? H(P('ZTxTrAmountsHash'))
      : H(P('ZTxTrAmountsHash'), ...spent.map((s) => i64le(s.value))));
    const scripts = rec('scriptpubkeys_sig_digest', anyone ? H(P('ZTxTrScriptsHash'))
      : H(P('ZTxTrScriptsHash'), ...spent.flatMap((s) => [compactSize(s.scriptPubKey.length), s.scriptPubKey])));
    const sequence = rec('sequence_sig_digest', anyone ? H(P('ZTxIdSequencHash')) : node('sequence_digest'));

    let outputs: Uint8Array;
    if (base === 0x01) {
      outputs = node('outputs_digest');
    } else if (base === 0x03) {
      if (input === null || input.index >= tx.vout.length) {
        throw new Error(`SIGHASH_SINGLE without a corresponding output for input ${input?.index}`);
      }
      const o = tx.vout[input.index];
      outputs = H(P('ZTxIdOutputsHash'), o.value, o.scriptPubKey);
    } else {
      outputs = H(P('ZTxIdOutputsHash'));
    }
    rec('outputs_sig_digest', outputs);

    let txin: Uint8Array;
    if (input === null) {
      txin = H(P('Zcash___TxInHash'));
    } else {
      const i = tx.vin[input.index];
      const s = spent[input.index];
      txin = H(P('Zcash___TxInHash'), i.prevout, i64le(s.value), compactSize(s.scriptPubKey.length), s.scriptPubKey, i.sequence);
    }
    rec('txin_sig_digest', txin);

    transparent = H(P('ZTxIdTranspaHash'), Uint8Array.of(hashType), prevouts, amounts, scripts, sequence, outputs, txin);
  }
  rec('transparent_sig_digest', transparent);

  const digest = H(concat(P('ZcashTxHash_'), tx.consensusBranchId), header, transparent, sapling, orchard, ...ironwood);
  rec('signature_digest', digest);
  return { digest, nodes };
}

interface OrchardPers { effects: string; c: string; m: string; n: string; withAnchor: boolean }
const ORCHARD_V5: OrchardPers = { effects: 'ZTxIdOrchardHash', c: 'ZTxIdOrcActCHash', m: 'ZTxIdOrcActMHash', n: 'ZTxIdOrcActNHash', withAnchor: true };
const ORCHARD_V6: OrchardPers = { effects: 'ZTxIdOrchardH_v6', c: 'ZTxIdOrcActCHash', m: 'ZTxIdOrcActMHash', n: 'ZTxIdOrcActNHash', withAnchor: false };
const IRONWOOD_V6: OrchardPers = { effects: 'ZTxIdIronwd_H_v6', c: 'ZTxIdIrnActCH_v6', m: 'ZTxIdIrnActMH_v6', n: 'ZTxIdIrnActNH_v6', withAnchor: false };

/** orchard_digest (v5, v6) or ironwood_digest_v6: same shape, per-pool personalizations; v6 omits the anchor. */
function orchardProtocolDigest(
  o: OrchardBundle | null, pers: OrchardPers, prefix: string, rec: (n: string, d: Uint8Array) => Uint8Array,
): Uint8Array {
  if (!o) return H(P(pers.effects));
  const c = rec(`${prefix}_actions_compact_digest`, H(P(pers.c),
    ...o.actions.flatMap((a) => [a.nullifier, a.cmx, a.ephemeralKey, a.encCiphertext.subarray(0, 52)])));
  const m = rec(`${prefix}_actions_memos_digest`, H(P(pers.m), ...o.actions.map((a) => a.encCiphertext.subarray(52, 564))));
  const n = rec(`${prefix}_actions_noncompact_digest`, H(P(pers.n),
    ...o.actions.flatMap((a) => [a.cv, a.rk, a.encCiphertext.subarray(564), a.outCiphertext])));
  return H(P(pers.effects), c, m, n, o.flags, o.valueBalance, ...(pers.withAnchor ? [o.anchor] : []));
}
