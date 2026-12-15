import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Reader, fromHex, toHex } from '../src/bytes.ts';

test('compactSize reads 1-, 3- and 5-byte forms', () => {
  assert.equal(new Reader(fromHex('fc')).compactSize(), 0xfc);
  assert.equal(new Reader(fromHex('fdfd00')).compactSize(), 0xfd);
  assert.equal(new Reader(fromHex('fe00000100')).compactSize(), 0x10000);
});

test('compactSize rejects non-canonical encodings', () => {
  assert.throws(() => new Reader(fromHex('fd0100')).compactSize(), /non-canonical/);
  assert.throws(() => new Reader(fromHex('feffff0000')).compactSize(), /non-canonical/);
});

test('reading past the end throws instead of returning short data', () => {
  const r = new Reader(fromHex('0102'));
  assert.throws(() => r.bytes(3), /truncated/);
});

test('hex round-trips and rejects odd length', () => {
  assert.equal(toHex(fromHex('00ff10')), '00ff10');
  assert.throws(() => fromHex('abc'), /hex/);
});
