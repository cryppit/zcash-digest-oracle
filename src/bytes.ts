// Byte helpers and a strict cursor for Zcash field encodings.

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error('invalid hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function toHex(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

/** Zcash's MAX_SIZE for compactSize-prefixed values (0x02000000). */
const MAX_COMPACT_SIZE = 0x02000000;

export class Reader {
  pos = 0;
  readonly buf: Uint8Array;
  constructor(buf: Uint8Array) { this.buf = buf; }

  get remaining(): number { return this.buf.length - this.pos; }

  bytes(n: number): Uint8Array {
    if (n < 0 || this.pos + n > this.buf.length) throw new Error(`truncated: need ${n} bytes at offset ${this.pos}`);
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8(): number { return this.bytes(1)[0]; }

  u32(): number {
    const b = this.bytes(4);
    return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true);
  }

  compactSize(): number {
    const first = this.u8();
    let n: number;
    if (first < 0xfd) return first;
    if (first === 0xfd) {
      const b = this.bytes(2); n = b[0] | (b[1] << 8);
      if (n < 0xfd) throw new Error('non-canonical compactSize');
    } else if (first === 0xfe) {
      n = this.u32();
      if (n < 0x10000) throw new Error('non-canonical compactSize');
    } else {
      throw new Error('compactSize too large');
    }
    if (n > MAX_COMPACT_SIZE) throw new Error('compactSize too large');
    return n;
  }

  /** A compactSize-prefixed byte string, returned with its prefix (its field encoding). */
  varField(): Uint8Array {
    const start = this.pos;
    const n = this.compactSize();
    this.bytes(n);
    return this.buf.subarray(start, this.pos);
  }
}

export function compactSize(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) throw new Error('bad compactSize');
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return concat(Uint8Array.of(0xfe), u32le(n));
}

export function i64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, v, true);
  return b;
}
