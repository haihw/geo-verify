/**
 * A small, lenient BER (X.690) reader for CMS / PKCS #7 containers such as Apple's App Attest
 * receipts. Unlike der.ts it accepts indefinite lengths and constructed OCTET STRINGs, which CMS
 * encoders are allowed to use. Parts that are signed or verified (certificates, signed attributes)
 * must still be DER, and callers pass their exact bytes on.
 */
export interface BerNode {
  tag: number;
  constructed: boolean;
  /** Content bytes (for an indefinite length: everything between the header and the end-of-contents). */
  value: Uint8Array;
  /** The whole TLV, including the end-of-contents octets of an indefinite length. */
  raw: Uint8Array;
  /** True when the length was indefinite, so `raw` is not DER. */
  indefinite: boolean;
  /** Parsed contents of a constructed node; empty for a primitive one. */
  children: BerNode[];
}

export class BerError extends Error {}

const MAX_DEPTH = 32;

export function readBer(input: Uint8Array, offset = 0, depth = 0): { node: BerNode; next: number } {
  if (depth > MAX_DEPTH) throw new BerError('BER nested too deeply');
  if (offset + 2 > input.length) throw new BerError('truncated BER');
  const tag = input[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new BerError('high tag numbers not supported');
  const constructed = (tag & 0x20) !== 0;
  const first = input[offset + 1]!;

  if (first === 0x80) {
    if (!constructed) throw new BerError('indefinite length on a primitive');
    const children: BerNode[] = [];
    let pos = offset + 2;
    for (;;) {
      if (pos + 2 > input.length) throw new BerError('missing end-of-contents');
      if (input[pos] === 0 && input[pos + 1] === 0) break;
      const { node, next } = readBer(input, pos, depth + 1);
      children.push(node);
      pos = next;
    }
    const end = pos + 2;
    return { node: { tag, constructed, value: input.subarray(offset + 2, pos), raw: input.subarray(offset, end), indefinite: true, children }, next: end };
  }

  let len = first;
  let header = 2;
  if (first & 0x80) {
    const bytes = first & 0x7f;
    if (bytes > 4 || offset + 2 + bytes > input.length) throw new BerError('bad BER length');
    len = 0;
    for (let i = 0; i < bytes; i++) len = len * 256 + input[offset + 2 + i]!;
    header += bytes;
  }
  const end = offset + header + len;
  if (end > input.length) throw new BerError('BER length exceeds input');
  const value = input.subarray(offset + header, end);
  const children: BerNode[] = [];
  if (constructed) {
    let pos = 0;
    while (pos < value.length) {
      const { node, next } = readBer(value, pos, depth + 1);
      children.push(node);
      pos = next;
    }
  }
  return { node: { tag, constructed, value, raw: input.subarray(offset, end), indefinite: false, children }, next: end };
}

/** Parses exactly one value that spans the whole input. */
export function readBerExact(input: Uint8Array): BerNode {
  const { node, next } = readBer(input);
  if (next !== input.length) throw new BerError('trailing bytes after BER value');
  return node;
}

export const TAG = { INTEGER: 0x02, OCTET_STRING: 0x04, OID: 0x06, SEQUENCE: 0x30, SET: 0x31 } as const;

/** Content of an OCTET STRING, joining the segments of a constructed (0x24) one. */
export function octetString(node: BerNode): Buffer {
  if (node.tag === TAG.OCTET_STRING) return Buffer.from(node.value);
  if (node.tag === (TAG.OCTET_STRING | 0x20)) return Buffer.concat(node.children.map(octetString));
  throw new BerError('not an OCTET STRING');
}

/** A non-negative INTEGER that fits in a safe integer. */
export function smallInteger(node: BerNode): number {
  if (node.tag !== TAG.INTEGER || node.value.length === 0 || node.value.length > 6 || node.value[0]! & 0x80) {
    throw new BerError('not a small non-negative INTEGER');
  }
  let n = 0;
  for (const b of node.value) n = n * 256 + b;
  return n;
}
