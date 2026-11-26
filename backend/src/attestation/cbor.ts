/**
 * Minimal, strict CBOR (RFC 8949) decoder for App Attest objects. Supports definite-length items
 * only (Apple never sends indefinite ones), bounds every length against the input, and limits
 * nesting depth, so hostile input fails fast instead of allocating.
 */
export type CborValue = number | bigint | string | Uint8Array | boolean | null | undefined | CborValue[] | Map<CborValue, CborValue>;

export class CborError extends Error {}

const MAX_DEPTH = 16;

export function decodeCbor(input: Uint8Array): CborValue {
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  let offset = 0;

  const need = (n: number) => {
    if (offset + n > input.byteLength) throw new CborError('truncated CBOR');
  };
  const readArgument = (info: number): number | bigint => {
    if (info < 24) return info;
    if (info === 24) { need(1); return view.getUint8(offset++); }
    if (info === 25) { need(2); const v = view.getUint16(offset); offset += 2; return v; }
    if (info === 26) { need(4); const v = view.getUint32(offset); offset += 4; return v; }
    if (info === 27) {
      need(8);
      const v = view.getBigUint64(offset);
      offset += 8;
      return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
    }
    throw new CborError('indefinite or reserved length not supported');
  };
  const readLength = (info: number): number => {
    const len = readArgument(info);
    if (typeof len === 'bigint' || len > input.byteLength) throw new CborError('length out of range');
    return len;
  };

  const readItem = (depth: number): CborValue => {
    if (depth > MAX_DEPTH) throw new CborError('CBOR nesting too deep');
    need(1);
    const initial = view.getUint8(offset++);
    const major = initial >> 5;
    const info = initial & 0x1f;
    switch (major) {
      case 0: return readArgument(info);
      case 1: {
        const n = readArgument(info);
        return typeof n === 'bigint' ? -1n - n : -1 - n;
      }
      case 2: {
        const len = readLength(info);
        need(len);
        const bytes = input.subarray(offset, offset + len);
        offset += len;
        return bytes;
      }
      case 3: {
        const len = readLength(info);
        need(len);
        const text = new TextDecoder('utf-8', { fatal: true }).decode(input.subarray(offset, offset + len));
        offset += len;
        return text;
      }
      case 4: {
        const len = readLength(info);
        const items: CborValue[] = [];
        for (let i = 0; i < len; i++) items.push(readItem(depth + 1));
        return items;
      }
      case 5: {
        const len = readLength(info);
        const map = new Map<CborValue, CborValue>();
        for (let i = 0; i < len; i++) {
          const key = readItem(depth + 1);
          map.set(key, readItem(depth + 1));
        }
        return map;
      }
      case 6:
        readArgument(info); // tag number: ignored, the tagged item is returned as-is
        return readItem(depth + 1);
      default:
        if (info === 20) return false;
        if (info === 21) return true;
        if (info === 22) return null;
        if (info === 23) return undefined;
        throw new CborError('unsupported CBOR simple/float value');
    }
  };

  const value = readItem(0);
  if (offset !== input.byteLength) throw new CborError('trailing bytes after CBOR item');
  return value;
}

export function cborMapGet(value: CborValue, key: string | number): CborValue {
  return value instanceof Map ? value.get(key) : undefined;
}
