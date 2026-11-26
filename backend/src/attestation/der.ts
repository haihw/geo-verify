/**
 * Just enough DER (X.690) parsing to read one X.509 extension by OID. Node's X509Certificate
 * verifies signatures and chains but does not expose arbitrary extensions.
 */
export interface DerNode {
  tag: number;
  /** Content bytes. */
  value: Uint8Array;
  /** Whole TLV. */
  raw: Uint8Array;
}

export class DerError extends Error {}

export function readDer(input: Uint8Array, offset = 0): { node: DerNode; next: number } {
  if (offset + 2 > input.length) throw new DerError('truncated DER');
  const tag = input[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError('high tag numbers not supported');
  let len = input[offset + 1]!;
  let header = 2;
  if (len & 0x80) {
    const bytes = len & 0x7f;
    if (bytes === 0 || bytes > 4 || offset + 2 + bytes > input.length) throw new DerError('bad DER length');
    len = 0;
    for (let i = 0; i < bytes; i++) len = len * 256 + input[offset + 2 + i]!;
    header += bytes;
  }
  const end = offset + header + len;
  if (end > input.length) throw new DerError('DER length exceeds input');
  return { node: { tag, value: input.subarray(offset + header, end), raw: input.subarray(offset, end) }, next: end };
}

export function derChildren(node: DerNode): DerNode[] {
  const out: DerNode[] = [];
  let offset = 0;
  while (offset < node.value.length) {
    const { node: child, next } = readDer(node.value, offset);
    out.push(child);
    offset = next;
  }
  return out;
}

export function decodeOid(bytes: Uint8Array): string {
  if (bytes.length === 0) throw new DerError('empty OID');
  const first = bytes[0]!;
  const parts = [Math.min(2, Math.floor(first / 40)), first - Math.min(2, Math.floor(first / 40)) * 40];
  let acc = 0;
  for (let i = 1; i < bytes.length; i++) {
    acc = acc * 128 + (bytes[i]! & 0x7f);
    if (!(bytes[i]! & 0x80)) { parts.push(acc); acc = 0; }
  }
  return parts.join('.');
}

const TAG_SEQUENCE = 0x30;
const TAG_OID = 0x06;
const TAG_BOOLEAN = 0x01;
const TAG_OCTET_STRING = 0x04;
const TAG_EXTENSIONS = 0xa3; // [3] EXPLICIT in TBSCertificate

/** Returns the extnValue content (the DER inside the OCTET STRING) of the extension, or null. */
export function findCertificateExtension(certificateDer: Uint8Array, oid: string): Uint8Array | null {
  const cert = readDer(certificateDer).node;
  if (cert.tag !== TAG_SEQUENCE) throw new DerError('certificate is not a SEQUENCE');
  const tbs = derChildren(cert)[0];
  if (!tbs || tbs.tag !== TAG_SEQUENCE) throw new DerError('missing TBSCertificate');
  const extensions = derChildren(tbs).find((n) => n.tag === TAG_EXTENSIONS);
  if (!extensions) return null;
  const list = derChildren(extensions)[0];
  if (!list || list.tag !== TAG_SEQUENCE) throw new DerError('malformed extensions');
  for (const ext of derChildren(list)) {
    const parts = derChildren(ext);
    const id = parts[0];
    if (!id || id.tag !== TAG_OID || decodeOid(id.value) !== oid) continue;
    const valueNode = parts[1]?.tag === TAG_BOOLEAN ? parts[2] : parts[1];
    if (!valueNode || valueNode.tag !== TAG_OCTET_STRING) throw new DerError('malformed extension value');
    return valueNode.value;
  }
  return null;
}
