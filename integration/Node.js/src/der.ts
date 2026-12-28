/** The value of the first element, if it has this tag; it is a part of the same memory */
export function derValue(data: Uint8Array | undefined, tag: number): Uint8Array | undefined {
  if (!data || data.length < 2 || data[0] !== tag) return undefined;
  let start = 2;
  let size = data[1]!;
  if (size >= 0x80) {
    start += size & 0x7f;
    size = data.subarray(2, start).reduce((length, octet) => length * 256 + octet, 0);
  }
  return start + size <= data.length ? data.subarray(start, start + size) : undefined;
}
