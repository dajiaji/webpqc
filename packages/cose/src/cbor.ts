// Definite-length CBOR for COSE. A map key is an integer or a text string.
// Only the outer envelope may be tagged. Preserve the original protected bstr.
import { bytes, check, CoseError } from "./errors.ts";

/** An integer or text label. */
export type Label = number | string;
/** Supported header and extension claim values. */
export type CborValue =
  | Label
  | Uint8Array
  | boolean
  | null
  | CborValue[]
  | Map<Label, CborValue>;
export type Fields = Map<Label, CborValue>;

export function isLabel(value: unknown): value is Label {
  return typeof value === "string" || Number.isSafeInteger(value);
}

function head(major: number, n: number): Uint8Array {
  check(Number.isSafeInteger(n) && n >= 0, "invalid CBOR integer");
  const type = major << 5;
  if (n < 24) return Uint8Array.of(type + n);
  const width = n <= 255 ? 1 : n <= 65535 ? 2 : n <= 0xffffffff ? 4 : 8;
  const result = new Uint8Array(width + 1);
  result[0] = type +
    (width === 1 ? 24 : width === 2 ? 25 : width === 4 ? 26 : 27);
  for (let i = width; i > 0; i--) {
    result[i] = n % 256;
    n = Math.floor(n / 256);
  }
  return result;
}

// Callers supply maps in wire order, in particular 1, 3, -1 for thumbprints.
export function encode(
  value: CborValue,
  tags: number[] = [],
  allowFloats = false,
): Uint8Array {
  const parts = tags.map((tag) => head(6, tag));
  function write(v: CborValue, depth: number): void {
    check(depth <= 32, "CBOR nesting too deep");
    if (v === null || typeof v === "boolean") {
      parts.push(Uint8Array.of(v === null ? 246 : v ? 245 : 244));
    } else if (typeof v === "number") {
      if (Number.isInteger(v)) {
        parts.push(v < 0 ? head(1, -1 - v) : head(0, v));
        check(Number.isSafeInteger(v), "unsafe integer");
      } else {
        check(allowFloats && Number.isFinite(v), "invalid CBOR number");
        const data = new Uint8Array(9);
        data[0] = 251;
        new DataView(data.buffer).setFloat64(1, v);
        parts.push(data);
      }
    } else if (typeof v === "string" || v instanceof Uint8Array) {
      if (typeof v === "string") {
        check(!/[\uD800-\uDFFF]/u.test(v), "invalid Unicode");
      }
      const data = typeof v === "string" ? new TextEncoder().encode(v) : v;
      parts.push(head(typeof v === "string" ? 3 : 2, data.length), data);
    } else if (Array.isArray(v)) {
      parts.push(head(4, v.length));
      for (const item of v) write(item, depth + 1);
    } else {
      check(v instanceof Map, "unsupported CBOR value");
      parts.push(head(5, v.size));
      for (const [key, item] of v) {
        check(isLabel(key), "invalid CBOR label");
        write(key, depth + 1);
        write(item, depth + 1);
      }
    }
  }
  write(value, 0);
  const result = new Uint8Array(parts.reduce((len, p) => len + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

export function decode(
  input: Uint8Array,
  tags: number[] = [],
  allowDates = false,
): CborValue {
  // Snapshot input, including Node Buffers, before reading any lengths.
  const data = new Uint8Array(bytes(input, "CBOR input"));
  return decodeSnapshot(data, tags, allowDates, false);
}

// Byte strings in a key are views into one short-lived snapshot. Only copy
// validated output keys in the synchronous callback, never retain the views.
export function withKeyFields<T>(key: Uint8Array, read: (map: Fields) => T): T {
  const data = new Uint8Array(bytes(key, "COSE_Key"));
  try {
    const tags: number[] = [];
    const result = decodeSnapshot(data, tags, false, true);
    check(
      !tags.length && result instanceof Map,
      "expected an untagged COSE_Key",
    );
    return read(result);
  } finally {
    data.fill(0);
  }
}

function decodeSnapshot(
  data: Uint8Array,
  tags: number[],
  allowDates: boolean,
  borrowBytes: boolean,
): CborValue {
  let offset = 0;
  function take(n: number): Uint8Array {
    check(n <= data.length - offset, "truncated CBOR");
    offset += n;
    return data.subarray(offset - n, offset);
  }
  function argument(info: number): number {
    if (info < 24) return info;
    check(info <= 27, "invalid or indefinite CBOR length");
    let n = 0;
    for (const b of take(1 << (info - 24))) n = n * 256 + b;
    check(Number.isSafeInteger(n), "unsafe CBOR integer");
    return n;
  }
  function read(depth: number, label = false): CborValue {
    check(depth <= 32, "CBOR nesting too deep");
    const first = take(1)[0];
    const type = first >> 5;
    const info = first & 31;
    if (label) {
      check(type === 0 || type === 1 || type === 3, "invalid CBOR label");
    }
    if (type === 7) {
      if (info === 20 || info === 21) return info === 21;
      if (info === 22) return null;
      check(
        allowDates && info >= 25 && info <= 27,
        "unsupported CBOR simple value",
      );
      const raw = take(1 << (info - 24));
      const view = new DataView(raw.buffer, raw.byteOffset, raw.length);
      let n: number;
      if (info === 25) {
        const bits = view.getUint16(0);
        const exponent = (bits >> 10) & 31;
        check(exponent !== 31, "nonfinite CBOR number");
        n = (bits & 32768 ? -1 : 1) * ((bits & 1023) + (exponent ? 1024 : 0)) *
          2 ** ((exponent || 1) - 25);
      } else n = info === 26 ? view.getFloat32(0) : view.getFloat64(0);
      check(Number.isFinite(n), "nonfinite CBOR number");
      return n;
    }
    const n = argument(info);
    switch (type) {
      case 0:
        return n;
      case 1:
        check(n < Number.MAX_SAFE_INTEGER, "unsafe CBOR integer");
        return -1 - n;
      case 2: {
        const raw = take(n);
        return borrowBytes ? raw : raw.slice();
      }
      case 3: {
        const raw = take(n);
        try {
          return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true })
            .decode(raw);
        } catch {
          throw new CoseError("invalid UTF-8");
        }
      }
      case 4: {
        const values: CborValue[] = [];
        for (let i = 0; i < n; i++) values.push(read(depth + 1));
        return values;
      }
      case 5: {
        const map: Fields = new Map();
        for (let i = 0; i < n; i++) {
          const key = read(depth + 1, true) as Label;
          check(!map.has(key), "duplicate CBOR label");
          map.set(key, read(depth + 1));
        }
        return map;
      }
      default:
        throw new CoseError("unexpected CBOR tag");
    }
  }
  while (data[offset] >> 5 === 6) {
    check(tags.length < 2, "too many CBOR tags");
    tags.push(argument(data[offset++] & 31));
  }
  const result = read(0);
  check(offset === data.length, "trailing CBOR data");
  return result;
}

export function fields(input: Uint8Array, allowDates = false): Fields {
  const tags: number[] = [];
  const result = decode(input, tags, allowDates);
  check(!tags.length && result instanceof Map, "expected an untagged CBOR map");
  return result;
}
