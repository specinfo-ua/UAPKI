// Values of the types to JSON and back

import { native } from "./native.ts";
import { FIELDS } from "./tables.ts";

/** For the tests: an answer that does not match the description of the API is an error */
export const testing = { strict: false };

/** The parameters without the fields that are not set. The memory given by "ptr" is added to keep */
export function encode(value: unknown, keep: Uint8Array[]): unknown {
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("base64");
  if (value instanceof Date) return value.toISOString().slice(0, 19).replace("T", " ");
  if (Array.isArray(value)) return value.map((item) => encode(item, keep));
  if (typeof value !== "object" || value === null) return value;

  const fields: Record<string, unknown> = {};
  for (const [name, item] of Object.entries(value)) {
    if (item === undefined || item === null) continue;
    if (name === "ptr" && item instanceof Uint8Array) {
      keep.push(item);
      fields.ptr = native().address(item);
      fields.size ??= item.byteLength;
    } else {
      fields[name] = encode(item, keep);
    }
  }
  return fields;
}

const EMPTY: Record<string, unknown> = { string: "", hex: "", int: 0, bool: false };

/** kind: the type from the description of the API, for example "bytes[]?" */
export function decode(value: unknown, kind: string): unknown {
  const optional = kind.endsWith("?");
  const type = optional ? kind.slice(0, -1) : kind;
  if (type === "hex|string{}") return value ?? undefined;

  const suffix = type.slice(-2);
  if (suffix === "[]" || suffix === "{}") {
    const item = type.slice(0, -2);
    if (value === undefined || value === null) return optional ? undefined : suffix === "[]" ? [] : {};
    if (typeof value === "string") return value ? value.split(";") : []; // the addresses of time-stamping services
    if (suffix === "[]") return (value as unknown[]).map((element) => decodeOne(element, item));
    return Object.fromEntries(Object.entries(value).map(([name, element]) => [name, decodeOne(element, item)]));
  }
  if (value === undefined || value === null) return optional ? undefined : decodeAbsent(type);
  return decodeOne(value, type);
}

function decodeAbsent(type: string): unknown {
  return type in FIELDS ? decodeOne({}, type) : type === "bytes" ? Buffer.alloc(0) : type === "time" ? new Date(NaN) : (EMPTY[type] ?? "");
}

function decodeOne(value: unknown, type: string): unknown {
  if (type === "bytes") return Buffer.from(value as string, "base64");
  if (type === "time") return new Date((value as string).replace(" ", "T") + "Z");
  const fields = FIELDS[type];
  if (!fields) return value;

  const answer = value as Record<string, unknown>;
  if (testing.strict && type !== "ErrorDetails") {
    // After an error the result may have fields of the method. A flag that is not set and an empty list may be left out
    const extra = Object.keys(answer).filter((name) => !(name in fields));
    const absent = Object.entries(fields).filter(([name, kind]) => !/(\?|\[\]|bool)$/.test(kind) && (answer[name] ?? undefined) === undefined);
    if (extra.length || absent.length) throw new Error(`${type}: not described ${extra}, absent ${absent.map(([name]) => name)}`);
  }
  const result: Record<string, unknown> = {};
  for (const [name, kind] of Object.entries(fields)) {
    const field = decode(answer[name], kind);
    if (field !== undefined) result[name] = field;
  }
  return result;
}
