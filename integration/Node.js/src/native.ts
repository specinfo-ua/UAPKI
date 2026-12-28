// The native library: where it is and its functions (library/uapki/src/node-api.cpp)

import { createRequire } from "node:module";
import { resolve } from "node:path";

/** A native session or shared memory */
export type Handle = { readonly native: unique symbol };

export interface Native {
  createSession(): Handle;
  createSharedMemory(): Handle;
  /** The calls that are not completed are completed, the next ones are refused */
  close(handle: Handle): void;
  /** The address of the memory of an array for the parameter "ptr" */
  address(data: Uint8Array): string;
  /** The library works in a thread of the pool. keep: what must not be collected until the end; undefined: no memory for the answer */
  call(request: string, session: Handle | undefined, memory: Handle | undefined, keep: object): Promise<string | undefined>;
}

/** UAPKI_LIBRARY, then the package of the platform */
function libraryPath(): string {
  if (process.env.UAPKI_LIBRARY) return resolve(process.env.UAPKI_LIBRARY);

  let platform = `${process.platform}-${process.arch}`;
  if (process.platform === "linux") {
    const { header } = Object.assign(process.report, { excludeNetwork: true }).getReport() as { header: { glibcVersionRuntime?: string } };
    if (!header.glibcVersionRuntime) platform += "-musl";
  }
  const file = process.platform === "win32" ? "uapki.dll" : process.platform === "darwin" ? "libuapki.dylib" : "libuapki.so";
  try {
    return createRequire(import.meta.url).resolve(`uapki-${platform}/${file}`);
  } catch (cause) {
    throw new Error(`There is no package uapki-${platform}: the platform is not supported or the optional dependencies are not installed`, { cause });
  }
}

let loaded: Native | undefined;

/** The library; it is loaded by the first call */
export function native(): Native {
  if (!loaded) {
    const module = { exports: {} };
    process.dlopen(module, libraryPath());
    loaded = module.exports as Native;
  }
  return loaded;
}
