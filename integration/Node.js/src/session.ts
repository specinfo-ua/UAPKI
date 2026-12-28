// Sessions, their shared memory and the global context of the library

import { decode, encode } from "./codec.ts";
import { UapkiError } from "./errors.ts";
import { MemoryMethods, SessionMethods } from "./methods.ts";
import { type Handle, native } from "./native.ts";
import type { ErrorDetails } from "./types.ts";

/** An answer of the library as it is in the JSON API */
export interface Answer {
  errorCode: number;
  error?: string;
  method?: string;
  result?: Record<string, unknown>;
}

type Send = (request: string, keep: object[]) => Promise<string | undefined>;

async function processRequest(request: object, send: Send): Promise<Answer> {
  const keep: Uint8Array[] = [];
  const answer = await send(JSON.stringify(encode(request, keep)), keep);
  if (answer === undefined) throw new UapkiError(0x0001, "MEMORY_ALLOC_ERROR");
  return JSON.parse(answer) as Answer;
}

async function callMethod(name: string, parameters: object, result: string | undefined, send: Send): Promise<unknown> {
  // "LIST_TRUST_LISTS/updates": one more method of the wrapper for LIST_TRUST_LISTS
  // "BUILD_CMS_2PASS.step1": the parameters and the result are in "step1"
  const [method, step] = name.split("/")[0]!.split(".") as [string, string | undefined];
  const answer = await processRequest({ method, parameters: step ? { [step]: parameters } : parameters }, send);
  // With a report on the signatures the error only tells that they are not valid
  const hasReport = (result === "ValidationResult" || result === "AugmentResult") && !!answer.result?.signatureInfos;
  if (answer.errorCode !== 0 && !hasReport) {
    throw new UapkiError(answer.errorCode, answer.error, decode(answer.result, "ErrorDetails?") as ErrorDetails | undefined);
  }
  if (!result) return undefined;
  if (result === "AugmentResult" && answer.result) answer.result.errorCode = answer.errorCode;

  const separator = result.indexOf(": ");
  const value = (step ? answer.result?.[step] : answer.result) as Record<string, unknown> | undefined;
  return separator < 0 ? decode(value ?? {}, result) : decode(value?.[result.slice(0, separator)], result.slice(separator + 2));
}

/** Certificates, CRLs and trusted lists that several sessions use together */
export class SharedMemory extends MemoryMethods {
  /** @internal */
  readonly handle: Handle = native().createSharedMemory();
  #closed = false;

  /** @internal */
  get closed(): boolean {
    return this.#closed;
  }
  #send: Send = async (request, keep) => {
    if (this.#closed) throw new UapkiError(0x101e, "INVALID_SHARED_MEMORY");
    return native().call(request, undefined, this.handle, [this.handle, ...keep]);
  };

  /** A request as it is in the JSON API: { method, parameters }. Returns the whole answer, an error is not thrown */
  process(request: object): Promise<Answer> {
    return processRequest(request, this.#send);
  }
  /** @internal */
  protected override request(method: string, parameters: object, result?: string): Promise<unknown> {
    return callMethod(method, parameters, result, this.#send);
  }

  /** The calls that are not completed are completed, the next ones are errors, in the sessions with this memory too */
  close(): void {
    this.#closed = true;
    native().close(this.handle);
  }
  [Symbol.dispose](): void {
    this.close();
  }
}

/**
 * An independent context of the library: its own settings, caches, opened storage and selected key. Its methods may be called
 * at once, but its storage and its selected key are the same for all of them: signatures of different users are made in
 * different sessions, which do not wait for each other
 */
export class Session extends SessionMethods {
  readonly #handle: Handle = native().createSession();
  readonly #memory: SharedMemory | undefined;
  #closed = false;

  constructor(memory?: SharedMemory) {
    super();
    this.#memory = memory;
  }
  #send: Send = async (request, keep) => {
    if (this.#closed) throw new UapkiError(0x101d, "INVALID_SESSION");
    if (this.#memory?.closed) throw new UapkiError(0x101e, "INVALID_SHARED_MEMORY");
    return native().call(request, this.#handle, this.#memory?.handle, [this.#handle, this.#memory, ...keep] as object[]);
  };

  /** A request as it is in the JSON API: { method, parameters }. Returns the whole answer, an error is not thrown */
  process(request: object): Promise<Answer> {
    return processRequest(request, this.#send);
  }
  /** @internal */
  protected override request(method: string, parameters: object, result?: string): Promise<unknown> {
    return callMethod(method, parameters, result, this.#send);
  }

  /** The calls that are not completed are completed, the next ones are errors */
  close(): void {
    this.#closed = true;
    native().close(this.#handle);
  }
  [Symbol.dispose](): void {
    this.close();
  }
}

/** The global context of the library, one for the process, as in the versions 2.x */
export class Global extends SessionMethods {
  #send: Send = (request, keep) => native().call(request, undefined, undefined, keep);

  /** A request as it is in the JSON API: { method, parameters }. Returns the whole answer, an error is not thrown */
  process(request: object): Promise<Answer> {
    return processRequest(request, this.#send);
  }
  /** @internal */
  protected override request(method: string, parameters: object, result?: string): Promise<unknown> {
    return callMethod(method, parameters, result, this.#send);
  }
}
