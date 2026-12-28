import type { ErrorDetails } from "./types.ts";

/** An error of the library. A text for the user is the work of the application: it has the code, the name and the details */
export class UapkiError extends Error {
  override readonly name = "UapkiError";
  /** Code of the error */
  readonly code: number;
  /** Name of the error, for example "CERT_NOT_FOUND" */
  readonly errorName: string | undefined;
  /** What the library says about the error besides the code */
  readonly details: ErrorDetails | undefined;

  constructor(code: number, errorName?: string, details?: ErrorDetails) {
    super(`${errorName ?? "UAPKI_ERROR"} (0x${code.toString(16).toUpperCase().padStart(4, "0")})`);
    this.code = code;
    this.errorName = errorName;
    this.details = details;
  }
}
