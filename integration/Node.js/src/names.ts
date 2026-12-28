import { NAMES } from "./tables.ts";

/** The name of an algorithm or a format for the user. A value that is not known is returned as it is */
export function displayName(
  type: "KeyAlgo" | "KeyParameter" | "SignAlgo" | "HashAlgo" | "SignatureFormat", value: string, language: "uk" | "en" = "uk",
): string {
  return NAMES[type]?.[value]?.[language === "en" ? 1 : 0] ?? value;
}
