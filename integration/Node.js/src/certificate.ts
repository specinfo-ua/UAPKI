// What the extensions and the public key of a certificate say

import { createHash } from "node:crypto";
import { derValue } from "./der.ts";
import { CURVES } from "./tables.ts";
import { type Certificate, type DecodedExtensionValue, KeyAlgo, KeyParameter, SignAlgo, type SubjectPublicKeyInfo } from "./types.ts";

// DSTU 4145 by its four branches - one for each hash; the basis and the byte order below them are not told apart
const DSTU4145 = ["1", "6.1", "6.2", "6.3"].map((branch) => "1.2.804.2.1.1.1.1.3." + branch);
const DSTU4145_SIGN: Record<string, SignAlgo> = {
  "1.2.804.2.1.1.1.1.3.6.1": SignAlgo.DSTU4145_KUPYNA256,
  "1.2.804.2.1.1.1.1.3.6.2": SignAlgo.DSTU4145_KUPYNA384,
  "1.2.804.2.1.1.1.1.3.6.3": SignAlgo.DSTU4145_KUPYNA512,
};
const USER_CODE = "1.2.804.2.1.1.1.11.1.4.";
const USER_CODES = {
  "1": "drfo", "2": "edrpou", "3": "nbu", "4": "spfm", "5": "organizationCode", "6": "unitCode", "7": "userCode", "11": "eddr",
} as const;

const isBranch = (oid: string, branch: string): boolean => oid === branch || oid.startsWith(branch + ".");

/** The key algorithm (KeyAlgo) by the identifier from a certificate or a storage (mechanismId, parameterId) */
export function keyAlgo(oid: string, parameter?: string): string {
  if (parameter === KeyParameter.SM2) return KeyAlgo.SM2; // the algorithm is that of ECDSA, only the curve tells them apart
  return DSTU4145.some((branch) => isBranch(oid, branch)) ? KeyAlgo.DSTU4145 : oid;
}

/** The signature algorithm (SignAlgo) by the identifier from a certificate */
export function signAlgo(oid: string): string {
  return Object.entries(DSTU4145_SIGN).find(([branch]) => isBranch(oid, branch))?.[1] ?? oid;
}

const nameOf = (values: Record<string, string>, value: string): string => Object.entries(values).find(([, item]) => item === value)?.[0] ?? "";

/** The algorithm signs the message itself, not its hash: EdDSA, ML-DSA, SLH-DSA, DSTU 9212 */
export function signsMessage(algo: string): boolean {
  return /^(ED|ML_DSA|SLH_DSA|DSTU9212)/.test(nameOf(SignAlgo, algo));
}

/** A key of this algorithm encapsulates secrets, it does not sign: ML-KEM, DSTU 8961 */
export function isKem(algo: string): boolean {
  return /^(ML_KEM|DSTU8961)/.test(nameOf(KeyAlgo, algo));
}

/** The algorithm, the curve and the length of a public key */
export interface PublicKeyDetails {
  /** KeyAlgo; another identifier if the algorithm is not known */
  algo: string;
  /** The curve or the length of an RSA key (KeyParameter); undefined - it is not known or the algorithm has none */
  parameter: string | undefined;
  /** Length of the key in bits; 0 - it is not known */
  bits: number;
}

export function publicKeyDetails(key: SubjectPublicKeyInfo): PublicKeyDetails {
  let algo = keyAlgo(key.algorithm);
  let parameter = (algo === KeyAlgo.DSTU4145 || algo === KeyAlgo.ECDSA) && key.parameters ? curve(key.parameters) : undefined;
  algo = keyAlgo(key.algorithm, parameter);
  const size = key.publicKey.length;
  let bits = nameOf(KeyAlgo, algo) ? size * 8 : 0;
  if (algo === KeyAlgo.ECDSA || algo === KeyAlgo.SM2) {
    bits = Math.max(size - 1, 0) * (key.publicKey[0] === 4 ? 4 : 8);
  } else if (algo === KeyAlgo.RSA) {
    bits = rsaBits(key.publicKey);
    parameter = Object.values(KeyParameter).find((item) => item === String(bits));
  }
  return { algo, parameter, bits };
}

/** By the DER of the curve: the identifier or, for DSTU 4145, the explicit parameters, the first element of a sequence */
function curve(parameters: Uint8Array): string | undefined {
  let encoded = parameters;
  const inner = derValue(parameters, 0x30);
  if (inner) {
    const first = inner.length ? derValue(inner, inner[0]!) : undefined;
    if (!first) return undefined;
    encoded = inner.subarray(0, first.byteOffset - inner.byteOffset + first.length);
  }
  return CURVES[createHash("sha256").update(encoded).digest("hex")];
}

function rsaBits(key: Uint8Array): number {
  const modulus = derValue(derValue(key, 0x30), 0x02);
  const start = modulus?.findIndex((octet) => octet !== 0) ?? -1;
  return modulus && start >= 0 ? (modulus.length - start) * 8 : 0;
}

/** What the extensions of a certificate say, in one place */
export interface CertificateDetails {
  key: PublicKeyDetails;
  /** SignAlgo; another identifier if the algorithm is not known */
  signatureAlgo: string;
  /** The bits that are set: digitalSignature, contentCommitment, keyAgreement...; undefined - there is no extension */
  keyUsage?: KeyUsageBit[];
  subjectKeyIdentifier: string;
  authorityKeyIdentifier: string;
  pathLenConstraint?: number;
  /** Key purposes other than time-stamping, OCSP and CMP */
  otherKeyPurposes: string[];
  /** The certificate is stated to be qualified */
  isQualified: boolean;
  /** The policy of the certificates issued in Ukraine as qualified before the statements were used */
  isOldQualified: boolean;
  /** The key is stated to be in a qualified signature creation device */
  isQscd: boolean;
  /** The address of the terms of use of the qualified certificate */
  pdsUrl?: string;
  otherQcStatements: string[];
  certificatePolicies: string[];
  dnsName?: string;
  email?: string;
  crlUrls: string[];
  deltaCrlUrls: string[];
  ocspUrls: string[];
  caIssuersUrls: string[];
  tspUrls: string[];
  /** RNOKPP (DRFO) of the person */
  drfo?: string;
  /** EDRPOU of the organization */
  edrpou?: string;
  /** The number of the record in the Unified State Demographic Register */
  eddr?: string;
  /** The code of the bank */
  nbu?: string;
  /** The code of a subject of primary financial monitoring */
  spfm?: string;
  organizationCode?: string;
  unitCode?: string;
  userCode?: string;
}

const KEY_USAGE = [
  "digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "crlSign", "encipherOnly", "decipherOnly",
] as const;
export type KeyUsageBit = (typeof KEY_USAGE)[number];

/** The details of a certificate from CERT_INFO */
export function certificateDetails(certificate: Certificate): CertificateDetails {
  const details: CertificateDetails = {
    key: publicKeyDetails(certificate.subjectPublicKeyInfo), signatureAlgo: signAlgo(certificate.signatureInfo.algorithm),
    subjectKeyIdentifier: "", authorityKeyIdentifier: "", otherKeyPurposes: [], isQualified: false, isOldQualified: false, isQscd: false,
    otherQcStatements: [], certificatePolicies: [], crlUrls: [], deltaCrlUrls: [], ocspUrls: [], caIssuersUrls: [], tspUrls: [],
  };
  for (const extension of certificate.extensions) {
    if (extension.decoded?.value) addExtension(details, extension.extnId, extension.decoded.value);
  }
  const { SERIALNUMBER: number = "", OI: organization = "" } = certificate.subject;
  if (number.startsWith("TINUA-")) details.drfo ??= number.slice(6);
  if (organization.startsWith("NTRUA-")) details.edrpou ??= organization.slice(6);
  return details;
}

function addExtension(details: CertificateDetails, extension: string, value: DecodedExtensionValue): void {
  switch (extension) {
    case "2.5.29.15":
      details.keyUsage = KEY_USAGE.filter((bit) => value[bit]);
      break;
    case "2.5.29.14":
      details.subjectKeyIdentifier = value.keyIdentifier ?? "";
      break;
    case "2.5.29.35":
      details.authorityKeyIdentifier = value.keyIdentifier ?? "";
      break;
    case "2.5.29.19":
      if (value.pathLenConstraint !== undefined) details.pathLenConstraint = value.pathLenConstraint;
      break;
    case "2.5.29.37": {
      const own = ["1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9", "1.3.6.1.4.1.19398.1.1.8.1"];
      details.otherKeyPurposes = (value.keyPurposeId ?? []).filter((purpose) => !own.includes(purpose));
      break;
    }
    case "1.3.6.1.5.5.7.1.3":
      for (const { statementId, statementInfo } of value.qcStatements ?? []) {
        if (statementId === "0.4.0.1862.1.1") details.isQualified = true;
        else if (statementId === "0.4.0.1862.1.4") details.isQscd = true;
        else if (statementId === "0.4.0.1862.1.5") details.pdsUrl = pdsUrl(statementInfo);
        else details.otherQcStatements.push(statementId);
      }
      break;
    case "2.5.29.17": // the first name of each kind
      for (const { dns, email } of value.generalNames ?? []) {
        if (dns) details.dnsName ??= dns;
        if (email) details.email ??= email;
      }
      break;
    case "2.5.29.32":
      details.certificatePolicies = (value.certificatePolicies ?? []).map((policy) => policy.policyIdentifier);
      details.isOldQualified = details.certificatePolicies.includes("1.2.804.2.1.1.1.2.2");
      break;
    case "2.5.29.31":
      details.crlUrls = value.distributionPoints ?? [];
      break;
    case "2.5.29.46":
      details.deltaCrlUrls = value.distributionPoints ?? [];
      break;
    case "1.3.6.1.5.5.7.1.1":
      for (const { ocsp, caIssuers } of value.accessDescriptions ?? []) {
        if (ocsp) details.ocspUrls.push(ocsp);
        if (caIssuers) details.caIssuersUrls.push(caIssuers);
      }
      break;
    case "1.3.6.1.5.5.7.1.11":
      details.tspUrls = (value.accessDescriptions ?? []).flatMap(({ timeStamping }) => timeStamping ?? []);
      break;
    case "2.5.29.9":
      for (const { type, value: code } of value.attributes ?? []) {
        const name = type.startsWith(USER_CODE) && USER_CODES[type.slice(USER_CODE.length).replace(/\.1$/, "") as keyof typeof USER_CODES];
        if (name && code) details[name] = code;
      }
  }
}

/** PdsLocations ::= SEQUENCE OF SEQUENCE { url IA5String, language PrintableString }: the first address */
function pdsUrl(info: unknown): string | undefined {
  const data = typeof info === "string" ? Buffer.from(info, "base64") : info instanceof Uint8Array ? info : undefined;
  const url = derValue(derValue(derValue(data, 0x30), 0x30), 0x16);
  return url && Buffer.from(url).toString("latin1");
}
