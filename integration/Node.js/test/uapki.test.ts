// Tests of the package: npm test
// UAPKI_TEST_DATA - the directory library/test/data, UAPKI_LIBRARY - the library, if its package is not installed. No network is
// needed. An answer of the library that the description of the API does not match is an error (testing.strict).

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { after, describe, test } from "node:test";
import { Worker } from "node:worker_threads";
import { testing } from "../src/codec.ts";
import {
  type XadesData, certificateDetails, CipherAlgo, displayName, Global, HashAlgo, isKem, keyAlgo, KeyAlgo, KeyParameter,
  publicKeyDetails, Session, SharedMemory, signAlgo, SignAlgo, type SignOptions, UapkiError, type ValidationPolicy,
} from "../src/index.ts";

testing.strict = true;

const DATA = process.env.UAPKI_TEST_DATA!;
const PKI = join(DATA, "pki");
interface TestCert { name: string; cert: string; key: string; keyId: string; certId: string }
const CERTS = new Map((JSON.parse(readFileSync(join(PKI, "index.json"), "utf8")).certificates as TestCert[]).map((item) => [item.name, item]));
const PASSWORD = "testpassword";
const TEXT = Buffer.from("The quick brown fox jumps over the lazy dog");
const OID_DATA = "1.2.840.113549.1.7.1";
const STRUCT = { validationType: "STRUCT" } as const;
const UNCHECKED = { ignoreCertStatus: true };
const ATTRIBUTE = Buffer.from([4, 1, 5]);

const cert = (name: string): Buffer => readFileSync(join(PKI, CERTS.get(name)!.cert));
const certId = (name: string): string => CERTS.get(name)!.certId;
const signature = (name: string): Buffer => readFileSync(join(PKI, "signatures", name));

const work = mkdtempSync(join(tmpdir(), "uapki-"));
after(() => rmSync(work, { recursive: true, force: true }));
let folders = 0;
function folder(): string {
  const path = join(work, String(folders++));
  mkdirSync(path);
  return path + sep;
}
/** The caches rename files, so every session gets its own copy */
function copy(name: string): string {
  const path = folder();
  cpSync(join(PKI, name), path, { recursive: true });
  return path;
}

interface Setup { trusted?: string[]; certs?: boolean; crls?: boolean; providers?: boolean; offline?: boolean; validationPolicy?: ValidationPolicy }
const init = (target: Session | SharedMemory | Global, { trusted = [], certs = true, crls = true, providers = true, offline = true, validationPolicy }: Setup = {}) =>
  target.init({
    ...(providers && { cmProviders: { allowedProviders: [{ lib: "cm-pkcs12" }] } }),
    certCache: { path: certs ? copy("certs") : "", trustedCerts: trusted.map(cert) },
    crlCache: { path: crls ? copy("crls") : "" },
    offline, ...(validationPolicy && { validationPolicy }),
  });

async function newSession(setup?: Setup, memory?: SharedMemory): Promise<Session> {
  const session = new Session(memory);
  await init(session, setup);
  return session;
}
async function open(session: Session, name: string): Promise<void> {
  const { key, keyId } = CERTS.get(name)!;
  await session.openStorage({ provider: "PKCS12", storage: join(PKI, key), password: PASSWORD, mode: "RO" });
  await session.selectKey({ id: keyId });
}
async function signRaw(session: Session, algo: SignAlgo, bytes: Uint8Array, isDigest = false): Promise<Uint8Array> {
  const result = await session.sign({ signParams: { signatureFormat: "RAW", signAlgo: algo }, dataTbs: [{ bytes, isDigest }] });
  return result.signatures[0]!.bytes;
}
const CADES = { signatureFormat: "CAdES-BES", detachedData: false, includeCert: true, includeTime: true } as const;

const fails = (call: Promise<unknown>, code: number, name: string, check: (error: UapkiError) => boolean = () => true) =>
  assert.rejects(call, (error: unknown) => {
    assert(error instanceof UapkiError);
    assert.deepEqual([error.code, error.errorName, error.message], [code, name, `${name} (0x${code.toString(16).toUpperCase().padStart(4, "0")})`]);
    return check(error);
  });

describe("contexts", () => {
  test("the global context", async () => {
    const library = new Global();
    assert((await library.version()).version);
    const answer = await init(library);
    assert.deepEqual([answer.countCmProviders, answer.offline, answer.validationPolicy], [1, true, "UkraineDefault"]);
    assert.deepEqual((await library.listProviders()).map((provider) => provider.id), ["PKCS12"]);
    await library.deinit();
    const url = ["http://127.0.0.1/tsp", "http://127.0.0.2/tsp"];
    assert.deepEqual((await library.init({ offline: true, tsp: { url } })).tsp?.url, url);
    await library.deinit();
    await fails(library.listCerts(), 0x1009, "NOT_INITIALIZED");
  });

  test("parallel sessions", async () => {
    const results = await Promise.all(Array.from({ length: 4 }, async () => {
      const session = await newSession();
      await open(session, "dstu4145-m257");
      const signatures = await Promise.all(Array.from({ length: 5 }, () =>
        session.sign({ signParams: { ...CADES, signAlgo: SignAlgo.DSTU4145_GOST34311 }, dataTbs: [{ bytes: TEXT }] })));
      session.close();
      return signatures.map((item) => item.signatures[0]!.bytes);
    }));
    const checked = await (await newSession()).verify({ signature: { bytes: results[3]![4]! }, options: STRUCT });
    assert.equal(checked.signatureInfos?.[0]?.status, "TOTAL-VALID");
  });

  test("shared memory", async () => {
    const memory = new SharedMemory();
    await init(memory, { providers: false });
    const { count } = await memory.listCerts();
    const session = await newSession({ certs: false, crls: false }, memory);
    assert(count > 0);
    assert.equal((await session.listCerts()).count, count);
    memory.close();
    await fails(session.version(), 0x101e, "INVALID_SHARED_MEMORY");
  });

  test("close: the calls that are made are completed, the next ones are errors", async () => {
    const session = new Session();
    const calls = Array.from({ length: 50 }, () => session.version());
    session.close();
    session.close();
    assert.equal((await Promise.all(calls)).length, 50);
    await fails(session.version(), 0x101d, "INVALID_SESSION");
  });

  test("sessions that are not closed are collected", async () => {
    for (let i = 0; i < 500; i++) await new Session().version();
    globalThis.gc?.();
  });

  test("a request as it is", async () => {
    const answer = await new Session().process({ method: "NO_SUCH_METHOD" });
    assert.deepEqual([answer.errorCode, answer.error], [0x1004, "INVALID_METHOD"]);
  });

  test("worker threads", async () => {
    const code = `const { Session } = await import(${JSON.stringify(new URL("../src/index.ts", import.meta.url).href)});
      const { parentPort } = await import("node:worker_threads"); parentPort.postMessage((await new Session().version()).name);`;
    const names = await Promise.all([1, 2, 3].map(() => new Promise((resolve, reject) => {
      const worker = new Worker(new URL("data:text/javascript," + encodeURIComponent(code)));
      worker.once("message", resolve);
      worker.once("error", reject);
    })));
    assert.deepEqual(names, ["UAPKI", "UAPKI", "UAPKI"]);
  });
});

describe("validation", () => {
  test("the status of the certificate", async () => {
    const session = await newSession({ trusted: ["root"] });
    const algorithms: Record<string, SignAlgo> = { rsa: SignAlgo.RSA_PKCS1_SHA256, dst: SignAlgo.DSTU4145_KUPYNA256, ful: SignAlgo.DSTU4145_KUPYNA256 };
    for (const [name, expected] of Object.entries({
      "dstu4145-m257": "TOTAL-VALID", "dstu4145-m257-revoked": "CERT_STATUS_REVOKED", "ecdsa-p256": "TOTAL-VALID", "ecdsa-p256-revoked": "CERT_STATUS_REVOKED",
      "rsa-2048": "TOTAL-VALID", "rsa-2048-revoked": "CERT_STATUS_REVOKED", full: "TOTAL-VALID", "on-hold": "CERT_STATUS_REVOKED",
      "issuer-revoked": "CERT_STATUS_REVOKED", expired: "CERT_VALIDITY_NOT_AFTER_ERROR", "not-yet-valid": "CERT_VALIDITY_NOT_BEFORE_ERROR", "no-crl": "CRL_NOT_FOUND",
    })) {
      await open(session, name);
      let result: string | undefined;
      try {
        const signed = await session.sign({ signParams: { ...CADES, signAlgo: algorithms[name.slice(0, 3)] ?? SignAlgo.ECDSA_SHA256 }, dataTbs: [{ bytes: TEXT }] });
        const checked = await session.verify({ signature: { bytes: signed.signatures[0]!.bytes }, options: { validationType: "FULL" } });
        result = checked.signatureInfos?.[0]?.status;
      } catch (error) {
        result = (error as UapkiError).errorName;
      }
      assert.equal(result, expected, name);
      await session.closeStorage();
    }
    for (const sample of JSON.parse(readFileSync(join(PKI, "signatures", "index.json"), "utf8"))) {
      const content = sample.content && readFileSync(join(PKI, sample.content));
      const checked = await session.verify({ signature: { bytes: readFileSync(join(PKI, sample.file)), content }, options: { validationType: "FULL" } });
      assert.equal(checked.signatureInfos?.[0]?.status, sample.status, sample.file);
    }
  });

  const etsi = async (session: Session, data: { bytes: Uint8Array; content?: Uint8Array; file?: string }, validationPolicy?: ValidationPolicy) => {
    const result = await session.verify({ signature: data, options: { validationType: "FULL-ETSI", ...(validationPolicy && { validationPolicy }) } });
    assert.equal(result.signatureValidationReports?.length, 1);
    return { report: result.signatureValidationReports[0]!, objects: new Map(result.signatureValidationObjects?.map((item) => [item.id, item])) };
  };

  test("FULL-ETSI", async () => {
    const attached = signature("dstu4145-m257-cades-b-lta.p7s");
    const detached = signature("dstu4145-m257-cades-bes-detached.p7s");
    const session = await newSession();
    const { report, objects } = await etsi(session, { bytes: attached });
    assert.equal(report.signatureValidationStatus.mainIndication, "INDETERMINATE");
    assert(report.signatureValidationStatus.subIndications?.includes("NO_CERTIFICATE_CHAIN_FOUND"));
    assert.equal(report.signatureQuality, undefined);
    assert.equal(objects.get(report.timeStamps![0]!)?.objectType, "timestamp");
    assert.equal(objects.get(report.signerInformation!.signerCertificate)?.objectType, "certificate");

    const status = async (data: Parameters<typeof etsi>[1]) => (await etsi(session, data)).report.signatureValidationStatus;
    const changed = await status({ bytes: detached, content: detached });
    assert.deepEqual([changed.mainIndication, changed.subIndications?.[0]], ["TOTAL-FAILED", "HASH_FAILURE"]);
    assert(!(await status({ bytes: detached, file: join(PKI, "signatures", "content.txt") })).subIndications?.includes("HASH_FAILURE"));
    assert((await status({ bytes: detached })).subIndications?.includes("SIGNED_DATA_NOT_FOUND"));
    await fails(etsi(session, { bytes: attached }, { tsaExtendedKeyUsage: "other" }), 0x1005, "INVALID_PARAMETER");

    const trusting = await newSession({ trusted: ["root"] });
    assert.equal((await etsi(trusting, { bytes: attached })).report.signatureValidationStatus.mainIndication, "TOTAL-PASSED");
    const late = (await etsi(trusting, { bytes: signature("signed-after-revocation-cades-t.p7s") })).report.signatureValidationStatus;
    assert(late.mainIndication !== "TOTAL-PASSED" && late.subIndications?.some((item) => item.startsWith("REVOKED")));
  });

  test("a signature that is not augmented", async () => {
    const session = await newSession();
    const result = await session.augmentCms({ signature: { bytes: signature("dstu4145-m257-cades-b-lta.p7s") }, signatureFormat: "CAdES-B-LTA" });
    assert.deepEqual([result.bytes, result.errorCode, result.signatureInfos![0]!.status], [undefined, 0x1017, "INDETERMINATE"]);
  });

  test("the validation policy", async () => {
    const bytes = signature("dstu4145-m257-cades-b-lta.p7s");
    const used = async (session: Session, policy?: ValidationPolicy) => {
      const found = (await etsi(session, { bytes }, policy)).report.validationConstraintsEvaluationReport?.signatureValidationPolicy;
      return [found?.policyName, found?.basedOn];
    };
    const session = await newSession();
    assert.deepEqual(await used(session, { basedOn: "EtsiStrict" }), ["EtsiStrict", undefined]);
    assert.deepEqual(await used(session, { basedOn: "EtsiStrict", revocationFreshness: 3600 }), ["custom", "EtsiStrict"]);
    const cryptographicAlgorithms = ["GOST34311", "DSTU7564-256", "SHA256"].map((algorithm) => ({ algorithm, reliableUntil: "2000-01-01" }));
    const old = (await etsi(session, { bytes }, { basedOn: "EtsiStrict", cryptographicAlgorithms })).report;
    const crypto = old.signatureValidationStatus.associatedValidationReportData!.map((item) => item.cryptoInformation).find((item) => item);
    assert.deepEqual([crypto!.secureAlgorithm, crypto!.notAfter.getUTCFullYear()], [false, 2000]);
    const strict = await newSession({ validationPolicy: { basedOn: "EtsiStrict" } });
    assert.deepEqual(await used(strict), ["EtsiStrict", undefined]);
    assert.deepEqual(await used(strict, { basedOn: "UkraineDefault" }), ["UkraineDefault", undefined]);
  });

  test("trusted lists", async () => {
    const lists = join(PKI, "trust-lists");
    const text = readFileSync(join(lists, "trust-list.xml"), "utf8");
    const path = folder();
    const trustListCache = { path, trustListSignerCerts: [cert("trust-list-signer")] };
    const session = new Session();
    await session.init({ offline: true, trustListCache });
    assert.equal((await session.certInfo({ bytes: cert("ca-dstu") })).trusted, false);
    const info = await session.addTrustList({ bytes: Buffer.from(text) });
    assert.deepEqual([info.sequenceNumber, info.countServices, info.countTrustedCerts, info.stored, info.territory, info.warnings], [2, 4, 4, true, "UA", undefined]);
    const ca = await session.certInfo({ bytes: cert("ca-dstu") });
    assert(ca.trusted && ca.trustServices?.[0]?.forESignatures);
    assert.deepEqual([ca.trustServices[0].type, ca.trustServices[0].statuses?.[0]?.status], ["National-CA/QC", "granted"]);
    assert.equal((await session.addTrustList({ text })).sequenceNumber, 2);
    await fails(session.addTrustList({ bytes: readFileSync(join(lists, "trust-list-old.xml")) }), 0x107b, "TRUST_LIST_OBSOLETE");
    await fails(session.addTrustList({ text: text.replace("/Svcstatus/granted", "/Svcstatus/grantee") }), 0x1079, "TRUST_LIST_VERIFY_FAILED");
    assert.equal((await session.addTrustList({ bytes: readFileSync(join(lists, "trust-list-withdrawn.xml")) })).countTrustedCerts, 3);
    assert.equal((await session.certInfo({ bytes: cert("ca-dstu") })).trusted, false);

    const next = new Session();
    const answer = await next.init({ offline: true, trustListCache });
    assert.deepEqual([answer.trustListCache?.countLists, answer.trustListCache?.countRefusedLists], [1, 0]);
    const listId = (await next.listTrustLists())[0]!.listId;
    await next.removeTrustList({ listId });
    assert.deepEqual([await next.listTrustLists(), readdirSync(path).filter((name) => name.endsWith(".xml"))], [[], []]);
    await fails(next.removeTrustList({ listId }), 0x107d, "TRUST_LIST_NOT_FOUND");
  });

  test("the addresses of trusted lists", async () => {
    const trustListUrls = ["http://127.0.0.1:1/trust-list.xml", "https://127.0.0.1:1/other.xml"];
    const session = new Session();
    const answer = await session.init({ offline: true, trustListCache: { trustListSignerCerts: [cert("trust-list-signer")], trustListUrls } });
    // Offline no address is asked
    const updates = trustListUrls.map((url) => ({ url }));
    assert.deepEqual([answer.trustListCache, await session.listTrustListUpdates(), await session.listTrustLists()], [{ updates }, updates, []]);

    const other = new Session();
    await fails(other.init({ offline: true, trustListCache: { trustListUrls } }), 0x1005, "INVALID_PARAMETER");
    assert.deepEqual([(await other.init({ offline: true })).trustListCache, await other.listTrustListUpdates()], [undefined, []]);
  });
});

describe("signing", () => {
  test("the parameters and the result", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const result = await session.sign({
      signParams: { ...CADES, signAlgo: SignAlgo.DSTU4145_KUPYNA256 },
      dataTbs: [
        { bytes: TEXT, type: "1.2.3.4", signedAttributes: [{ type: "1.2.3.5", bytes: ATTRIBUTE }], unsignedAttributes: [{ type: "1.2.3.6", bytes: ATTRIBUTE }] },
        { id: "second", bytes: new Uint8Array() },
      ],
      options: UNCHECKED,
    });
    const first = result.signatures[0]!;
    assert.deepEqual([result.digestAlgo, result.signerCertId, result.signatures[1]!.id], [HashAlgo.KUPYNA256, certId("dstu4145-m257"), "second"]);
    assert.deepEqual([first.contentType, first.messageDigest], ["1.2.3.4", (await session.digest({ hashAlgo: HashAlgo.KUPYNA256, bytes: TEXT })).bytes]);
    assert(Math.abs(Date.now() - first.signingTime!.getTime()) < 300_000);
    const checked = await session.verify({ signature: { bytes: first.bytes }, options: STRUCT });
    const info = checked.signatureInfos![0]!;
    assert.deepEqual([checked.content?.type, checked.content?.bytes, info.status], ["1.2.3.4", TEXT, "TOTAL-VALID"]);
    assert(info.signedAttributes?.some((item) => item.type === "1.2.3.5" && ATTRIBUTE.equals(item.bytes!)));
    assert(info.unsignedAttributes?.some((item) => item.type === "1.2.3.6"));
    assert(!(await session.verify({ signature: { bytes: first.bytes }, options: STRUCT, returnContent: false })).content?.bytes?.length);
    const timeStamped = session.sign({ signParams: { signatureFormat: "CAdES-T", signAlgo: SignAlgo.DSTU4145_KUPYNA256 }, dataTbs: [{ bytes: TEXT }], options: UNCHECKED });
    await fails(timeStamped, 0x1018, "OFFLINE_MODE");
  });

  test("raw signatures", async () => {
    const session = await newSession();
    for (const [name, algo] of [
      ["dstu4145-m257", SignAlgo.DSTU4145_KUPYNA256], ["ecdsa-p256", SignAlgo.ECDSA_SHA256], ["rsa-2048", SignAlgo.RSA_PSS], ["ed25519", SignAlgo.ED25519], ["ml-dsa-44", SignAlgo.ML_DSA_44],
    ] as const) {
      await open(session, name);
      const raw = await signRaw(session, algo, TEXT);
      for (const [content, status] of [[TEXT, "VALID"], [Buffer.from("other"), "INVALID"]] as const) {
        const result = await session.verify({ signature: { bytes: raw, content }, signParams: { signAlgo: algo }, signerPubkey: { certId: certId(name) } });
        assert.equal(result.statusSignature, status, name);
      }
      await session.closeStorage();
    }
  });

  test("a detached signature by the hash and of data in memory", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const digest = (await session.digest({ hashAlgo: HashAlgo.KUPYNA256, bytes: TEXT })).bytes;
    const { signatures } = await session.sign({
      signParams: { signatureFormat: "CAdES-BES", signAlgo: SignAlgo.DSTU4145_KUPYNA256, detachedData: true, includeCert: true },
      dataTbs: [{ bytes: digest, isDigest: true }, { ptr: TEXT }], options: UNCHECKED,
    });
    const [byHash, inMemory] = signatures.map((item) => item.bytes) as [Uint8Array, Uint8Array];
    for (const data of [{ bytes: byHash, content: digest, isDigest: true }, { bytes: byHash, content: TEXT }, { bytes: inMemory, ptr: TEXT }]) {
      assert.equal((await session.verify({ signature: data, options: STRUCT })).signatureInfos![0]!.statusMessageDigest, "VALID");
    }
    for (const [digestAlgo, status] of [[HashAlgo.KUPYNA256, "VALID"], [HashAlgo.SHA256, "INDETERMINATE"]] as const) {
      const content = (await session.digest({ hashAlgo: digestAlgo, bytes: TEXT })).bytes;
      const result = await session.verify({ signature: { bytes: byHash, content, isDigest: true, digestAlgo }, options: STRUCT });
      assert.equal(result.signatureInfos![0]!.statusMessageDigest, status);
    }
    const changed = await session.modifyCms({ bytes: byHash, add: { content: TEXT }, options: { returnContent: true, returnCerts: true } });
    assert.deepEqual([changed.signatureInfos.length, changed.certificates], [1, [cert("dstu4145-m257")]]);
    await fails(session.augmentCms({ signature: { bytes: byHash, content: TEXT }, signatureFormat: "CAdES-T" }), 0x1018, "OFFLINE_MODE");
  });

  test("CMS in two passes", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const [algo, digestAlgo, signer] = [SignAlgo.DSTU4145_KUPYNA256, HashAlgo.KUPYNA256, certId("dstu4145-m257")];
    const signingTime = new Date("2023-06-01T10:20:30Z");
    const messageDigest = (await session.digest({ hashAlgo: digestAlgo, bytes: TEXT })).bytes;
    const step1 = await session.buildCmsStep1({ messageDigest, digestAlgo, signingTime, certId: signer, includeSigningCert: true });
    const { bytes } = await session.buildCmsStep2({
      bytes: step1.bytes, signatureFormat: "CAdES-BES", signAlgo: algo, signBytes: await signRaw(session, algo, step1.digestBytes!, true), digestAlgo,
      certId: signer, contentBytes: TEXT, includeCert: true, options: UNCHECKED,
    });
    const info = (await session.verify({ signature: { bytes }, options: STRUCT })).signatureInfos![0]!;
    assert.deepEqual([step1.contentType, step1.signingTime, info.signingTime, info.status], [OID_DATA, signingTime, signingTime, "TOTAL-VALID"]);
  });

  test("the freshness of the status data", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const [signAlgo, digestAlgo, signer] = [SignAlgo.DSTU4145_KUPYNA256, HashAlgo.KUPYNA256, certId("dstu4145-m257")];
    const messageDigest = (await session.digest({ hashAlgo: digestAlgo, bytes: TEXT })).bytes;
    const step1 = await session.buildCmsStep1({ messageDigest, digestAlgo, certId: signer, includeSigningCert: true });
    const signBytes = await signRaw(session, signAlgo, step1.digestBytes!, true);
    const sign = (options: SignOptions = {}) => session.sign({ signParams: { signatureFormat: "CAdES-BES", signAlgo }, dataTbs: [{ bytes: TEXT }], options });
    const step2 = (options: SignOptions = {}) =>
      session.buildCmsStep2({ bytes: step1.bytes, signatureFormat: "CAdES-BES", signAlgo, signBytes, digestAlgo, certId: signer, options });
    for (const make of [sign, step2]) {
      await make();
      await fails(make({ revocationFreshness: 86401 }), 0x1005, "INVALID_PARAMETER");
      await fails(make({ ignoreCertStatus: true, revocationFreshness: 0 }), 0x1005, "INVALID_PARAMETER");
    }
  });

  test("the freshness of the status data, XAdES in two passes", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const algo = SignAlgo.DSTU4145_GOST34311;
    const files: XadesData[] = [{ bytes: Buffer.from("<doc/>"), uri: "document.xml" }];
    const step1 = await session.buildXadesStep1({ certId: certId("dstu4145-m257"), signAlgo: algo, packaging: "DETACHED", references: files });
    const signBytes = await signRaw(session, algo, step1.digestBytes, true);
    const step2 = (options: SignOptions = {}) =>
      session.buildXadesStep2({ bytes: step1.bytes, signatureId: step1.signatureId, signBytes, references: files, options });
    await step2();
    await fails(step2({ revocationFreshness: 86401 }), 0x1005, "INVALID_PARAMETER");
    await fails(step2({ ignoreCertStatus: true, revocationFreshness: 0 }), 0x1005, "INVALID_PARAMETER");
  });

  test("XAdES", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const [xml, algo] = [Buffer.from("<doc><b>текст</b></doc>"), SignAlgo.DSTU4145_GOST34311];
    const check = async (bytes: Uint8Array, references?: XadesData[]) =>
      (await session.verify({ signature: { bytes, ...(references && { references }) }, options: STRUCT })).signatureInfos![0]!;
    const enveloped = (await session.sign({ signParams: { signatureFormat: "XAdES-B-B", signAlgo: algo }, dataTbs: [{ bytes: xml }], options: UNCHECKED })).signatures[0]!.bytes;
    const info = await check(enveloped);
    assert.deepEqual([info.status, info.signatureFormat, info.references?.map((item) => [item.scope, item.status])], ["TOTAL-VALID", "XAdES-B-B", [["DOCUMENT", "VALID"]]]);
    assert.equal((await check(Buffer.from(Buffer.from(enveloped).toString().replace("текст", "тексТ")))).status, "TOTAL-FAILED");

    const file = join(folder(), "document.txt");
    writeFileSync(file, TEXT);
    const files: XadesData[] = [{ file, uri: "document.txt", mimeType: "text/plain" }, { bytes: xml, uri: "document.xml" }];
    const step1 = await session.buildXadesStep1({ certId: certId("dstu4145-m257"), signAlgo: algo, packaging: "DETACHED", references: files });
    assert.deepEqual((await session.digest({ hashAlgo: HashAlgo.GOST34311, bytes: step1.signedInfo })).bytes, step1.digestBytes);
    const signBytes = await signRaw(session, algo, step1.digestBytes, true);
    const { bytes } = await session.buildXadesStep2({ bytes: step1.bytes, signatureId: step1.signatureId, signBytes, references: files, options: UNCHECKED });
    const detached = await check(bytes, files);
    assert.deepEqual([detached.status, detached.references?.map((item) => [item.scope, item.uri])], ["TOTAL-VALID", [["EXTERNAL", "document.txt"], ["EXTERNAL", "document.xml"]]]);
    assert.deepEqual((await check(bytes, [files[0]!, { bytes: TEXT, uri: "document.xml" }])).references?.map((item) => item.status), ["VALID", "INVALID"]);
    const { bytes: hash } = await session.digest({ hashAlgo: HashAlgo.GOST34311, bytes: TEXT });
    for (const [digestAlgo, status] of [[HashAlgo.GOST34311, "VALID"], [HashAlgo.SHA256, "INDETERMINATE"]] as const) {
      const byHash = { bytes: hash, uri: "document.txt", isDigest: true, digestAlgo };
      assert.deepEqual((await check(bytes, [byHash, files[1]!])).references?.map((item) => item.status), [status, "VALID"]);
    }
    const unnamed = { bytes: TEXT, uri: "other.txt" };
    const etsi = await session.verify({ signature: { bytes, references: [...files, unnamed] }, options: { validationType: "FULL-ETSI" } });
    const report = etsi.signatureValidationReports![0]!;
    assert.deepEqual(report.references?.map((item) => item.status), ["VALID", "VALID"]);
    assert(report.warnings?.includes("THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED"), String(report.warnings));
    await fails(session.augmentXades({ signature: { bytes, references: files }, signatureFormat: "XAdES-B-T" }), 0x1018, "OFFLINE_MODE");
  });

  test("encryption", async () => {
    const session = await newSession();
    const names = ["dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768"];
    const { bytes } = await session.encrypt({ content: { bytes: TEXT }, recipientInfos: names.map((name) => ({ certId: certId(name) })) });
    for (const name of names) {
      await open(session, name);
      assert.deepEqual((await session.decrypt({ bytes: bytes! })).content.bytes, TEXT, name);
      const memory = Buffer.alloc(TEXT.length);
      await session.decrypt({ ptr: bytes!, output: { ptr: memory } });
      assert.deepEqual(memory, TEXT, name);
      await session.closeStorage();
    }
    const path = folder();
    const [source, box, opened] = [join(DATA, "test-fox.txt"), join(path, "fox.p7e"), join(path, "fox.txt")];
    const result = await session.encrypt({
      content: { file: source, type: "1.2.3.4", encryptionAlgo: CipherAlgo.DSTU7624_CFB }, recipientInfos: [{ certId: certId(names[0]!) }],
      unprotectedAttrs: [{ type: "1.2.3.6", bytes: ATTRIBUTE }], output: { file: box },
    });
    assert.deepEqual([result.bytes, result.size], [undefined, statSync(box).size]);
    await open(session, names[0]!);
    const data = await session.decrypt({ file: box, output: { file: opened }, options: { returnEncryptedContent: true, returnEncryptionKey: true } });
    assert.deepEqual([readFileSync(opened), data.content.type, data.encryptedContent?.dataEncryptionKey?.length, data.recipientKeys?.length], [readFileSync(source), "1.2.3.4", 32, 1]);
  });
});

describe("keys", () => {
  test("the algorithms", async () => {
    const session = await newSession();
    const storage = join(folder(), "new.p12");
    await session.openStorage({ provider: "PKCS12", storage, password: PASSWORD, mode: "CREATE" });
    const keys: [KeyAlgo, KeyParameter | undefined, SignAlgo | undefined][] = [
      [KeyAlgo.DSTU4145, KeyParameter.M257_PB, SignAlgo.DSTU4145_KUPYNA256], [KeyAlgo.ECDSA, KeyParameter.P384, SignAlgo.ECDSA_SHA3_384],
      [KeyAlgo.RSA, KeyParameter.RSA_2048, SignAlgo.RSA_PKCS1_SHA512_256], [KeyAlgo.SM2, KeyParameter.SM2, SignAlgo.SM2_SM3], [KeyAlgo.ED25519, undefined, SignAlgo.ED25519],
      [KeyAlgo.ED448, undefined, SignAlgo.ED448], [KeyAlgo.DSTU9212_256_128, undefined, SignAlgo.DSTU9212_256_128], [KeyAlgo.X25519, undefined, undefined],
      [KeyAlgo.ML_KEM_768, undefined, undefined], [KeyAlgo.DSTU8961_256_128, undefined, undefined],
    ];
    for (const [algo, parameter, signedBy] of keys) {
      const label = "Ключ " + displayName("KeyAlgo", algo);
      const id = await session.createKey({ mechanismId: algo, label, ...(parameter && { parameterId: parameter }) });
      const key = (await session.listKeys()).find((item) => item.id === id)!;
      assert.deepEqual([keyAlgo(key.mechanismId, key.parameterId), key.parameterId || undefined, key.label], [algo, parameter, label]);
      assert.equal(isKem(algo), algo === KeyAlgo.ML_KEM_768 || algo === KeyAlgo.DSTU8961_256_128);
      if (!signedBy) continue;
      const request = await session.verifyCsr({ bytes: await session.getCsr({ signAlgo: signedBy }) });
      assert.deepEqual([request.statusSignature, signAlgo(request.signatureInfo!.algorithm)], ["VALID", signedBy]);
      const details = publicKeyDetails(request.subjectPublicKeyInfo!);
      assert.deepEqual([details.algo, details.parameter], [algo, parameter]);
    }
    await session.changePassword({ newPassword: "newpassword" });
    await session.closeStorage();
    await fails(session.openStorage({ provider: "PKCS12", storage, password: PASSWORD, mode: "RO" }), 0x040b, "INVALID_MAC");
    await session.openStorage({ provider: "PKCS12", storage, password: "newpassword", mode: "RW" });
    assert.equal((await session.listKeys()).length, keys.length);
  });

  test("export and import", async () => {
    const session = await newSession();
    await session.openStorage({ provider: "PKCS12", storage: join(folder(), "keys.p12"), password: PASSWORD, mode: "CREATE" });
    const id = await session.createKey({ mechanismId: KeyAlgo.ECDSA, parameterId: KeyParameter.P256 });
    const plain = await session.exportKey();
    const encrypted = await session.exportKey({ password: "keypassword", cipher: CipherAlgo.AES256_CBC, iterations: 2000 });
    assert.deepEqual([plain.cipher, encrypted.cipher, encrypted.iterations], [undefined, CipherAlgo.AES256_CBC, 2000]);
    for (const parameters of [{ bytes: plain.bytes }, { bytes: encrypted.bytes, password: "keypassword" }]) {
      await session.deleteKey({ id });
      assert.deepEqual([await session.listKeys(), await session.importKey(parameters)], [[], id]);
    }
    assert(await session.keyState());
  });

  test("a certificate request in two passes", async () => {
    const session = await newSession();
    await open(session, "dstu4145-m257");
    const { algorithm, parameters, publicKey } = (await session.certInfo({ bytes: cert("dstu4145-m257") })).subjectPublicKeyInfo;
    const step1 = await session.buildCsrStep1({ subjectPublicKeyInfo: { algorithm, publicKey, ...(parameters && { parameters }) }, digestAlgo: HashAlgo.KUPYNA256 });
    const signBytes = await signRaw(session, SignAlgo.DSTU4145_KUPYNA256, step1.digestBytes!, true);
    const bytes = await session.buildCsrStep2({ bytes: step1.bytes, signAlgo: SignAlgo.DSTU4145_KUPYNA256, signBytes });
    assert.equal((await session.verifyCsr({ bytes })).statusSignature, "VALID");
  });
});

describe("certificates and CRLs", () => {
  test("the caches", async () => {
    const session = await newSession({ crls: false });
    const part = await session.listCerts({ showCertInfos: true, offset: 1, pageSize: 2 });
    assert.deepEqual([part.offset, part.pageSize, part.certInfos?.length, part.count], [1, 2, 2, (await session.listCerts()).certIds.length]);
    const [name, ca, crl] = ["dstu4145-m257", cert("ca-dstu"), readFileSync(join(PKI, "crls", "ca-dstu.crl"))];
    let added = await session.addCert({ bundle: await session.generateCertBundle({ certificates: [ca, cert(name)], crls: [crl] }) });
    assert.deepEqual(added.map((item) => [item.errorCode, item.isUnique]), [[0, false], [0, false]]);
    await session.removeCert({ certId: certId(name) });
    await fails(session.getCert({ certId: certId(name) }), 0x1041, "CERT_NOT_FOUND");
    added = await session.addCert({ certificates: [cert(name), Buffer.from([0x30, 0])] });
    assert.deepEqual([added[0]!.isUnique, added[0]!.certId, added[1]!.errorCode !== 0], [true, certId(name), true]);
    assert.deepEqual(await session.getCert({ certId: certId(name) }), cert(name));

    const byCrl = { certId: certId(name), validationType: "CRL" } as const;
    await fails(session.verifyCert(byCrl), 0x1053, "CRL_NOT_FOUND", (error) => error.details!.expectedCrls!.length > 0);
    const { crlId } = await session.addCrl({ bytes: crl });
    assert.equal((await session.crlInfo({ bytes: crl })).crlNumber, (await session.crlInfo({ crlId, showRevokedCerts: false })).crlNumber);
    await session.addCrl({ bytes: readFileSync(join(PKI, "crls", "root.crl")) });
    assert.equal((await session.verifyCert(byCrl)).validateByCRL?.status, "GOOD");
    const revoked = (await session.verifyCert({ certId: certId(name + "-revoked"), validationType: "CRL" })).validateByCRL!;
    assert.deepEqual([revoked.status, revoked.revocationTime?.getUTCFullYear(), Boolean(revoked.revocationReason)], ["REVOKED", 2026, true]);
    await session.removeCrl({ crlId });
    assert.equal((await session.listCrls()).count, 1);

    const { serialNumber } = await session.certInfo({ certId: certId(name) });
    const request = await session.certStatusByOcsp({ serialNumber, issuerCertId: certId("ca-dstu"), nonceLen: 16 });
    assert(request.requestBytes?.length && !request.bytes);
  });

  test("the details of a certificate", async () => {
    const session = await newSession();
    const details = certificateDetails(await session.certInfo({ certId: certId("dstu4145-m257") }));
    assert.deepEqual([details.key.algo, details.key.parameter, details.key.bits > 0], [KeyAlgo.DSTU4145, KeyParameter.M257_PB, true]);
    assert.equal(details.subjectKeyIdentifier, CERTS.get("dstu4145-m257")!.keyId);
    assert(details.keyUsage?.includes("digitalSignature"));
    assert.equal(certificateDetails(await session.certInfo({ certId: certId("rsa-2048") })).key.bits, 2048);
  });

  test("the search by key identifiers", async (context) => {
    const session = await newSession({ certs: false, offline: false });
    const bundle = await session.generateCertBundle({ certificates: [cert("rsa-2048")] });
    const der = (tag: number, value: Buffer): Buffer => Buffer.concat([Buffer.from([tag, 0x82, value.length >> 8, value.length & 0xff]), value]);
    const server = createServer((request, response) => {
      const status = Buffer.alloc(8);
      status.writeInt32LE(13, 0);
      status.writeInt32LE(request.url === "/found" ? 1 : 9, 4);
      const data = der(0xa0, der(4, Buffer.concat([status, bundle])));
      response.end(der(0x30, Buffer.concat([Buffer.from("06092a864886f70d010701", "hex"), data])));
    }).listen(0, "127.0.0.1");
    await new Promise((resolve) => server.once("listening", resolve));
    context.after(() => server.close());
    const address = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const [other, found, dead] = [address + "/other", address + "/found", "http://127.0.0.1:1/"];
    const keyIds = [CERTS.get("rsa-2048")!.keyId];
    assert.deepEqual(await session.searchCerts({ urls: [other, dead, found], keyIds }), {
      added: [{ errorCode: 0, certId: certId("rsa-2048"), isUnique: true }], url: found,
    });
    assert.deepEqual(await session.searchCerts({ urls: [other, dead], keyIds }), { added: [], notAnswered: [dead] });
    await fails(session.searchCerts({ urls: [dead], keyIds }), 0x1002, "CONNECTION_ERROR");
  });
});

describe("other methods", () => {
  test("the library", async () => {
    const session = await newSession();
    const version = await session.version();
    assert(version.name && version.version && version.uapkicVersion && version.uapkifVersion);
    const result = await session.selfTest();
    assert(result.passed && result.algorithms.length > 10);
    assert.equal((await session.randomBytes({ length: 32 })).length, 32);
    const fox = join(DATA, "test-fox.txt");
    assert.deepEqual((await session.digest({ hashAlgo: HashAlgo.SHA256, file: fox })).bytes, createHash("sha256").update(readFileSync(fox)).digest());
    const found = await session.digest({ signAlgo: SignAlgo.ECDSA_SHA256, bytes: TEXT });
    assert.deepEqual([found.hashAlgo, found.bytes, found.messageRepresentative], [HashAlgo.SHA256, createHash("sha256").update(TEXT).digest(), false]);
  });

  test("ASN.1", async () => {
    const session = await newSession();
    const items = [
      { tag: "BOOLEAN", value: true }, { tag: "INTEGER", integer: 5 }, { tag: "OCTET_STRING", value: TEXT.toString("base64") }, { tag: "NULL" },
      { tag: "OID", value: OID_DATA }, { tag: "UTF8_STRING", value: 'Її "тест"' }, { tag: "UTC_TIME", value: "2026-12-29 10:20:30" },
    ];
    const encoded = await session.asn1Encode({ items });
    assert.deepEqual(encoded[1]!.bytes, Buffer.from([2, 1, 5]));
    const decoded = await session.asn1Decode({ items: encoded.map((item) => ({ bytes: item.bytes! })) });
    assert.deepEqual(decoded.map((item) => item.tag), items.map((item) => item.tag));
    assert.deepEqual([decoded[0]!.value, decoded[1]!.integer, decoded[5]!.value], [true, 5, 'Її "тест"']);
    assert((await session.asn1Decode({ items: [{ bytes: Buffer.from([2, 5, 1]) }] }))[0]!.error);
  });

  test("the names", () => {
    assert.notEqual(displayName("KeyAlgo", KeyAlgo.DSTU4145), displayName("KeyAlgo", KeyAlgo.DSTU4145, "en"));
    assert.equal(displayName("SignAlgo", "1.2.3.4"), "1.2.3.4");
    assert(existsSync(work));
  });
});
