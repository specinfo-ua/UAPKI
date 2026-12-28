# uapki

Electronic signatures (CAdES, XAdES, CMS), encryption and certificates with Ukrainian and international algorithms:
DSTU 4145, ECDSA, RSA, EdDSA, ML-DSA, SLH-DSA and others. The package is a typed wrapper of the native library
[UAPKI](https://github.com/specinfo-ua/UAPKI), Node.js 22.12 or later, no dependencies except the library itself.

```
npm install uapki
```

It is an ES module; `require("uapki")` works too.

## Platforms

The native library is in a package of its own for each platform (`uapki-linux-x64`...), npm installs the one that is needed:
Windows (x64, ia32, arm64), Linux with glibc and musl (x64, arm64, arm) and macOS 11 or later (x64, arm64). Nothing is
compiled during the installation. Keys in files and on devices (PKCS #12, PKCS #11) are supported without other libraries.

Linux: Alpine needs `libstdc++`: `apk add libstdc++`.

Another build of the library, 3.0 or later, is used by the environment variable `UAPKI_LIBRARY` - the path to the file.

## Validation of a signature

```js
import { readFile } from "node:fs/promises";
import { certificateDetails, Session } from "uapki";

const session = new Session();
await session.init({
  certCache: { path: "certs/", trustedCerts: [await readFile("root.cer")] },
  crlCache: { path: "crls/" },
});
await session.addCert({ bundle: await readFile("CACertificates.p7b") });

const result = await session.verify({
  signature: { bytes: await readFile("contract.p7s"), file: "contract.pdf" },
  options: { validationType: "FULL" },
});
for (const info of result.signatureInfos) {
  console.log(info.status, info.signatureFormat, info.bestSignatureTime);
  if (info.status === "TOTAL-VALID") {
    const signer = await session.certInfo({ certId: info.signerCertId });
    console.log(signer.subject.CN, certificateDetails(signer).edrpou);
  }
}
```

A signature is accepted only with the status `TOTAL-VALID`. The validation type `FULL-ETSI` gives the detailed report of
ETSI TS 119 102-2: `result.signatureValidationReports`.

## Signing

```js
import { SignAlgo } from "uapki";

await session.init({ cmProviders: { allowedProviders: [{ lib: "cm-pkcs12" }] } });
await session.openStorage({ provider: "PKCS12", storage: "key.p12", password, mode: "RO" });
const [key] = await session.listKeys();
await session.selectKey({ id: key.id });
const { signatures } = await session.sign({
  signParams: {
    signatureFormat: "CAdES-BES", signAlgo: SignAlgo.DSTU4145_GOST34311, detachedData: true, includeCert: true, includeTime: true,
  },
  dataTbs: [{ file: "contract.pdf" }],
});
```

The certificate of the key must be in the cache: `session.addCert({ certificates: [...] })`.

## Sessions

- Every `Session` is a separate context: its settings, caches, opened storage and selected key. The library works in the threads
  of the pool of Node.js, the event loop is not blocked. The pool has four threads by default (`UV_THREADPOOL_SIZE`).
- A server keeps one session for the validation and does not make one for each request. Certificates and CRLs used by several
  sessions are in a `SharedMemory`: `new Session(memory)`.
- `close()` releases a session, or `using session = new Session()`. A session without references is released by the garbage collector.
- `Global` is the context of the process, as in the versions 2.x.

## Data

The parameters have the names of the JSON API. Bytes are `Uint8Array` (`Buffer`), times are `Date`. Big data is given as `file` - the
library reads it by blocks - or as `ptr`: the memory of the `Uint8Array` is used without a copy, do not change it until the end of
the call.

## Errors

A method rejects with `UapkiError` with `code`, `errorName` ("CERT_NOT_FOUND") and `details` (for example, the certificates and CRLs
that are missing). The result of a validation is not an error: it is in the answer.

## Methods

There is a function for each method of the library, with types and descriptions of its parameters and result. `process()` sends
a request as it is in the JSON API. The manual of the API: [doc](https://github.com/specinfo-ua/UAPKI/tree/main/doc).

Besides them: `certificateDetails` (key usage, addresses, qualification, codes of the owner), `displayName` (names of the
algorithms in Ukrainian and English).

## National standards awaiting clarification

There are open questions about the texts of DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020. Keys,
signatures and ciphertexts made now by these algorithms may not be accepted by the next versions of the library: do not use
them for data that has to be kept. Details: https://github.com/specinfo-ua/UAPKI#national-standards-awaiting-clarification
