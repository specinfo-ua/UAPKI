# uapki

Electronic signatures (CAdES, XAdES, CMS), encryption and certificates with Ukrainian and international algorithms:
DSTU 4145, ECDSA, RSA, EdDSA, ML-DSA, SLH-DSA and others. The package is a typed wrapper of the native library
[UAPKI](https://github.com/specinfo-ua/UAPKI), Python 3.11 or later, no dependencies.

```
pip install uapki
```

## Platforms

The package has the native library for Windows (x64, x86, arm64), Linux with glibc and musl (x64, arm64, arm) and macOS 11 or
later (x64, arm64). Keys in files and on devices (PKCS #12, PKCS #11) are supported without other libraries.

Linux: Alpine needs `libstdc++`: `apk add libstdc++`.

Another build of the library is used by the environment variable `UAPKI_LIBRARY` - the path to the file.

## Validation of a signature

```python
from pathlib import Path
from uapki import CertCacheParams, CrlCacheParams, Session, SignatureStatus, SignedData, ValidationType, VerifyOptions

with Session() as session:
    session.init(
        cert_cache=CertCacheParams(path="certs/", trusted_certs=[Path("root.cer").read_bytes()]),
        crl_cache=CrlCacheParams(path="crls/"),
    )
    session.add_cert(bundle=Path("CACertificates.p7b").read_bytes())

    data = SignedData(bytes=Path("contract.p7s").read_bytes(), file="contract.pdf")
    result = session.verify(data, options=VerifyOptions(validation_type=ValidationType.FULL))
    for info in result.signature_infos:
        print(info.status, info.signature_format, info.best_signature_time)
        if info.status == SignatureStatus.TOTAL_VALID:
            signer = session.cert_info(cert_id=info.signer_cert_id)
            print(signer.subject["CN"])
```

A signature is accepted only with the status `TOTAL_VALID`. `ValidationType.FULL_ETSI` gives the detailed report of
ETSI TS 119 102-2: `result.signature_validation_reports`.

## Signing

```python
from uapki import CmProviderParams, CmProvidersParams, DataToSign, SignAlgo, SignatureFormat, SignParams, StorageMode

session.init(cm_providers=CmProvidersParams(allowed_providers=[CmProviderParams(lib="cm-pkcs12")]))
session.open_storage("PKCS12", "key.p12", password=password, mode=StorageMode.RO)
session.select_key(id=session.list_keys()[0].id)
params = SignParams(signature_format=SignatureFormat.CADES_BES, sign_algo=SignAlgo.DSTU4145_GOST34311,
                    detached_data=True, include_cert=True, include_time=True)
signature = session.sign(params, [DataToSign(file="contract.pdf")]).signatures[0].bytes
```

The certificate of the key must be in the cache: `session.add_cert(certificates=[...])`.

## Sessions

- Every `Session` is a separate context: its settings, caches, opened storage and selected key. Sessions work in parallel in
  different threads; the calls release the GIL. Close a session with `close()` or `with`.
- A server keeps one session for the validation and does not make one for each request. Certificates and CRLs used by several
  sessions are in a `SharedMemory`: `Session(memory)`.
- `Global()` is the context of the process, as in the versions 2.x.

## Errors

A method raises `UapkiError` with `code`, `name` ("CERT_NOT_FOUND") and `details` (for example, the certificates and CRLs that
are missing). The result of a validation is not an error: it is in the answer.

## Methods

There is a function for each method of the library, with typed parameters and results; the method is named in its description:
`help(uapki.Session.sign)`. `Session.process` sends a request as it is in the JSON API. The manual of the API:
[doc](https://github.com/specinfo-ua/UAPKI/tree/main/doc).

Besides them: `certificate_details` (key usage, addresses, qualification, codes of the owner), `display_name` (names of the
algorithms in Ukrainian and English).

## National standards awaiting clarification

There are open questions about the texts of DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020. Keys,
signatures and ciphertexts made now by these algorithms may not be accepted by the next versions of the library: do not use
them for data that has to be kept. Details: https://github.com/specinfo-ua/UAPKI#national-standards-awaiting-clarification
