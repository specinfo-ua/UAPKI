# UAPKI for PHP

Electronic signatures (CAdES, XAdES, CMS), encryption and certificates with Ukrainian and international algorithms:
DSTU 4145, ECDSA, RSA, EdDSA, ML-DSA, SLH-DSA and others. The package is a typed wrapper of the native library
[UAPKI](https://github.com/specinfo-ua/UAPKI): PHP 8.3 or later with the extension FFI, no other dependencies.

```
composer require specinfosystems/uapki
```

## The native library

The package does not contain the native library, version 3.0 or later: take the archive for your system from the
[releases](https://github.com/specinfo-ua/UAPKI/releases). It is one file - `uapki.dll`, `libuapki.so` or `libuapki.dylib`.

- **Scripts of the command line**: the environment variable `UAPKI_LIBRARY` is the path to the file, without it the system
  searches for the file: `/usr/lib`, `LD_LIBRARY_PATH`, `PATH`.
- **A web server on Linux**: copy the file to `/usr/lib/libuapki.so` and add to `php.ini`

  ```ini
  ffi.preload=/path/vendor/specinfosystems/uapki/uapki.h
  opcache.preload=/path/vendor/specinfosystems/uapki/preload.php
  ; if the server is started by root
  opcache.preload_user=www-data
  ```

  The library is loaded once, at the start of the server. FFI stays closed for the other scripts of the site: do not set
  `ffi.enable=true`. For another place of the library make your own copy of `uapki.h` with the path in `FFI_LIB`. If the
  application already has a file in `opcache.preload`, add `require` of this `preload.php` to it.

## Validation of a signature

```php
use Uapki\{CertCacheParams, CrlCacheParams, Session, SignatureStatus, SignedData, ValidationType, VerifyOptions};

$session = new Session();
$session->init(
    certCache: new CertCacheParams(path: 'certs/', trustedCerts: [$root]),
    crlCache: new CrlCacheParams(path: 'crls/'),
);
$result = $session->verify(
    new SignedData(bytes: $signature, file: 'contract.pdf'),
    options: new VerifyOptions(validationType: ValidationType::FULL),
);
foreach ($result->signatureInfos as $info) {
    if ($info->status === SignatureStatus::TOTAL_VALID) {
        $signer = $session->certInfo(certId: $info->signerCertId);
        echo $signer->subject['CN'], ' ', $info->bestSignatureTime?->format(DATE_ATOM), "\n";
    }
}
```

A signature is accepted only with the status `SignatureStatus::TOTAL_VALID`. `ValidationType::FULL_ETSI` gives the detailed report
of ETSI TS 119 102-2: `$result->signatureValidationReports`.

## Signing

```php
use Uapki\{CmProviderParams, CmProvidersParams, DataToSign, Session, SignAlgo, SignatureFormat, SignParams, StorageMode};

$session = new Session();
$session->init(cmProviders: new CmProvidersParams(allowedProviders: [new CmProviderParams(lib: 'cm-pkcs12')]));
$session->openStorage('PKCS12', 'key.p12', password: $password, mode: StorageMode::RO);
$session->selectKey(id: $session->listKeys()[0]->id);
$session->addCert(certificates: [$certificate]);
$signature = $session->sign(
    new SignParams(SignatureFormat::CADES_BES, signAlgo: SignAlgo::DSTU4145_KUPYNA256, includeCert: true, includeTime: true),
    [new DataToSign(file: 'contract.pdf')],
)->signatures[0]->bytes;
```

## Values

- Binary data are strings, the time is `DateTimeImmutable`, a field without a value is `null`.
- An enumeration that has no value of a newer library gives it as a string.
- `ptr` with `size` are data in memory that are not copied, an address of FFI.

## Sessions

- Every `Session` is a separate context: its settings, caches, opened storage and selected key. It is freed with the last
  variable that has it.
- Certificates and CRLs used by several sessions are in a `SharedMemory`: `new Session($memory)`.
- `GlobalContext` is the context of the process, as in the versions 2.x. A process of a web server serves one request after
  another, so the global context of one request is seen by the next one: use `Session`.

## Errors

A method throws `UapkiException` with `errorCode`, `errorName` ("CERT_NOT_FOUND") and `details` (for example, the certificates
and CRLs that are missing). The result of a validation is not an error: it is in the answer.

## Methods

There is a function for each method of the library, with typed parameters and results; the method is named in its description.
`Session::process` sends a request as it is in the JSON API. The manual of the API:
[doc](https://github.com/specinfo-ua/UAPKI/tree/main/doc).

Besides them: `CertificateDetails::of` (key usage, addresses, qualification, codes of the owner), `Algorithms::displayName`
(names of the algorithms in Ukrainian and English).

## National standards awaiting clarification

There are open questions about the texts of DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020. Keys,
signatures and ciphertexts made now by these algorithms may not be accepted by the next versions of the library: do not use
them for data that has to be kept. Details: https://github.com/specinfo-ua/UAPKI#national-standards-awaiting-clarification
