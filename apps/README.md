# UAPKI Apps

Applications built on the UAPKI libraries. All but `uapki-hostapp` call `uapkic` and `uapkif` directly, not through `uapki`, so they are linked to these two as separate shared libraries, which the build puts next to the binaries. `uapki-hostapp` loads `uapki` from its own directory at run time.

| App | Purpose |
|---|---|
| `tsp-checker` | Sends a TSP request to a time-stamping service and checks the response: status, TSTInfo against the request, signature of the time-stamp token. |
| `ocsp-checker` | Sends an OCSP request for a certificate and checks the response: status, nonce, signature of the response. |
| `gost34311`, `kupyna256` | Hash files with GOST 34.311 (RFC 5831) or DSTU 7564:2014 (Kupyna-256); output is compatible with `md5sum`. |
| `uapki-hostapp` | Native messaging host: passes the requests of web pages to `uapki` and the responses back. The manifests for the browsers are in `integration/Browser/manifest`. |

The checkers verify the response signature with the certificate from the response, or with the one given by `--responder-cert <FILE>` (PEM or DER) when the response does not contain it. The validity of the responder certificate itself is not checked.

`ocsp-checker` builds the CertID with the hash of the signature algorithm of the certificate: GOST 34.311 (RFC 5831) or Kupyna-256 for DSTU 4145; SHA-1 for the other algorithms. Without the certificate itself the request is built by the certificate of its issuer (`--cert-issuer`), the serial number (`--serial-number`, hex) and the address of the responder (`--url`); the hash the issuer signs with is unknown then, so it is given by `--digest-algo`, else taken from the signature algorithm of the certificate of the issuer. `tsp-checker` sends a Kupyna-256 hash unless `--digest-algo` is given.

## Build

Standalone (the `uapkic` and `uapkif` libraries are built from `../library`):

```sh
cmake -S apps -B build/apps
cmake --build build/apps --config Release
```

Binaries are copied to `apps/out` next to the libraries. As part of another CMake project that already has the `uapkic` and `uapkif` targets, add `add_subdirectory(<path>/apps apps)`; binaries then go to `${OUT_DIR}` of that project.

## Examples

```sh
tsp-checker --url http://acskidd.gov.ua/services/tsp/ --cert-req
tsp-checker --url http://timestamp.digicert.com --digest-algo sha256 --cert-req --save-pem tsa.pem
ocsp-checker --cert user.cer --nonce-len 20
ocsp-checker --cert user.cer --responder-cert ca.pem
ocsp-checker --cert-issuer ca.cer --serial-number 3ED5083160DBC59B04000000A91E060073A57600 --url http://ca.informjust.ua/services/ocsp/
kupyna256 file1.bin file2.bin
gost34311 --base64 file.bin
```

Run any app but `uapki-hostapp` with `--help` for the full list of options. Exit code is 0 on success.
