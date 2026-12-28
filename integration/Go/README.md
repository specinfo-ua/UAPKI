# UAPKI for Go

Electronic signatures (CAdES, XAdES, CMS), encryption and certificates with Ukrainian and international algorithms:
DSTU 4145, ECDSA, RSA, EdDSA, ML-DSA, SLH-DSA and others. The package is a typed wrapper of the native library
[UAPKI](https://github.com/specinfo-ua/UAPKI), Go 1.26 or later, no dependencies.

```
go get github.com/specinfo-ua/UAPKI/integration/Go/v3
```

## The native library

The package does not contain the native library, version 3.0 or later: take the archive for your system from the
[releases](https://github.com/specinfo-ua/UAPKI/releases). It is one file - `uapki.dll`, `libuapki.so` or `libuapki.dylib` - and it
is found:

1. by the environment variable `UAPKI_LIBRARY`, the path to the file;
2. next to the program;
3. by the search of the system: `PATH`, `LD_LIBRARY_PATH` and so on.

On Linux and macOS the package needs cgo (a C compiler) to call the library, on Windows it does not.

## Validation of a signature

```go
session, err := uapki.NewSession(nil)
if err != nil {
	return err
}
defer session.Close()
_, err = session.Init(uapki.InitRequest{
	CertCache: &uapki.CertCacheParams{Path: "certs/", TrustedCerts: [][]byte{root}},
	CRLCache:  &uapki.CRLCacheParams{Path: "crls/"},
})
if err != nil {
	return err
}

result, err := session.Verify(uapki.VerifyRequest{
	Signature: uapki.SignedData{Bytes: signature, File: "contract.pdf"},
	Options:   &uapki.VerifyOptions{ValidationType: uapki.ValidationTypeFull},
})
if err != nil {
	return err
}
for _, info := range result.SignatureInfos {
	if info.Status == uapki.SignatureStatusTotalValid {
		signer, err := session.CertInfo(uapki.CertInfoRequest{CertID: info.SignerCertID})
		if err != nil {
			return err
		}
		fmt.Println(signer.Subject["CN"], info.BestSignatureTime)
	}
}
```

A signature is accepted only with the status `SignatureStatusTotalValid`. `ValidationTypeFullETSI` gives the detailed report of
ETSI TS 119 102-2: `result.SignatureValidationReports`.

## Signing

```go
_, err = session.Init(uapki.InitRequest{
	CMProviders: &uapki.CMProvidersParams{AllowedProviders: []uapki.CMProviderParams{{Lib: "cm-pkcs12"}}},
})
_, err = session.OpenStorage(uapki.OpenStorageRequest{Provider: "PKCS12", Storage: "key.p12", Password: password, Mode: uapki.StorageModeRO})
keys, err := session.ListKeys(false)
_, err = session.SelectKey(uapki.SelectKeyRequest{ID: keys[0].ID})
signed, err := session.Sign(uapki.SignRequest{
	SignParams: uapki.SignParams{
		SignatureFormat: uapki.SignatureFormatCAdES_BES, SignAlgo: uapki.SignAlgoDSTU4145_KUPYNA256,
		DetachedData: new(true), IncludeCert: true, IncludeTime: true,
	},
	DataTBS: []uapki.DataToSign{{File: "contract.pdf"}},
})
signature := signed.Signatures[0].Bytes
```

The certificate of the key must be in the cache: `session.AddCert`.

## Values

- A field without a value is not sent. Where false or 0 is not the same as no value, the field is a pointer: `new(false)`.
- `uapki.Time` is `time.Time` in the format of the library, a zero one is absent: `uapki.TimeOf(time.Now())`.
- `Ptr` with `Size` are data in memory that are not copied: `uapki.AddressOf(data)` for a mapped file or memory pinned with
  `runtime.Pinner`.

## Sessions

- Every `Session` is a separate context: its settings, caches, opened storage and selected key. Sessions work in parallel in
  different goroutines. `Close` waits for the calls that are running.
- A server keeps one session for the validation and does not make one for each request. Certificates and CRLs used by several
  sessions are in a `SharedMemory`: `uapki.NewSession(memory)`.
- `Global` is the context of the process, as in the versions 2.x.

## Errors

A method returns `*uapki.Error` with `Code`, `Name` ("CERT_NOT_FOUND") and `Details` (for example, the certificates and CRLs that
are missing). The result of a validation is not an error: it is in the answer.

```go
if e := new(uapki.Error); errors.As(err, &e) && e.Name == "CERT_NOT_FOUND" {
```

## Methods

There is a function for each method of the library, with typed parameters and results. `Process` sends a request as it is in the
JSON API. The manual of the API: [doc](https://github.com/specinfo-ua/UAPKI/tree/main/doc).

Besides them: `Certificate.Details` (key usage, addresses, qualification, codes of the owner), `DisplayName` (names of the
algorithms in Ukrainian and English).

## National standards awaiting clarification

There are open questions about the texts of DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020. Keys,
signatures and ciphertexts made now by these algorithms may not be accepted by the next versions of the library: do not use
them for data that has to be kept. Details: https://github.com/specinfo-ua/UAPKI#national-standards-awaiting-clarification
