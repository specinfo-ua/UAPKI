# UAPKI. Programmer's Manual

Languages: [Українська](UAPKI-PM-3.0.0.md) | **English**

| | |
| ------- | ---------- |
| Version | 3.0.0-rc.1 |

The version of the document is the version of the uapki library it describes (returned by the VERSION method); the changes are listed in [CHANGELOG.md](CHANGELOG.md).

# General information

This document is intended for use by application developers who need to integrate electronic signature and data encryption mechanisms using public key certificates.

The UAPKI library is a component of the cryptographic information protection tool "3DA CA Client" and directly implements the functionality related to creating and verifying electronic signatures, encrypting and decrypting data using public key certificates, and other auxiliary functions. The library is shipped as one binary file uapki (uapki.dll, libuapki.so or libuapki.dylib, depending on the operating system); its composition and the libraries it loads at run time are given in Table 1.

The library supports working with various key storage media (hereinafter — storage) that contain private keys for electronic signature and key agreement protocol, including: PKCS#12 format files, hardware and hardware-software devices for creating qualified electronic signatures, etc.

There are questions about the standards DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020, and the answers are awaited: in some places the text of a standard does not agree with its examples. The questions and the decisions made in the library are listed in [DSTU-ambiguities.docx](DSTU-ambiguities.docx) (in Ukrainian). The question about DSTU 8845:2019 (Strumok) concerns only the text of the standard and does not affect the results. When the answers are received, the implementation will be brought into line with them, so keys, signatures and ciphertexts made now by DSTU 9212, DSTU 8961 and DSTU 9041 may not be accepted by the next versions of the library.

Table 1. Composition of the uapki library and the libraries it loads at run time

| **№** | **Name** | **Description** |
| ----- | -------- | --------------- |
| 1     | uapki        | Part of the library: the core logic and the programming interface (the functions process, json_free, uapki_session_*) |
| 2     | uapkic       | Part of the library: cryptographic transformations |
| 3     | uapkif       | Part of the library: data formats and ASN.1 syntax handling |
| 4     | cm-pkcs12    | Part of the library: the built-in storage provider for storages in the form of files (PKCS#12 and others). A storage provider is a part or a library through which the uapki library works with storages of a certain kind |
| 5     | cm-pkcs11    | Part of the library: the built-in storage provider for storages that are accessed through PKCS #11 libraries (absent in the WebAssembly build) |
| 6     | PKCS #11 libraries | Separate libraries of the storage vendors. Loaded at run time by the built-in provider cm-pkcs11 by the names from its parameters (config.modules, without the file prefix and extension) from the library search paths of the operating system or, if the library is not there, from the directory of the uapki file |
| 7     | cm-<storage-name>  | Separate libraries – external storage providers (libraries with the storage provider interface), for example "cm-almaz1c". Loaded at run time by the name from the parameter cmProviders.allowedProviders from the directory cmProviders.dir |

The parts 1–5 have no files of their own, and the library does not export the functions of the parts 2–5: no other library of the project is needed next to the uapki file. The libraries 6 and 7 are needed only for working with the corresponding storages; the parameters of the INIT method (structure CMPROVIDERS_PARAMS) determine which of them are loaded.

The minimum operating system versions are determined by the system entropy source the library uses to seed its DRBG (there is no fallback source such as /dev/urandom):

- Microsoft Windows Vista / Windows Server 2008 or later – BCryptGenRandom (system RNG);
- Linux with kernel 3.17 or later – the getrandom system call (waits until the kernel entropy pool is initialized);
- Android 9 (API 28) or later – the getrandom system call;
- macOS 10.12 or later – getentropy;
- iOS/iPadOS 10 or later – CCRandomGenerateBytes;
- FreeBSD 12 or later – getentropy;
- WebAssembly (browsers and Node.js with Web Crypto API) – getentropy (crypto.getRandomValues), built with Emscripten 2.0.5 or later.

In addition to the system source, a CPU jitter based entropy source (jitterentropy) is used.

After a storage is opened with the OPEN method, the DRBG state is also reseeded with random data of a hardware generator: for the PKCS11 provider – the generator of the token or crypto module (C_GenerateRandom), for the PKCS12 provider – the generator of the processor (RDRAND on x86, RNDR on ARM under Linux and Android). This data is only added to the entropy of the two sources above; if there is no generator or it returns an error, nothing is added and the OPEN method is performed as usual.

Interaction with the library is performed by calling the methods listed in Table 2. Methods are invoked via the exported library functions process and json_free (the global library instance) or uapki_session_process (an explicitly created session, see "Sessions" below); their interface is described in Table 3. All interaction with the library methods is based on the use of a text string composed according to JSON rules (hereinafter — JSON string).

The library supports multithreading, i.e. the ability to call methods simultaneously in parallel from different threads. Due to implementation specifics of the library, methods are divided into three types of multithreading support (the multithreading support type is specified in Table 2). The types describe how methods interact within one library instance (the global instance or one session); methods of different sessions are synchronized only while they use a shared process-wide resource (loading and unloading of a provider library, OPEN/CLOSE through the same provider) or the CRL cache of the shared memory they have in common (the downloads of CRLs, see the VERIFY method):

- independent (IND), do not change the internal state of the library, do not block other methods and are not blocked by other methods;

- single-threaded (ST), change the internal state of the library, can be executed only in one thread, and when called block all other single-threaded and multi-threaded methods;

- multi-threaded (MT), change the internal state of the library and, when called, may block other threads while accessing shared resources.

Table 2. List of library methods

| **№** | **Method name**    | **Short description**                                  | **Type** |
| ----- | ------------------- | -------------------------------------------------- | ------- |
| 1     | VERSION             | Library version                                  | IND      |
| 2     | INIT                | Library initialization                           | ST      |
| 3     | DEINIT              | Library shutdown (de-initialization)    | ST      |
| 4     | PROVIDERS           | List of storage providers                            | ST      |
| 5     | STORAGES            | List of storages available through the selected provider      | ST      |
| 6     | STORAGE_INFO        | Storage information                                 | ST      |
| 7     | OPEN                | Open a storage                                       | ST      |
| 8     | CLOSE               | Close a storage                                      | ST      |
| 9     | KEYS                | List of keys in the opened storage                    | ST      |
| 10    | SELECT_KEY          | Select a key                                       | ST      |
| 11    | CREATE_KEY          | Create a key                                      | ST      |
| 12    | DELETE_KEY          | Delete a key                                      | ST      |
| 13    | GET_CSR             | Get a certificate request for the current key   | ST      |
| 14    | BUILD_CSR_2PASS     | Generate a certificate request from data           | IND      |
| 15    | VERIFY_CSR          | Validate a certificate request                     | IND      |
| 16    | CHANGE_PASSWORD     | Change the password (PIN code) of a storage                     | ST      |
| 17    | INIT_KEY_USAGE      | Initialize key usage                   | ST      |
| 18    | SIGN                | Sign data using the current key      | MT      |
| 19    | BUILD_CMS_2PASS     | Generate a PKCS#7 signature from data                 | MT      |
| 20    | MODIFY_CMS          | Modify a PKCS#7 signature                         | IND      |
| 21    | AUGMENT_CMS         | Augment a CAdES signature (T, B-LT, B-LTA)        | MT      |
| 22    | VERIFY              | Verify signed data                          | MT      |
| 23    | ENCRYPT             | Encrypt data                                   | MT      |
| 24    | DECRYPT             | Decrypt data                                 | MT      |
| 25    | ADD_CERT            | Add a certificate to the certificate cache             | MT      |
| 26    | CERT_INFO           | Certificate information                          | MT      |
| 27    | GET_CERT            | Get a certificate from the certificate cache           | MT      |
| 28    | LIST_CERTS          | List of certificates in the certificate cache           | MT      |
| 29    | REMOVE_CERT         | Remove a certificate from the certificate cache          | ST      |
| 30    | VERIFY_CERT         | Certificate validation                              | MT      |
| 31    | GENERATE_CERTBUNDLE | Generate a certificate bundle                      | IND      |
| 32    | CERT_STATUS_BY_OCSP | Create an OCSP request and get an OCSP response (a service method) | MT      |
| 33    | ADD_CRL             | Add a CRL to the CRL cache                             | MT      |
| 34    | CRL_INFO            | CRL information                                | MT      |
| 35    | LIST_CRLS           | List of CRLs in the CRL cache                          | MT      |
| 36    | REMOVE_CRL          | Remove outdated CRLs from the CRL cache                 | ST      |
| 37    | RANDOM_BYTES        | Generate a pseudorandom sequence           | MT      |
| 38    | DIGEST              | Data hashing                                    | IND      |
| 39    | ASN1_DECODE         | Decode DER-encoded ASN.1 data              | IND      |
| 40    | ASN1_ENCODE         | Encode data according to ASN.1 DER encoding         | IND      |
| 41    | ADD_TRUST_LIST      | Add a trusted list | MT      |
| 42    | LIST_TRUST_LISTS    | The list of the accepted trusted lists | MT      |
| 43    | REMOVE_TRUST_LIST   | Remove an accepted trusted list | MT      |
| 44    | SELF_TEST           | Self-test of the cryptographic algorithms | IND      |
| 45    | KEY_STATE           | State of the selected key: the confirmation by the button of the storage and the state of the button | ST      |
| 46    | EXPORT_KEY          | Export of the selected key from a file storage (PKCS#8, not encrypted) | ST      |
| 47    | IMPORT_KEY          | Import of a key into the opened storage (PKCS#8, not encrypted) | ST      |
| 48    | SEARCH_CERTS        | Find the certificates of a key on the CMP servers of CAs | MT      |
| 49    | BUILD_XADES_2PASS   | Sign an XML document (XAdES) with a key outside the library, in two passes | MT      |
| 50    | AUGMENT_XADES       | Augment a XAdES signature (B-T, B-LT, B-LTA) | MT      |

Table 3. List of exported library functions

| **№** | **Function name**     | **Short description**                                                        |
| ----- | --------------------- | ---------------------------------------------------------------------------- |
| 1     | process               | char* process(const char* request);                                          |
| 2     | json_free             | void json_free(char\* buf);                                                  |
| 3     | uapki_session_create  | UAPKI_SESSION* uapki_session_create(void);                                   |
| 4     | uapki_session_free    | void uapki_session_free(UAPKI_SESSION* session);                             |
| 5     | uapki_session_process | char* uapki_session_process(UAPKI_SESSION* session, UAPKI_SESSION_SHARED_MEMORY* memory, const char* request); |
| 6     | uapki_session_shared_memory_create  | UAPKI_SESSION_SHARED_MEMORY* uapki_session_shared_memory_create(void);         |
| 7     | uapki_session_shared_memory_free    | void uapki_session_shared_memory_free(UAPKI_SESSION_SHARED_MEMORY* memory);    |
| 8     | uapki_session_shared_memory_process | char* uapki_session_shared_memory_process(UAPKI_SESSION_SHARED_MEMORY* memory, const char* request); |

Functions 1–2 are declared in the header uapki-export.h, functions 3–8 in uapki-sessions-export.h.

### Function process

The function is intended for calling a library method, passing parameters to it, and obtaining the result of its execution.

### Input parameters

request — a pointer to a null-terminated JSON string in UTF8 encoding that defines the method being called and its parameters (method name, method parameters).

### Output parameters

returns a pointer to a null-terminated JSON string in UTF8 encoding containing the result of the method execution. The memory referenced by this pointer must always be released after processing using the json_free function.

### Function json_free

The function is intended for releasing the memory allocated by the process or uapki_session_process function for returning the result of a library method execution.

### Input parameters

the buf parameter is a pointer to a null-terminated JSON string in UTF8 encoding that was returned by the process or uapki_session_process function;

Output parameters:

none.

## Sessions

A session is an independent instance of the library inside one process: it has its own configuration (INIT parameters, including offline mode and proxy), its own certificate and CRL caches, its own opened storage and selected key. The function process works with the global session that is created automatically on its first call; applications that use only process and json_free need no changes.

Sessions are intended for applications that work with several storages at the same time (for example, a server that signs documents on behalf of many users): every storage is opened in its own session, and the sessions are used in parallel from different threads without waiting for each other. Within one session the methods are synchronized according to the types in Table 2, exactly as for the global session. The storage provider libraries (cm-*) are loaded once per process and shared by all sessions; the provider parameters (CMPROVIDER_PARAMS.config) are applied by the session that loads the provider first, later sessions reuse the loaded provider as it is; a provider is unloaded when the last session that uses it executes DEINIT or is freed. Several sessions may use the same certCache/crlCache directories: scanning of a directory during INIT is serialized between sessions, permanent additions and removals are ordinary file operations of each session.

Every session goes through the same method sequence as the global library: INIT, then the required methods (OPEN, SELECT_KEY, SIGN, …), then CLOSE and DEINIT. Freeing a session with uapki_session_free performs CLOSE and DEINIT automatically if they were not called.

### Function uapki_session_create

The function creates a new session.

### Input parameters

none.

### Output parameters

returns a session handle, or NULL if the session could not be created. The handle is passed to uapki_session_process and uapki_session_free.

### Function uapki_session_free

The function frees a session and all resources that belong to it (closes the opened storage, releases the caches and the provider references). The handle becomes invalid; a subsequent uapki_session_process with this handle returns the INVALID_SESSION error. If another thread is executing uapki_session_process for this session at the moment of the call, that call is completed normally and the session is freed afterwards.

### Input parameters

session — the session handle returned by uapki_session_create. NULL and already freed handles are ignored.

### Output parameters

none.

### Function uapki_session_process

The function is intended for calling a library method in the given session; the request and response formats are identical to the process function.

### Input parameters

session — the session handle returned by uapki_session_create;

memory — the shared memory handle returned by uapki_session_shared_memory_create, or NULL (see "Shared memory" below);

request — a pointer to a null-terminated JSON string in UTF8 encoding that defines the method being called and its parameters.

### Output parameters

returns a pointer to a null-terminated JSON string in UTF8 encoding containing the result of the method execution; for an invalid handle the response contains the INVALID_SESSION (or INVALID_SHARED_MEMORY) error code. The memory referenced by this pointer must always be released after processing using the json_free function.

### Example

```c
#include "uapki-sessions-export.h"

UAPKI_SESSION* session = uapki_session_create();
char* response = uapki_session_process(session, NULL, "{\"method\":\"INIT\",\"parameters\":{...}}");
json_free(response);
response = uapki_session_process(session, NULL, "{\"method\":\"OPEN\",\"parameters\":{...}}");
json_free(response);
response = uapki_session_process(session, NULL, "{\"method\":\"SIGN\",\"parameters\":{...}}");
json_free(response);
uapki_session_free(session);
```

## Shared memory

Every session keeps its own certificate and CRL caches; with many sessions and large caches (thousands of CRLs) this multiplies the same data in RAM. A shared memory is an object that holds one copy of the certificate and CRL caches and is used by any number of sessions: a session passes the shared memory handle together with each request. When the handle is NULL the session works exactly as described above.

With a shared memory given in a request:

- certificates are looked up first in the session's own cache (certificates from the opened storage, ADD_CERT) and then in the shared memory, so a certificate of the session takes precedence over one with the same key in the shared memory; a certificate that the shared memory already holds is not copied into the session; when the same certificate is both in the session and in the shared memory and the one of the session is not trusted, the entry of the shared memory is used - with the trust and the services of a trusted list (REMOVE_CERT in the session removes its own entry); the certificates of the session stay private to it, permanent additions (ADD_CERT with permanent = true) go to the shared memory;
- CRLs are taken from the shared memory only (LIST_CRLS, CRL_INFO, ADD_CRL, REMOVE_CRL and certificate validation by CRL work with the shared memory); the session's own CRL cache is not used;
- a session that did not execute INIT uses the configuration of the shared memory (offline mode, OCSP/TSP parameters, validationByCrl), so cache and verification methods work without initializing the session; storage methods still require INIT and OPEN in the session;
- an initialized session keeps its own configuration.

The shared memory is filled and maintained with the function uapki_session_shared_memory_process, which accepts only the methods listed in Table 4; any other method of Table 2 returns the NOT_ALLOWED error, an unknown method returns INVALID_METHOD. The request and response formats of these methods are the ones described in "Library methods description". Requests of sessions that use the shared memory are synchronized with it: the methods marked ST in Table 4 (from the shared memory itself, and REMOVE_CERT/REMOVE_CRL also from any session that passes the shared memory) wait until every request that is using the shared memory has finished, including requests that are waiting for a network response, and new requests wait for them; the methods marked MT and IND run in parallel with the requests of all sessions. The ST methods are therefore meant to be rare maintenance operations.

Table 4. Methods of the shared memory (uapki_session_shared_memory_process)

| **№** | **Method name** | **Short description**                                                                       | **Type** |
| ----- | --------------- | ------------------------------------------------------------------------------------------- | ------- |
| 1     | VERSION         | Library version                                                                             | IND     |
| 2     | INIT            | Loading of the caches (certCache, crlCache) and the configuration; cmProviders is ignored   | ST      |
| 3     | DEINIT          | Release of the caches                                                                       | ST      |
| 4     | ADD_CERT        | Add a certificate to the shared certificate cache                                           | MT      |
| 5     | CERT_INFO       | Certificate information                                                                     | MT      |
| 6     | GET_CERT        | Get a certificate from the shared certificate cache                                         | MT      |
| 7     | LIST_CERTS      | List of certificates in the shared certificate cache                                        | MT      |
| 8     | REMOVE_CERT     | Remove a certificate from the shared certificate cache                                      | ST      |
| 9     | ADD_CRL         | Add a CRL to the shared CRL cache                                                           | MT      |
| 10    | CRL_INFO        | CRL information                                                                             | MT      |
| 11    | LIST_CRLS       | List of CRLs in the shared CRL cache                                                        | MT      |
| 12    | REMOVE_CRL      | Remove outdated CRLs from the shared CRL cache                                              | ST      |
| 13    | ADD_TRUST_LIST   | Add a trusted list: in effect for all sessions of the shared memory | MT      |
| 14    | LIST_TRUST_LISTS | The list of the accepted trusted lists of the shared memory | MT      |
| 15    | REMOVE_TRUST_LIST | Remove a trusted list: in effect for all sessions of the shared memory | MT      |
| 16    | SEARCH_CERTS    | Find the certificates of a key on the CMP servers of CAs and add them to the shared certificate cache | MT      |

### Function uapki_session_shared_memory_create

The function creates a new, empty shared memory.

### Input parameters

none.

### Output parameters

returns a shared memory handle, or NULL if it could not be created.

### Function uapki_session_shared_memory_free

The function frees the shared memory and its caches. The handle becomes invalid; requests of sessions that pass this handle afterwards return the INVALID_SHARED_MEMORY error. If another thread is executing a request with this shared memory at the moment of the call, that request is completed normally and the shared memory is freed afterwards.

### Input parameters

memory — the shared memory handle returned by uapki_session_shared_memory_create. NULL and already freed handles are ignored.

### Output parameters

none.

### Function uapki_session_shared_memory_process

The function is intended for calling a cache management method on the shared memory; the request and response formats are identical to the process function.

### Input parameters

memory — the shared memory handle returned by uapki_session_shared_memory_create;

request — a pointer to a null-terminated JSON string in UTF8 encoding that defines the method being called and its parameters.

### Output parameters

returns a pointer to a null-terminated JSON string in UTF8 encoding containing the result of the method execution; for an invalid handle the response contains the INVALID_SHARED_MEMORY error code. The memory referenced by this pointer must always be released after processing using the json_free function.

### Example

```c
UAPKI_SESSION_SHARED_MEMORY* memory = uapki_session_shared_memory_create();
char* response = uapki_session_shared_memory_process(memory,
    "{\"method\":\"INIT\",\"parameters\":{\"certCache\":{\"path\":\"/var/uapki/certs/\"},\"crlCache\":{\"path\":\"/var/uapki/crls/\"}}}");
json_free(response);

UAPKI_SESSION* session = uapki_session_create();
response = uapki_session_process(session, memory, "{\"method\":\"VERIFY\",\"parameters\":{...}}");
json_free(response);
uapki_session_free(session);
uapki_session_shared_memory_free(memory);
```

# Library methods description

All method requests and responses have a unified format.

### Request format

| **Field name** | **Type** | **Description**                                                                |
| -------------- | ------- | ----------------------------------------------------------------------- |
| method         | String  | Method name. Mandatory parameter                                     |
| parameters     | Object  | Optional parameter. Structure containing<br>the method input parameters |

### Response format

| **Field name** | **Type** | **Description**                                       |
| -------------- | ------- | ---------------------------------------------- |
| errorCode      | Integer | Error code. Error codes are listed in Appendix A  |
| method         | String  | Method name                                   |
| result         | Object  | Structure containing the method output parameters |
| error          | String  | Short textual description of the error. Optional. For a code the library has no name for - "UNKNOWN_ERROR" |

### Certificate identifier

The identifier of a certificate (the fields "certId", "signerCertId", "subjectCertId", "issuerCertId") is the SHA-256 hash of the DER-encoded certificate. Two different certificates never have the same identifier, even when their issuer name and serial number are the same.

The file of a certificate in the cache directory (the "certCache.path" parameter of the INIT method) is named "<SKI>-<certId>.cer": the first 8 characters of the key identifier (subjectKeyIdentifier) and the first 16 characters of the certificate identifier, in uppercase hexadecimal. The certificates of one key are side by side in the directory and can be found by the beginning of the subjectKeyIdentifier field. The INIT method renames .cer files with other names and deletes copies of the same certificate.

Bundles of certificates (.p7b files in the DER encoding) may be put into the cache directory too, for example the set of the certificates of the providers CACertificates.p7b: the INIT method reads them after the .cer files. The library does not change or rename bundles; to update the set, the file is replaced with a new one. A certificate that is in several bundles or files is loaded once. The REMOVE_CERT method with the "permanent" parameter returns the error NOT_ALLOWED for a certificate of a bundle: it would appear again with the next INIT. The ADD_CERT method saves the certificates of a bundle (the "bundle" parameter) as separate files.

## VERSION method

The method is intended for determining the library version. Input parameters: none.

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                                    |
| -------------- | ------- | ------------------------------------------- |
| name           | String  | Library name                             |
| version        | String  | Library version number                     |
| uapkicVersion  | String  | Version number of the uapkic part                 |
| uapkifVersion  | String  | Version number of the uapkif part                 |

### Request example

```
{
  "method": "VERSION"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "VERSION",
  "result": {
    "name": "UAPKI",
    "version": "3.0.0-rc.1",
    "uapkicVersion": "3.0.0-rc.1",
    "uapkifVersion": "3.0.0-rc.1"
  }
}
```

## SELF_TEST method

The method is intended for the self-test of the cryptographic algorithms and for getting the state of their self-tests. The method can be called before and after the initialization of the library, from any thread; while it runs, other methods that need an algorithm not tested yet wait for the result of its self-test. If the self-test of at least one algorithm has failed, the method returns the error SELF_TEST_FAIL; the result field is filled in this case as well. The library is then in the error state (see the INIT method); the self-tests performed by this method again that all pass take it out of that state.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                             |
| -------------- | -------- | ------------------------------------------- |
| run            | Boolean  | true — perform the self-tests of all the algorithms (including those already passed), false — only return their state. Optional, true by default |

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                             |
| -------------- | -------- | ------------------------------------------- |
| algorithms     | Array of Object | The list of the self-tests: "name" (String) — the name of the algorithm, "state" (String) — the state of the self-test: "NOT_RUN", "PASSED", "FAILED" |
| passed         | Boolean  | true — the self-tests of all the algorithms have passed |

### Request example

```
{
  "method": "SELF_TEST"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "SELF_TEST",
  "result": {
    "algorithms": [
      {
        "name": "ENTROPY",
        "state": "PASSED"
      },
      {
        "name": "DRBG",
        "state": "PASSED"
      },
      ...
    ],
    "passed": true
  }
}
```

## INIT method

The method is intended for initializing the library. Input parameters are optional. The output parameters return the current status/parameter values of the library subsystems. If the library has been initialized, the DEINIT method must be executed before finishing work with it.

If methods that change the internal state of the library (i.e. of type ST and MT) are used, library initialization is mandatory. Methods that do not change the internal state of the library are of type IND, for example: VERSION and DIGEST.

Library parameters can be set in two ways: via parameters or via a configuration file. The parameters and the configuration file have the same structure. If a configuration file is used, its path must be specified in the "configFile" field (recommended name "uapki-config.json").

If the library parameters are not set, the default parameters will be used. To work with storages, the storage provider parameters must be set.

A repeated call of the method for a library (a session, a shared memory) that is already initialized changes nothing and returns the error ALREADY_INITIALIZED; the result field of the response then has the field "parameters" (Object) — the parameters the library was initialized with: in the structure of the parameters field of the request, for a configuration file — its content with the "configFile" field, without the "proxy.credentials" field.

Starting from version 2.0.16, the INIT method (by default) performs a self-test of all the cryptographic algorithms. The duration of the self-test depends on system performance. It is enough to run the self-test once per process: later INIT calls, including those in other sessions, can pass skipSelfTest = true.

Starting from version 3.0.0, the self-test is combined. If the skipSelfTest parameter is true, the INIT method performs only the self-tests of the entropy source and of the random number generator (with the algorithms it is built on) and does not wait for the rest: the self-test of every other algorithm is performed automatically before the first use of the algorithm, or explicitly by the SELF_TEST method, which the application can call at any time, including from a separate thread.

A failed self-test of any algorithm puts the library into the error state: no algorithm is executed, and every method except VERSION, SELF_TEST, INIT and DEINIT returns the error SELF_TEST_FAIL, in every session; the method during which the self-test has failed returns it too. The library leaves the error state only when the self-tests are performed again and all of them pass: by the INIT method without skipSelfTest (after DEINIT if the library is initialized) or by the SELF_TEST method with "run" equal to true. The INIT method with skipSelfTest = true returns SELF_TEST_FAIL in the error state, the DEINIT method does not change the state.

### Structure of the parameters field in the request using a configuration file

| **Field name** | **Type** | **Description**             |
| -------------- | ------- | -------------------- |
| configFile     | String  | Full path to the file |

### Request example using a configuration file

```
{
  "method": "INIT",
  "parameters": {
    "configFile": "C:/uapki/uapki-config.json"
  }
}
```

### Structure of the parameters field in the request

| **Field name**  | **Type**                      | **Description**                                                |
| --------------- | ---------------------------- | ------------------------------------------------------- |
| cmProviders     | Object<br>CMPROVIDERS_PARAMS | Storage provider parameters. Optional                 |
| certCache       | Object<br>CERT_CACHE_PARAMS  | Certificate cache parameters. Optional.              |
| crlCache        | Object<br>CRL_CACHE_PARAMS   | CRL cache parameters. Optional                        |
| trustListCache  | Object<br>TRUST_LIST_CACHE_PARAMS | Trusted lists parameters. Optional |
| offline         | Boolean                      | "Offline" operation mode. Optional                     |
| ocsp            | Object<br>OCSP_PARAMS        | OCSP service parameters. Optional                    |
| proxy           | Object<br>PROXY_PARAMS       | PROXY service parameters. Optional                   |
| skipSelfTest    | Boolean                      | Do not perform the self-test of all the algorithms during the initialization (the self-test of an algorithm is performed before its first use or by the SELF_TEST method). Optional |
| tsp             | Object<br>TSP_PARAMS         | TSP service parameters. Optional                     |
| validationByCrl | Boolean                      | Certificate status verification by CRL.<br>Optional |
| timeStampOrderTolerance | Integer | The accuracy (seconds) of a time-stamp token without the accuracy<br>field when the order of the time-stamps of a signature is checked<br>(RFC 3161, 2.4.2). Optional, default 0 |
| trustListOcspResponders | Boolean | An OCSP responder whose certificate is not issued by the key of the CA of<br>the certificate being checked is recognized by a trusted list (RFC 6960,<br>4.2.2.2, item 1; see "Trusted lists and the speed of validation"). Optional,<br>true by default |
| validationPolicy | Object<br>VALIDATION_POLICY | The validation policy of the VERIFY method with the type "FULL-ETSI" for<br>the requests that do not set one (the structure is in the description of the<br>VERIFY method), for example {"basedOn": "EtsiStrict"}. Optional, defaults to<br>"UkraineDefault" |

### Structure CERT_CACHE_PARAMS

| **Field name** | **Type**  | **Description**                                                                                                                                    |
| -------------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| path           | String   | Full path to the directory. Optional. If the path<br>to the directory is not set, only the<br>temporary in-memory certificate cache is used |
| trustedCerts   | Base64[] | Array of trusted certificates. Optional. A certificate chain is built up to the first trusted certificate |

### Structure CRL_CACHE_PARAMS

| **Field name** | **Type** | **Description**                                                                                                                           |
| -------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| path           | String  | Full path to the directory. Optional. If the path<br>to the directory is not set, only the<br>temporary in-memory CRL cache is used |
| useDeltaCrl    | Boolean | Use delta CRL. Optional,<br>default true                                                                |

### Structure TRUST_LIST_CACHE_PARAMS

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| path           | String   | Full path to the directory of trusted lists. Optional. The directory<br>keeps the last accepted version of every trusted list (the<br>ADD_TRUST_LIST method); at initialization the kept lists are<br>verified and applied again. If the path is not set, trusted lists<br>are in effect until the library is deinitialized |
| trustListSignerCerts | Base64[] | The certificates that sign trusted lists. Optional. A trusted list<br>is accepted only if it is signed by one of these certificates. Such<br>a certificate is not a trusted certificate of a certificate chain;<br>a certificate of certCache.trustedCerts is not a certificate for<br>signing trusted lists |
| trustListUrls  | String[] | The addresses (http:// or https://) the library itself downloads<br>trusted lists from (see "Trusted lists by their addresses").<br>Optional. An address of another scheme, or addresses without<br>trustListSignerCerts, give the error INVALID_PARAMETER |

### Trusted lists by their addresses

If the "trustListCache.trustListUrls" field names addresses of trusted lists, the library downloads the lists itself and keeps them up to date. It has no thread for that: an address is asked during INIT and later in a call of a method that builds a certification path (SIGN, VERIFY, VERIFY_CERT, BUILD_CMS_2PASS, AUGMENT_CMS, BUILD_XADES_2PASS, AUGMENT_XADES, CERT_STATUS_BY_OCSP, ADD_CRL), when the time of the address has come: 12 hours after a request that got an answer, one hour after a request that failed. A list obtained in such a call is in effect for the validation of the same call. The other methods ask nothing, and a call made before the time has come only compares two numbers.

An address is asked with one GET request. It has the header fields If-None-Match and If-Modified-Since with the values of ETag and Last-Modified of the answer the list in effect came with (RFC 9110, 13.1.2, 13.1.3). ETag is kept and sent if it is an entity tag (RFC 9110, 8.8.3) of up to 1024 octets, Last-Modified if it is a date of the IMF-fixdate form (RFC 9110, 5.6.7) not later than the current time; another value is taken as absent. The address of a list whose next update time is passed is asked without these fields (ETSI TS 119 612, 6.1). The answer 304 means that the server has the same list; in the answer 200 the list is the body. A server that gives neither ETag nor Last-Modified gets a request without these fields every time; a list with the sequence number that is already accepted is taken as the same list. Redirects are followed. A list is up to 64 MB.

A downloaded list is accepted by the rules of the ADD_TRUST_LIST method: the channel is not trusted, the signature by one of the certificates of "trustListSignerCerts" and the sequence number are. A list that is refused replaces nothing.

A server that fails neither delays nor fails INIT or a validation: the list that is there stays in effect, the outcome is in the "updates" field of the results of INIT and LIST_TRUST_LISTS. A server that does not answer (no connection, no header of an answer) is waited for up to 5 seconds per address; a server that has answered has the time of a request, 60 seconds in all, to send the list. While one thread asks the servers, the other threads do not wait for it and validate with the lists that are there.

The time every address was asked, the outcome, ETag and Last-Modified are kept in the file "trust-lists.updates" of the directory "trustListCache.path". So a process that lives for one request does not ask the servers at every start: INIT asks an address only when its time has come. Without the directory this is remembered until the library is deinitialized, and every INIT asks the addresses. An address is also asked when the file cannot be read, when the clock is set back before the time written in it, or when the list the file names for the address is not among the accepted ones (its file is removed from the directory or is not accepted); the hour after a request that failed counts without the list too. Without addresses the file is not read.

In the offline mode the addresses are not asked.

The ADD_TRUST_LIST method works the same with the addresses and without them. A list it has added with a greater sequence number is not replaced by an older list of the server: the outcome for the address is then "FAILED" with the error TRUST_LIST_OBSOLETE.

To stop using a list, its address is taken away from the parameters of INIT, then the list is removed by the REMOVE_TRUST_LIST method. While the address is given, a removed list is downloaded again by the next request to the address.

The addresses given to INIT of a shared memory are of the lists of the shared memory: they are kept up to date by the calls of its sessions, with the network settings (offline mode, proxy) of the session that makes the call (for a session that did not execute INIT - of the shared memory). The addresses given to INIT of a session are of the lists of the session itself, with its own directory and its own certificates that sign trusted lists.

In a browser the request has no If-None-Match and If-Modified-Since fields (they would make a request to another origin a preflighted one): the browser itself asks whether the list it keeps is the same. The whole request takes up to 60 seconds there.

### Structure OCSP_PARAMS

| **Field name** | **Type** | **Description**                                                                                                                                                                                                                                               |
| -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| nonceLen       | Integer | Length of the one-time random number in the OCSP<br>request. Value range: 0, 8..64. If the value<br>equals 0 or is out of range, the<br>random number in the OCSP request is not used.<br>Optional, default is 32 (RFC 9654, 2.1) |
| cacheTime      | Integer | Time (seconds) an OCSP response without nextUpdate is taken<br>from the cache: up to thisUpdate + cacheTime; a response<br>with nextUpdate is taken from the cache up to nextUpdate. A<br>response older than that is not cached.<br>Optional, default is 1800 |
| maxFreshness   | Integer | Maximum freshness (seconds) of an OCSP response without<br>nextUpdate when verifying a signature (ETSI EN 319 102-1, 5.2.5):<br>the response is used if thisUpdate > validation time - maxFreshness;<br>a response with nextUpdate - if nextUpdate > validation time.<br>It should be greater than cacheTime for the signatures of the<br>library to pass the verification. A response obtained from<br>the server is rejected if it is not fresh at the current time.<br>This is the default of the library: it applies when no freshness<br>is given (a validation policy without "revocationFreshness"); a<br>number that is given does not depend on it.<br>Optional, default is 7200 |
| responderCrlEmbedMaxSize | Integer | The largest size (bytes) of a CRL of an OCSP responder without<br>id-pkix-ocsp-nocheck embedded into a CAdES-B-LT/B-LTA signature<br>(a limit of the size of the signature). A bigger CRL is used for<br>the validation but not embedded, and such a signature is not a<br>complete B-LT (ETSI EN 319 122-1, table 1, requirement o).<br>Optional, default is 10240 |

### Structure PROXY_PARAMS

| **Field name** | **Type** | **Description**                                                                                                                         |
| -------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------- |
| url            | String  | URL of the PROXY service (http://, the default port<br>is 1080). If the value is absent<br>or is an empty string, the PROXY service is not<br>used. Optional. |
| credentials    | String  | Authentication parameters for the PROXY service: "name:password",<br>the authentication scheme is Basic. Optional                                                                       |

The servers of the providers (CRL, OCSP, time-stamps, search for certificates) are asked by the HTTP client of the library itself, in a browser - by the browser. For https:// addresses TLS 1.3 is used, or TLS 1.2 with the ECDHE key agreement on the curve P-256, encryption by AES-128-GCM and hashing by SHA-256. The certificate of the server is not checked: the data obtained is authenticated by its own signature, which the library verifies. A connection takes up to 10 seconds, the beginning of an answer is waited for up to 15 seconds, the whole request with its redirects takes up to 60 seconds. The size of an answer to a GET request (a CRL) is up to 256 MB, to a POST request (OCSP, a time-stamp, search for certificates) - up to 1 MB. In a browser only full http:// and https:// addresses are asked, the cookies of the page are not sent to the servers, the whole request takes up to 60 seconds, the size of an answer is up to 256 MB.

### Structure TSP_PARAMS

| **Field name** | **Type** | **Description**                                                                                                                                                                                                                                            |
| -------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| certReq        | Boolean | Requirement to return the service certificate in the TSP response.<br>Optional, default is false                                                                                                                                                 |
| forced         | Boolean | Requirement to use the TSP service URLs<br>specified in the "url" field, ignoring the addresses specified in the<br>signer's certificate. Without it all the TSP services of the signer's<br>certificate are tried first (in random order), then, if they are absent,<br>do not respond or refuse, all the addresses of "url" in their order.<br>Optional, default is false                                                               |
| nonceLen       | Integer | Length of the one-time random number in the TSP<br>request. Value range: 0, 4..32. If the value<br>equals 0 or is out of range, the<br>random number in the TSP request is not used.<br>Optional, default is 8 |
| policyId       | OID     | Identifier of the TSP service policy. If the field<br>is absent or its value is an empty string, the TSP service<br>policy parameter in the request is not used.<br>A time-stamp of another policy than the one of the request<br>is not accepted: the error TSP_RESPONSE_NOT_EQUAL_REQUEST.<br>Optional                                                                            |

| url | String[] | array of TSP service URLs.                      |
| --- | -------- | -------------------------------------------------- |
|     | or       | In the case of a single address, it can be set as a string. |
|     | String   | Optional                                       |

### Structure CMPROVIDERS_PARAMS

| **Field name**   | **Type**                       | **Description**                                                  |
| ---------------- | ----------------------------- | --------------------------------------------------------- |
| dir              | String                        | Full path to the directory with the storage<br>provider libraries. Not used for the built-in providers |
| allowedProviders | Object[]<br>CMPROVIDER_PARAMS | Array of storage provider parameters                       |

### Structure CMPROVIDER_PARAMS

| **Field name** | **Type** | **Description**                                                        |
| -------------- | ------- | --------------------------------------------------------------- |
| lib            | String  | The name of the storage provider: "cm-pkcs12" (file containers) and "cm-pkcs11" (devices through PKCS #11 libraries) are built into the library uapki and have no library files of their own; any other name is the file name of a provider library in the directory dir |
| config         | Object  | Parameters specific to this storage provider.<br>Optional |

### Configuration file example

```
{
  "cmProviders": {
    "allowedProviders": [
      {
        "lib": "cm-pkcs11",
        "config": {
          "modules": [{
            "name": "sisp11",
            "ekuDevice": true,
            "pka": true
          }, {
            "name": "Av337CryptokiD",
            "ekuDevice": true
          }, {
            "name": "avcryptokinxt",
            "ekuDevice": true
          }]
        }
      }, {
        "lib": "cm-pkcs12"
      }, {
        "lib": "cm-almaz1c"
      }
    ]
  },
  "certCache": {
    "path": "C:/uapki/certs/",
    "trustedCerts": ["MIIE...a2s=", ... ]
  },
  "crlCache": {
    "path": "C:/uapki/certs/crls/"
  },
  "offline": false
}
```

### Structure of the result field in the response

| **Field name**   | **Type**                   | **Description**                               |
| ---------------- | ------------------------- | -------------------------------------- |
| certCache        | Object<br>CERT_CACHE_INFO | Information about the certificate cache state  |
| crlCache         | Object<br>CRL_CACHE_INFO  | Information about the CRL cache state           |
| trustListCache   | Object<br>TRUST_LIST_CACHE_INFO | Information about trusted lists. Optional — present if<br>trustListCache.path or trustListCache.trustListUrls is set |
| countCmProviders | Integer                   | Number of loaded storage providers |
| cmProviders      | Object<br>CM_PROVIDERS_INFO | Outcome of loading the storage providers from the cmProviders.allowedProviders parameter. Absent for the shared memory of sessions |
| offline          | Boolean                   | "Offline" operation mode                  |
| ocsp             | Object<br>OCSP_INFO       | Information about the OCSP service parameters  |
| proxy            | Object<br>PROXY_INFO      | Information about the PROXY service parameters |
| tsp              | Object<br>TSP_INFO        | Information about the TSP service parameters   |
| validationByCrl  | Boolean                   | Certificate status verification by CRL |
| timeStampOrderTolerance | Integer | The accuracy (seconds) of a time-stamp token without the accuracy field |
| trustListOcspResponders | Boolean | Recognition of an OCSP responder by a trusted list |
| validationPolicy | String | The name of the validation policy of the type "FULL-ETSI" for the requests without a<br>policy: "UkraineDefault", "EtsiStrict" or "custom" — given by values |

### Structure CERT_CACHE_INFO

| **Field name**    | **Type** | **Description**                                            |
| ----------------- | ------- | --------------------------------------------------- |
| countTrustedCerts | Integer | Number of trusted certificates in the certificate cache |
| countCerts        | Integer | Total number of certificates in the certificate cache |

### Structure TRUST_LIST_CACHE_INFO

| **Field name**    | **Type** | **Description** |
| ----------------- | -------- | --------------- |
| countLists        | Integer  | Number of trusted lists applied from the directory |
| countRefusedLists | Integer  | Number of trusted lists of the directory that are not accepted |
| countListsNextUpdatePassed | Integer | Number of the accepted trusted lists whose next update time<br>is passed (the list is to be obtained again) |
| updates           | Object[]<br>TRUST_LIST_UPDATE_INFO[] | The addresses of trusted lists (trustListCache.trustListUrls)<br>and the last request to each of them. Optional — present if<br>addresses are given |

The fields countLists, countRefusedLists and countListsNextUpdatePassed are present if trustListCache.path is set.

### Structure TRUST_LIST_UPDATE_INFO

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| url            | String   | Address of the trusted list |
| checkTime      | String   | Time of the last request to the address (UTC). Optional — absent<br>until the address is asked |
| state          | String   | Outcome of the last request: "UPDATED" — a list is downloaded and<br>accepted; "NOT_MODIFIED" — the server has the list that is accepted<br>(the answer 304, or a list with the accepted sequence number);<br>"FAILED" — there is no answer, or the list of the answer is<br>refused. Optional — absent until the address is asked |
| errorCode      | Integer  | Error code (Appendix A). Optional — present for "FAILED":<br>CONNECTION_ERROR — no connection, no answer in time, an answer<br>over 64 MB; HTTP_STATUS_NOT_OK — the status of the answer is<br>neither 200 nor 304; an error of the ADD_TRUST_LIST method — the<br>list is refused |
| error          | String   | Error name. Optional — present for "FAILED" |
| listId         | String   | Identifier of the trusted list accepted from the address. Optional —<br>absent until a list of the address is accepted |

### Structure CM_PROVIDERS_INFO

| **Field name** | **Type**                       | **Description**                                              |
| -------------- | ------------------------------ | ------------------------------------------------------------ |
| requested      | Integer                        | Number of providers in allowedProviders                       |
| loaded         | Integer                        | Number of successfully loaded providers                       |
| failed         | Array<br>CM_PROVIDER_FAILURE   | Providers that failed to load (empty array if none). A provider load failure is not an error of the INIT method |

### Structure CM_PROVIDER_FAILURE

| **Field name** | **Type** | **Description**            |
| -------------- | -------- | -------------------------- |
| lib            | String   | Provider library name      |
| errorCode      | Integer  | Load error code            |
| error          | String   | Error name                 |

### Structure CRL_CACHE_INFO

| **Field name** | **Type** | **Description**                          |
| -------------- | ------- | --------------------------------- |
| countCrls      | Integer | Number of CRLs in the CRL cache          |
| useDeltaCrl    | Boolean | Delta CRL is used    |

### Structure OCSP_INFO

| **Field name** | **Type** | **Description**                                                                                                                                     |
| -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| nonceLen       | Integer | Length of the one-time random nonce in the OCSP<br>request. If the value equals 0, the random<br>nonce in the OCSP request is not used |
| cacheTime      | Integer | Cache time of an OCSP response without nextUpdate (seconds) |
| maxFreshness   | Integer | Maximum freshness of an OCSP response without nextUpdate (seconds) |
| responderCrlEmbedMaxSize | Integer | The largest size of a CRL of an OCSP responder embedded into a signature (bytes) |

### Structure PROXY_INFO

| **Field name** | **Type** | **Description**                                      |
| -------------- | ------- | --------------------------------------------- |
| url            | String  | URL of the PROXY service. If it contains an empty<br>string, the PROXY service is not used. |

### Structure TSP_INFO

| **Field name** | **Type** | **Description**                                                                                                                              |
| -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| certReq        | Boolean | Requirement to return the service certificate in the TSP response                                                                                   |
| forced         | Boolean | Requirement to use the TSP service URLs<br>specified in the "url" field, ignoring the addresses specified in the<br>signer's certificate |
| nonceLen       | Integer | Length of the one-time random number in the TSP<br>request. If the value equals 0, the random<br>number in the request is not used |
| policyId       | OID     | Identifier of the TSP service policy                                                                                                    |
| url            | String  | URL of the TSP service. An array of URLs<br>is returned as a string with ";" as separator                                            |

### Request example with input parameters set directly

```
{
  "method": "INIT",
  "parameters": {
    "cmProviders": {
      "allowedProviders": [
        {
          "lib": "cm-pkcs11",
          "config": {
            "modules": [
              { "name": "sisp11", "ekuDevice": true, "pka": true },
              { "name": "Av337CryptokiD", "ekuDevice": true },
              { "name": "avcryptokinxt", "ekuDevice": true }
            ]
          }
        },
        { "lib": "cm-pkcs12" },
        { "lib": "cm-almaz1c" }
      ]
    },
    "certCache": {
      "path": "C:/uapki/certs/",
      "trustedCerts": ["MIIE...a2s=", ... ]
    },
    "crlCache": { "path": "C:/uapki/certs/crls/" },
    "offline": false,
    "ocsp": { "nonceLen": 32 },
    "tsp": {
      "certReq": true,
      "forced": true,
      "nonceLen": 8,
      "policyId": "1.2.804.2.1.1.1.2.3.1",
      "url": "http://url_ca/services/tsp/"
    }
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "INIT",
  "result": {
    "certCache": { "countCerts": 29, "countTrustedCerts": 5 },
    "crlCache": { "countCrls": 4, "useDeltaCrl": true },
    "countCmProviders": 3,
    "cmProviders": { "requested": 3, "loaded": 3, "failed": [] },
    "offline": false,
    "ocsp": { "nonceLen": 32, "cacheTime": 1800, "maxFreshness": 7200, "responderCrlEmbedMaxSize": 10240 },
    "proxy": { "url": "" },
    "tsp": {
      "certReq": true,
      "forced": true,
      "nonceLen": 8,
      "policyId": "1.2.804.2.1.1.1.2.3.1",
      "url": "http://url_ca/services/tsp/"
    },
    "validationByCrl": false,
    "timeStampOrderTolerance": 0,
    "trustListOcspResponders": true,
    "validationPolicy": "UkraineDefault"
  }
}
```

## DEINIT method

The method is intended for releasing the library resources that were allocated during initialization. Input parameters: none.

DEINIT releases the resources of the session it is called in (the global one or one created with uapki_session_create). When DEINIT is executed in the last initialized session (counting the global session and the shared memory; freeing a session with uapki_session_free is equivalent to DEINIT), the global state of the crypto library is released as well: the DRBG state is wiped, the elliptic curve parameter cache and error stacks are freed. The application must guarantee that no other thread uses the library at that moment, including methods that do not require INIT (DIGEST, ASN1_DECODE, etc.). After that the library can be initialized again with INIT.

If the library is linked statically into a module (DLL, shared library) that can be unloaded while the process keeps running, DEINIT must be executed in all initialized sessions before the module is unloaded.

Output parameters: none.

### Request example

```
{
  "method": "DEINIT"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "DEINIT",
  "result": {}
}
```

## PROVIDERS method

The method is intended for obtaining the list of loaded storage providers and information about them. Input parameters: none.

### Structure of the result field in the response

| **Field name** | **Type**                     | **Description**                                        |
| -------------- | --------------------------- | ----------------------------------------------- |
| providers      | Object[]<br>PROVIDER_INFO[] | Array of information about the loaded storage providers |

### Structure PROVIDER_INFO

| **Field name**      | **Type** | **Description**                                                                      |
| ------------------- | ------- | ----------------------------------------------------------------------------- |
| id                  | String  | Provider identifier. A unique value,<br>for example: "PKCS12", "TOKEN" |
| apiVersion          | String  | Provider API version in the major.minor.build format                             |
| libVersion          | String  | Provider library version in the<br>major.minor.build format                   |
| description         | String  | Short description of the provider                                                      |
| manufacturer        | String  | Name of the provider manufacturer                                                    |
| supportListStorages | Boolean | Flag indicating support of the "STORAGES" method                                          |
| flags               | Integer | Provider capability flags. Optional                                 |
| modules             | Object[] | The libraries the provider works through. Optional, present for the PKCS11 provider: the PKCS #11 libraries of its parameters — "name" (the name from the parameters), "loaded" (the library is loaded and initialized), and for a loaded one — "description", "manufacturer", "libVersion", "cryptokiVersion" (the data of C_GetInfo) |

### Request example

```
{
  "method": "PROVIDERS"
}
```

### Response example

```
{
    "errorCode": 0,
    "method": "PROVIDERS",
    "result": {
        "providers": [
            {
                "id": "PKCS12",
                "apiVersion": "1.0.0",
                "libVersion": "1.0.20",
                "description": "PKCS#12 (PFX) file key storage",
                "manufacturer": "SPECINFOSYSTEMS LLC",
                "supportListStorages": false,
                "flags": 0
            },
            {
                "id": "PKCS11",
                "apiVersion": "1.0.0",
                "libVersion": "1.0.10",
                "description": "CM-provider for PKCS11",
                "manufacturer": "SPECINFOSYSTEMS LLC",
                "supportListStorages": true,
                "flags": 0
            }
        ]
    }
}
```

## STORAGES method

The method is intended for obtaining the list of storages of a specific provider. Providers may not support this method, for example, the PKCS12 provider.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                 |
| -------------- | ------- | ------------------------ |
| provider       | String  | Provider identifier |

### Structure of the result field in the response

| **Field name** | **Type**                    | **Description**                        |
| -------------- | -------------------------- | ------------------------------- |
| storages       | Object[]<br>STORAGE_INFO[] | Array of information about the available storages |

### Structure of the STORAGE_INFO field

| **Field name**       | **Type** | **Description**                                                                                           |
| -------------------- | ------- | -------------------------------------------------------------------------------------------------- |
| id                   | String  | Storage identifier                                                                                  |
| module               | String  | Name of the PKCS #11 library from the parameters ("name") through which the storage is found.<br>Only for the PKCS11 provider |
| description          | String  | Storage description                                                                                           |
| manufacturer         | String  | Storage manufacturer                                                                                       |
| model                | String  | Storage model                                                                                          |
| serial               | String  | Storage serial number                                                                                 |
| label                | String  | Storage text label                                                                            |
| passwordCountLow     | Boolean | The previous password entry attempt was<br>incorrect, the number of password entry attempts<br>has been reduced |
| passwordFinalTry     | Boolean | Last password entry attempt                                                                        |
| passwordLocked       | Boolean | Password is locked                                                                                 |
| passwordToBeChanged  | Boolean | Flag indicating that the password must be changed                                                                 |
| passwordAttemptsLeft | Integer | Number of attempts remaining before the password<br>is locked. 255 - not limited or not known |
| passwordMinLen       | Integer | Minimum password length                                                                          |
| passwordMaxLen       | Integer | Maximum password length                                                                         |
| flags                | String  | Storage state flags. Depends on the provider                                                        |
| maxSessionCount      | Integer | Maximum number of sessions. Depends on the provider                                               |
| sessionCount         | Integer | Current number of sessions. Depends on the provider                                                   |
| maxRwSessionCount    | Integer | Maximum number of read-write sessions.<br>Depends on the provider                             |
| rwSessionCount       | Integer | Current number of read-write sessions.<br>Depends on the provider                                 |
| totalPublicMemory    | Integer | Total amount of public memory.<br>Depends on the provider                                      |
| freePublicMemory     | Integer | Free amount of public memory.<br>Depends on the provider                                        |
| totalPrivateMemory   | Integer | Total amount of private memory.<br>Depends on the provider                                      |
| freePrivateMemory    | Integer | Free amount of private memory.<br>Depends on the provider                                        |
| hardwareVersion      | String  | Hardware version.<br>Depends on the provider                                         |
| firmwareVersion      | String  | Firmware version. Depends on the provider                                                      |
| utcTime              | String  | Current storage time (UTC). Depends on the provider                                                    |

### Request example

```
{
  "method": "STORAGES",
  "parameters": {
    "provider": "TOKEN"
  }
}
```

### Response example, if the method is supported

```
{
  "errorCode": 0,
  "method": "STORAGES",
  "result": {
    "storages": [
      {
        "id": "1099999",
        "description": "DIAMOND token",
        "manufacturer": "SPECINFOSYSTEMS LLC",
        "model": "DIAMOND 1000",
        "serial": "1099999",
        "label": "",
        "passwordCountLow": false,
        "passwordFinalTry": false,
        "passwordLocked": false,
        "passwordToBeChanged": false,
        "passwordAttemptsLeft": 10,
        "passwordMinLen": 4,
        "passwordMaxLen": 64
      },
      { ... }
    ]
  }
}
```

### Response example, if the method is not supported

```
{
  "errorCode": 4123,
  "method": "STORAGES",
  "result": {},
  "error": "UNSUPPORTED_CM_API"
}
```

## STORAGE_INFO method

The method is intended for obtaining information about a storage. Providers may not support this method, for example, the PKCS12 provider.

If the provider supports this method, the STORAGE_INFO structure will be returned as the output parameters (see the STORAGES method).

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                               |
| -------------- | ------- | ---------------------------------------------------------------------- |
| provider       | String  | Provider identifier                                               |
| storage        | String  | Storage identifier. For example, this can be a file<br>name or a URL. For the PKCS11 provider see the OPEN method |

### Request example

```
{
  "method": "STORAGE_INFO",
  "parameters": {
    "provider": "PKCS12",
    "storage": "storage-id"
  }
}
```

### Response example, if the method is supported

```
{
  "errorCode": 0,
  "method": "STORAGE_INFO",
  "result": {
    "id": "1099999",
    "description": "DIAMOND token",
    "manufacturer": "SPECINFOSYSTEMS LLC",
    "model": "DIAMOND 1000",
    "serial": "1099999",
    "label": "",
    "passwordCountLow": true,
    "passwordFinalTry": false,
    "passwordLocked": false,
    "passwordToBeChanged": false,
    "passwordAttemptsLeft": 9,
    "passwordMinLen": 4,
    "passwordMaxLen": 64
  }
}
```

### Response example, if the method is not supported

```
{
  "errorCode": 4123,
  "method": "STORAGE_INFO",
  "result": {},
  "error": "UNSUPPORTED_CM_API"
}
```

## OPEN method

The method is intended for user authorization and opening a storage.

Attention! Only one storage can be open at a time in a session (or in the global library instance), and it is available to all threads that use this session. Different sessions open their storages independently.

If certificates are found on the storage when it is opened, they automatically become available for use in other library methods.

The method has three mandatory input parameters ("provider", "storage" and "password"), optional parameters "mode" and "username", and may also have specific parameters that depend on the particular storage provider.

### Storage access modes ("mode")

| **Value** | **Type**                                                                                                            |
| ------------ | ------------------------------------------------------------------------------------------------------------------ |
| "RW"         | All key operation methods are available. Default mode                                                     |
| "RO"         | Methods for working with keys that do not modify the storage are available (analogous to the<br>"read-only" mode for regular files) |
| "CREATE"     | Creation of a new PKCS#12 file, all key operation methods are<br>available (PKCS12 provider only)         |

The PKCS12 provider has a specific parameter — "openParams", which is optional. It can be used when creating a file container or when working with keys stored not in a file but in RAM. The special "in memory" mode allows using the content of a PKCS12-format file located in RAM instead of working with a file on disk. To use the "in memory" mode, specify the keyword "file://memory" in the "storage" parameter, set the "mode" parameter to "RO" (other modes are not supported), and provide the file content in base64 encoding in the "bytes" field of the "openParams" parameter.

When creating new PKCS#12 file containers, the values of the "bagCipher", "bagKdf", "macAlgo" and "iterations" parameters can be set in the "createPfx" field of the "openParams" parameter. If the "createPfx" field is not set, the provider will use the default parameter values. If the "createPfx" field is set, all four parameters are mandatory: a missing or unsupported value of any of them results in an error.

An existing PKCS#12 file is opened with the number of iterations it has; a file without the iterations field in MacData has one iteration (RFC 7292, section 4). Everything the provider writes to such a file (a new key, a change of the password) has at least 10000 iterations. The protection of a key that was already in the file changes only with a change of the password.

### Default "createPfx" parameters

| **Parameter** | **Value**                | **Description**       |
| ------------ | --------------------------- | -------------- |
| bagCipher    | `"2.16.840.1.101.3.4.1.42"` | AES256-CBC-PAD |
| bagKdf       | `"1.2.840.113549.2.11"`     | HMAC-SHA-512   |
| macAlgo      | `"2.16.840.1.101.3.4.2.3"`  | SHA-512        |
| iterations   | `10000`                     |                |

### Storage identifier of the PKCS11 provider

| **Value of "storage"**     | **Description**                                                                              |
| -------------------------- | -------------------------------------------------------------------------------------------- |
| "3100011"                  | Serial number. The first storage found with this number is opened, whatever the library      |
| "sisp11://3100011"         | Library name from the provider parameters and the serial number: only this library is searched |
| "sisp11://10.0.0.5:3"      | Library name, IPv4 address of an OLYMP network crypto module and the partition number. Works with a library that has the SPECINFOSYSTEMS interface with the SIS_OpenSession function (sisp11). No list of crypto modules is needed |

By the address of a crypto module, "RW" opens the partition as the crypto officer, "RO" as the crypto user.

If the connection to the crypto module is not established or is lost, the methods return the RET_CM_CONNECTION_ERROR error (0x0424). The library does not reconnect: call CLOSE, OPEN and select the key again with SELECT_KEY.

### Request example to the PKCS11 provider by the address of a crypto module

```
{
  "method": "OPEN",
  "parameters": {
    "provider": "PKCS11",
    "storage": "sisp11://10.0.0.5:3",
    "mode": "RO",
    "password": "password"
  }
}
```

### Structure of the parameters field in a request to the PKCS12 provider

| **Field name** | **Type** | **Description**                         |
| -------------- | ------- | -------------------------------- |
| provider       | String  | Identifier of the PKCS12 provider                   |
| storage        | String  | File name                                        |
| mode           | String  | Storage access mode. Optional                  |
| password       | String  | Password                                            |
| username       | String  | User name. Optional, depends on the<br>provider |
| openParams     | Object  | Additional parameters. Optional                 |

### Structure of the result field in the response

| **Field name** | **Type**  | **Description**                                                              |
| -------------- | -------- | --------------------------------------------------------------------- |
| id             | String   | Storage identifier                                                     |
| description    | String   | Storage description                                                          |
| manufacturer   | String   | Storage manufacturer                                                    |
| model          | String   | Storage model                                                        |
| serial         | String   | Storage serial number                                                    |
| label          | String   | User-defined text description of the storage                         |
| mechanisms     | Object[] | Array of structures describing the mechanisms available<br>for use |
| module         | String   | Name of the PKCS #11 library from the parameters. Only for the PKCS11 provider |
| piv            | Boolean  | true - the storage has PIV slots (see the CREATE_KEY method). Optional |
| certsNotRead   | Number   | Number of certificates on the storage that could not be read.<br>The storage is opened, these certificates are skipped |

On successful file opening, the PKCS12 provider returns empty strings for the "model", "serial" and "label" parameters.

### Request example to the PKCS12 provider for creating a new key file

```
{
  "method": "OPEN",
  "parameters": {
    "provider": "PKCS12",
    "storage": "file.p12",
    "mode": "CREATE",
    "password": "password",
    "openParams": {
      "createPfx": {
        "bagCipher": "2.16.840.1.101.3.4.1.2",
        "bagKdf": "1.2.840.113549.2.9",
        "macAlgo": "2.16.840.1.101.3.4.2.1",
        "iterations": 10000
      }
    }
  }
}
```

### Request example to the PKCS12 provider for working with a key file

```
{
  "method": "OPEN",
  "parameters": {
    "provider": "PKCS12",
    "storage": "file.p12",
    "mode": "RW",
    "password": "password"
  }
}
```

### Request example to the PKCS12 provider for working with keys "in memory"

```
{
  "method": "OPEN",
  "parameters": {
    "provider": "PKCS12",
    "storage": "file://memory",
    "password": "password",
    "mode": "RO",
    "openParams": {
      "bytes": "MIIE4wIBAzCCBIAGCSqG...U+soAgInEA=="
    }
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "OPEN",
  "result": {
    "id": "file.p12",
    "description": "PKCS#12",
    "manufacturer": "SPECINFOSYSTEMS LLC",
    "model": "",
    "serial": "",
    "label": "",
    "mechanisms": [
      {
        "id": "1.2.804.2.1.1.1.1.3.6",
        "name": "DSTU-4145",
        "keyParam": ["1.2.804.2.1.1.1.1.3.1.1.2.5", ... ],
        "signAlgo": ["1.2.804.2.1.1.1.1.3.6.1", ... ]
      },
      {
        "id": "1.2.840.10045.2.1",
        "name": "ECDSA",
        "keyParam": ["1.2.840.10045.3.1.7", ... ],
        "signAlgo": ["1.2.840.10045.4.3.2", ... ]
      },
      { ... }
    ]
  }
}
```

## CLOSE method

Closes the currently open storage. Input parameters: none. Output parameters: none.

### Request example

```
{
  "method": "CLOSE"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "CLOSE",
  "result": {}
}
```

## KEYS method

The method is intended for obtaining the list of keys on the open storage.

### Structure of the parameters field in the request

| **Field name**  | **Type** | **Description**                                                                    |
| --------------- | ------- | --------------------------------------------------------------------------- |
| returnPublicKey | Boolean | Return the public key value.<br>Optional, default false |

### Structure of the result field in the response

| **Field name** | **Type**                | **Description**                   |
| -------------- | ---------------------- | -------------------------- |
| keys           | Object[]<br>KEY_INFO[] | Array of key information |

### Structure KEY_INFO

| **Field name** | **Type**              | **Description**                                                                                                       |
| -------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------- |
| id             | String               | Key identifier. Unique value                                                                        |
| mechanismId    | OID                  | Key algorithm identifier                                                                                  |
| parameterId    | OID<br>or<br>String | Key parameter identifier:<br>OID – EC curve identifier;<br>String – RSA key length in bits (number) |
| signAlgo       | OID[]                | Array of signature algorithm identifiers<br>supported by the key                            |
| label          | String               | Text label of the key                                                                      |
| application    | String               | Text label of the application                                                                 |
| presence       | String               | The confirmation the key needs before each operation:<br>"BUTTON" – the button of the storage has to be held;<br>"BUTTON_EACH" – a new press of the button for every operation;<br>"CONFIRM" – a confirmation is needed, the storage does not tell how.<br>Optional, absent for a key without confirmation |
| pivSlot        | String               | The PIV slot the key is in: "9A", "9C", "9D" or "9E".<br>Optional, present only for a key of a PIV slot |
| publicKey      | Base64               | Public key value. Optional —<br>present if the returnPublicKey parameter is<br>set to true    |
| keyId2         | Hex                  | Key identifier keyId2 (based on Kupyna-256).<br>Optional, present only for DSTU keys             |

### Request example

```
{
  "method": "KEYS"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "KEYS",
  "result": {
    "keys": [
      {
        "id": "112233445566...DDEEFF00",
        "mechanismId": "1.2.804.2.1.1.1.1.3.1.1",
        "parameterId": "1.2.804.2.1.1.1.1.3.1.1.2.6",
        "signAlgo": ["1.2.804.2.1.1.1.1.3.1.1", ... ],
        "label": "DSTU-4145, M257_PB",
        "application": ""
      }, {
        "id": "CAFE8A8E1234...00000001",
        "mechanismId": "1.2.840.10045.2.1",
        "parameterId": "1.2.840.10045.3.1.7",
        "signAlgo": ["1.2.840.10045.4.3.2", ... ],
        "label": "ECDSA, prime256v1",
        "application": ""
      }
    ]
  }
}
```

## SELECT_KEY method

The method is intended for selecting the current key on the open storage by the key identifier on the storage (the id parameter) or by the certificate identifier in the certificate cache (the certId parameter). Exactly one of the two parameters must be specified: either id or certId.

Attention! Only one key can be selected at a time in a session (or in the global library instance), and it is available to all threads that use this session. When another key is selected, it changes for all threads that use this session.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                       |
| -------------- | ------- | -------------------------------------------------------------- |
| id             | Hex     | Key identifier on the storage. Optional                       |
| certId         | Base64  | Certificate identifier in the certificate cache.<br>Optional |

### Structure of the result field in the response

| **Field name** | **Type**              | **Description**                                                                                                       |
| -------------- | -------------------- | -------------------------------------------------------------------------------------------------------------------- |
| id             | String               | Key identifier                                                                                            |
| mechanismId    | OID                  | Key algorithm identifier                                                                                  |
| parameterId    | OID<br>or<br>String | Key parameter identifier:<br>OID – EC curve identifier;<br>String – RSA key length in bits (number) |
| signAlgo       | OID[]                | Array of signature algorithm identifiers<br>supported by the key                            |
| label          | String               | Text label of the key                                                                      |
| application    | String               | Text label of the application                                                                 |
| presence       | String               | The confirmation the key needs before each operation:<br>"BUTTON" – the button of the storage has to be held;<br>"BUTTON_EACH" – a new press of the button for every operation;<br>"CONFIRM" – a confirmation is needed, the storage does not tell how.<br>Optional, absent for a key without confirmation |
| pivSlot        | String               | The PIV slot the key is in: "9A", "9C", "9D" or "9E".<br>Optional, present only for a key of a PIV slot |
| keyId2         | Hex                  | Key identifier keyId2 (based on Kupyna-256).<br>Optional, present only for DSTU keys              |
| certId         | Base64               | Certificate identifier in the certificate cache.<br>Optional                                                 |
| certificate    | Base64               | Key certificate (per the x.509 standard) in<br>base64 format. Optional                       |

### Request example

```
{
  "method": "SELECT_KEY",
  "parameters": {
    "id": "112233445566...DDEEFF00"
  }
}
```

### Response example when there is no matching certificate in the certificate cache

```
{
  "errorCode": 0,
  "method": "SELECT_KEY",
  "result": {
    "id": "112233445566...DDEEFF00",
    "mechanismId": "1.2.804.2.1.1.1.1.3.1.1",
    "parameterId": "1.2.804.2.1.1.1.1.3.1.1.2.6",
    "signAlgo": ["1.2.804.2.1.1.1.1.3.1.1", ... ],
    "label": "DSTU-4145, M257_PB",
    "application": ""
  }
}
```

### Response example when there is a matching certificate in the certificate cache

```
{
  "errorCode": 0,
  "method": "SELECT_KEY",
  "result": {
    "id": "112233445566...DDEEFF00",
    "mechanismId": "1.2.804.2.1.1.1.1.3.1.1",
    "parameterId": "1.2.804.2.1.1.1.1.3.1.1.2.6",
    "signAlgo": ["1.2.804.2.1.1.1.1.3.1.1", ... ],
    "label": "DSTU-4145, M257_PB",
    "application": "",
    "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY=",
    "certificate": "MIIErjCCBFagAwIBAgIUFXe...NcYCFp23iPeya2s="
  }
}
```

## KEY_STATE method

The method returns what the selected key needs right now to perform an operation. A key that is confirmed by the button of the storage (the "presence" field in the responses of the KEYS and SELECT_KEY methods) performs an operation only while the button is pressed; if the button is not pressed, an operation with the key ends with an error. An application calls the method before an operation with such a key and while it waits for the user: the "ready" field shows that the key will perform the operation.

The storage reports the state of the button only after authentication (the storage is opened with the password). For a key that needs no confirmation, and for a storage that has no such state, the method returns "presence": "NONE" and "ready": true.

Input parameters: none.

### Structure of the result field in the response

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| presence       | String   | "NONE", "BUTTON", "BUTTON_EACH" or "CONFIRM" – as in the SELECT_KEY method |
| buttonPressed  | Boolean  | The button of the storage is pressed. Optional, present for "BUTTON" and "BUTTON_EACH" |
| ready          | Boolean  | The key will perform the operation now: for "BUTTON" – the button is pressed; for "BUTTON_EACH" – the button is pressed and this press is not yet used by an operation |

### Request example

```
{
  "method": "KEY_STATE"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "KEY_STATE",
  "result": {
    "presence": "BUTTON_EACH",
    "buttonPressed": true,
    "ready": true
  }
}
```

## CREATE_KEY method

The method is intended for creating a new key on the open storage. The parameters with which a key can be created are determined when the storage is opened. If the method completes successfully, the new key becomes the currently selected key on the storage.

The PKCS12 provider checks the generated key pair before it is written (FIPS 140-3 IG 10.3.A): a signature key signs, and the signature is verified with the public key; an X25519 or X448 key agrees on a shared secret with another pair from both sides; an ML-KEM or DSTU 8961 key decapsulates the secret encapsulated with its public key; for an SLH-DSA key PK.seed of the private and the public keys is compared. If the check fails, the error RET_CM_INVALID_KEY (0x041D) is returned and the key is not written to the storage.

### Structure of the parameters field in the request

| **Field name** | **Type**              | **Description**                                                                                                                       |
| -------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| mechanismId    | OID                  | Key algorithm identifier                                                                                                  |
| parameterId    | OID<br>or<br>String | Key parameter identifier:<br>OID – EC curve identifier;<br>String – RSA key length in bits (number)<br>Optional |
| label          | String               | Text label of the key. Optional                                                                                        |
| application    | String               | Text label of the application. Optional                                                                                   |
| pivSlot        | String               | The PIV slot to create the key in: "9A", "9C", "9D" or "9E".<br>Optional, for the PKCS11 provider |

### Keys of PIV slots

A token with PIV slots (NIST SP 800-73) returns "piv": true in the response of the OPEN method.

| **Slot** | **Purpose**                             | **Key**                                   |
| -------- | --------------------------------------- | ----------------------------------------- |
| "9A"     | Authentication of the holder            | signs                                     |
| "9C"     | Signature                               | signs                                     |
| "9D"     | Key agreement and decryption            | decrypts, does not sign (signAlgo is empty) |
| "9E"     | Authentication of the card              | signs                                     |

A slot takes ECDSA keys P-256 and P-384 and RSA keys 2048 and 3072. The label parameter and the keyAgreement flag are not used for it: the slot sets the label and the purpose of the key.

A key is created only in an empty slot, otherwise the RET_CM_TOKEN_NO_FREE_SPACE error (0x042C) is returned. The DELETE_KEY method frees the slot: it deletes the key together with its certificate.

The ADD_CERT method ("storage": true) writes the certificate of a key of a slot to this slot, without additional parameters. A slot holds one certificate: the new one replaces the previous one. If the token does not take the new certificate (for example, it is longer than 2031 bytes), the previous one stays.

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                        |
| -------------- | ------- | ------------------------------- |
| id             | Hex     | Key identifier. Unique |

### Request example

```
{
  "method": "CREATE_KEY",
  "parameters": {
    "mechanismId": "1.2.804.2.1.1.1.1.3.1.1",
    "parameterId": "1.2.804.2.1.1.1.1.3.1.1.2.6",
    "label": "new DSTU4145-key, M257_PB"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "CREATE_KEY",
  "result": {
    "id": "112233445566...DDEEFF00"
  }
}
```

## Method EXPORT_KEY

The method returns the selected key as PKCS#8. Only storages that give their keys out support it – the file ones (the PKCS12 provider); for a hardware storage the method returns the error NOT_SUPPORTED.

The method is meant for moving a key to another storage together with the method IMPORT_KEY. A session has one opened storage, so the application exports the key, closes the storage, opens the other one and imports the key.

Without the parameter password the key is returned not encrypted (PrivateKeyInfo) – for a transfer inside one application: all that time the private key is in the memory of the application in the clear, and the application is responsible for protecting it and destroying it after the import. With the parameter password the key is returned encrypted (EncryptedPrivateKeyInfo, PBES2 with PBKDF2).

The main key encryption algorithms are the key wrap modes (KW): they check the integrity of the key and need no initialization vector. By default a key of a national algorithm is wrapped with DSTU 7624 KW with a 256-bit key and PBKDF2 on DSTU 7564, another key – with AES-256 KWP and PBKDF2 on HMAC-SHA-256. DSTU 9311:2024 (GOST 28147) and 3DES are not used for export (the error UNSUPPORTED_ALG): keys encrypted with them are only imported.

### Structure of the field parameters in the request

| **Field** | **Type** | **Description** |
| --------- | -------- | --------------- |
| password       | String  | The password the key is encrypted with. Optional: without it the key is not encrypted |
| cipher         | OID     | The key encryption algorithm. Optional. DSTU 7624 KW: "1.2.804.2.1.1.1.1.1.3.10.1" (128), "…10.2" (256), "…10.3" (512); AES KWP: "2.16.840.1.101.3.4.1.8" (128), "…1.28" (192), "…1.48" (256); AES KW (the length of the key in PKCS#8 has to be a multiple of 8 bytes): "…1.5", "…1.25", "…1.45"; for other software – DSTU 7624 CBC "1.2.804.2.1.1.1.1.1.3.5.2" and AES-CBC "…1.2", "…1.22", "…1.42" |
| kdf            | OID     | The function of PBKDF2. Optional: DSTU 7564 "1.2.804.2.1.1.1.1.2.2.4" (256), "…2.5" (384), "…2.6" (512); HMAC-SHA-256/384/512 "1.2.840.113549.2.9", "…2.10", "…2.11"; HMAC-SHA3-256/384/512 |
| iterations     | Integer | The number of PBKDF2 iterations. Optional, 10000 by default, at least 1000 |

### Structure of the field result in the response

| **Field** | **Type** | **Description** |
| --------- | -------- | --------------- |
| bytes          | Base64  | The private key: PKCS#8 PrivateKeyInfo or, when password is given, EncryptedPrivateKeyInfo |
| cipher         | OID     | The key encryption algorithm used. Present when password is given |
| kdf            | OID     | The PBKDF2 function used. Present when password is given |
| iterations     | Integer | The number of iterations. Present when password is given |

## Method IMPORT_KEY

The method writes a PKCS#8 key into the opened storage – one given by the method EXPORT_KEY or made by other software. The imported key becomes the selected one. The PKCS12 provider imports keys of every algorithm it works with (DSTU 4145, ECDSA, SM2, RSA, EdDSA, ML-DSA, SLH-DSA, DSTU 9212, X25519, X448, ML-KEM, DSTU 8961). The PKCS11 provider imports DSTU 4145, ECDSA and RSA keys. The storage has to be opened for writing.

An encrypted key (EncryptedPrivateKeyInfo) is imported with the parameter password. Every algorithm the library reads is decrypted, the obsolete ones too (DSTU 9311:2024 (GOST 28147), 3DES). A wrong password or a changed key gives an error (INVALID_MAC for the key wrap modes).

### Structure of the field parameters in the request

| **Field** | **Type** | **Description** |
| --------- | -------- | --------------- |
| bytes          | Base64  | The private key: PKCS#8 PrivateKeyInfo or EncryptedPrivateKeyInfo |
| password       | String  | The password of an encrypted key. Optional: without it the key has to be not encrypted |
| label          | String  | The label of the key. Optional |
| flags          | Object  | The flags of the key, as in the method CREATE_KEY (keyAgreement). Optional |

### Structure of the result field in the response

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| id             | Hex      | Identifier of the imported key in the storage |

## DELETE_KEY method

The method is intended for destroying a key on the open storage. Output parameters: none.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                        |
| -------------- | ------- | ------------------------------- |
| id             | Hex     | Key identifier. Unique |

### Request example
```
{
  "method": "DELETE_KEY",
  "parameters": {
    "id": "112233445566...DDEEFF00"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "DELETE_KEY",
  "result": {}
}
```

## GET_CSR method

The method is intended for obtaining a certificate request (CSR) for the currently selected key. If the signature algorithm is not specified, the first signature algorithm from the key's signAlgo list is used. A key that does not sign (X25519, X448, ML-KEM, DSTU 8961) makes no request: the error UNSUPPORTED_ALG is returned; the public key for the CA is given by the method KEYS (returnPublicKey).

If the CM provider implements a certificate request generation function, that function will be used; otherwise, the certificate request will be generated by the method's internal code.

### Structure of the parameters field in the request

| **Field name**       | **Type** | **Description**                                                                                                                            |
| -------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| signAlgo             | String  | Signature algorithm. Optional                                                                                                      |
| signAlgoParams       | Base64  | Signature algorithm parameters (DER encoding).<br>Optional. For RSASSA-PSS ("1.2.840.113549.1.1.10") -<br>RSASSA-PSS-params (RFC 4055, 3.1): a hash, MGF1 with it and<br>a salt of the length of the hash, for other ones the error<br>INVALID_PARAMETER is returned; without the parameter -<br>SHA-256 and a salt of 32 bytes                                                                        |
| subject              | Base64  | Key owner description (DER encoding of the Name<br>structure). Optional                                                                 |
| attributes           | Base64  | Extensions requested for the certificate (DER encoding of the structure Extensions). Optional                                     |
| ignoreProviderGetCsr | Boolean | Ignore the GetCsr function in the CM provider,<br>use the method's internal code to generate the<br>certificate request. Optional |

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                                                 |
| -------------- | ------- | -------------------------------------------------------- |
| bytes          | Base64  | Certificate request<br>(per the x.509 standard) |

### Request example
```
{
  "method": "GET_CSR",
  "parameters": {
    "signAlgo": "1.2.804.2.1.1.1.1.3.1.1"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "GET_CSR",
  "result": {
    "bytes": "MIIBJTCBzgIBADAAMIGIMGA...xV235n6GixwS"
  }
}
```

## BUILD_CSR_2PASS method

The method is intended for two-pass generation of a certificate request according to PKCS#10 (CSR):

1. on the first pass, the data to be signed is generated;

2. on the second pass - the certificate request.

The input and output parameters for the first pass are named step1, for the second - step2. The step1 and step2 parameters are optional, but at least one of them must be specified in the request.

### Structure of the parameters field in the request

| **Field name** | **Type**                   | **Description**                        |
| -------------- | -------------------------- | -------------------------------------- |
| step1          | Object<br>STEP1_CSR_PARAMS | Data for the first pass. Optional      |
| step2          | Object<br>STEP2_CSR_PARAMS | Data for the second pass. Optional     |

### Structure STEP1_CSR_PARAMS

| **Field name**       | **Type**                         | **Description**                                 |
| -------------------- | -------------------------------- | ----------------------------------------------- |
| subject              | Base64                           | Description of the key owner. Optional          |
| subjectPublicKeyInfo | Object<br>SUBJECT_PUBLICKEY_INFO | Public key parameters                           |
| extensionRequest     | Object<br>EXTNREQUEST_INFO       | Request extension parameters. Optional          |
| digestAlgo           | OID                              | Digest algorithm identifier. Optional           |

### Structure STEP2_CSR_PARAMS

| **Field name** | **Type** | **Description**                                                          |
| -------------- | ------- | ------------------------------------------------------------------------ |
| bytes          | Base64  | The data that was signed (corresponds to the<br>CertificationRequestInfo structure) |
| signAlgo       | OID     | Signature algorithm identifier                                           |
| signAlgoParams | Base64  | Signature algorithm parameters. Optional; mandatory<br>for RSASSA-PSS (RFC 4055, 3.1): without it the error<br>INVALID_PARAMETER is returned                                 |
| signBytes      | Base64  | Signature value                                                          |

### Structure of the result field in the response

| **Field name** | **Type**                   | **Description**                         |
| -------------- | -------------------------- | --------------------------------------- |
| step1          | Object<br>STEP1_CSR_RESULT | Result of the first pass. Optional      |
| step2          | Object<br>STEP2_CSR_RESULT | Result of the second pass. Optional     |

### Structure STEP1_CSR_RESULT

| **Field name** | **Type** | **Description**                                                         |
| -------------- | ------- | ----------------------------------------------------------------------- |
| bytes          | Base64  | Generated data corresponding to the<br>CertificationRequestInfo structure |
| digestBytes    | Base64  | Digest value of the bytes field. Optional                               |

### Structure STEP2_CSR_RESULT

| **Field name** | **Type** | **Description**                        |
| -------------- | ------- | -------------------------------------- |
| bytes          | Base64  | Generated data (certificate request)   |

### Request example (first pass)

```
{
  "method": "BUILD_CSR_2PASS",
  "parameters": {
    "step1": {
      "subjectPublicKeyInfo": {
        "algorithm": "1.2.840.10045.2.1",
        "parameters": "BggqhkjOPQMBBw==",
        "publicKey": "BAhBtGOvW1zu...u3mwMTP8Sww="
      },
      "extensionRequest": {
        "subjectKeyIdentifier": "7680377DDCD6...B896100E0081"
      },
      "digestAlgo": "2.16.840.1.101.3.4.2.1"
    }
  }
}
```

### Response example (first pass)

```
{
  "errorCode": 0,
  "method": "BUILD_CSR_2PASS",
  "result": {
    "step1": {
      "bytes": "MIGSAgEAMAAw...mtq4lhAOAIE=",
      "digestBytes": "2i/pfJXv9CTz7an9S4RB2z+ioI+W2uu90GL0sv7PN4E="
    }
  }
}
```

### Request example (second pass)

```
{
  "method": "BUILD_CSR_2PASS",
  "parameters": {
    "step2": {
      "bytes": "MIGSAgEAMAAw...mtq4lhAOAIE=",
      "signAlgo": "1.2.840.10045.4.3.2",
      "signBytes": "MEUCIBqTf+1q...hEzMe/fPosI="
    }
  }
}
```

### Response example (second pass)

```
{
  "errorCode": 0,
  "method": "BUILD_CSR_2PASS",
  "result": {
    "step2": {
      "bytes": "MIHrMIGSAgEA...TMx798+iwg=="
    }
  }
}
```

## VERIFY_CSR method

The method is intended for validating the signature and obtaining information from a certificate request generated according to the PKCS#10 format. An RSASSA-PSS signature is verified by the parameters of the signature algorithm of the request (RFC 4055, 3.1).

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**     |
| -------------- | ------- | ------------------- |
| bytes          | Base64  | Certificate request |

### Structure of the result field in the response

| **Field name**       | **Type**                         | **Description**                                                                                            |
| -------------------- | -------------------------------- | --------------------------------------------------------------------------------------------------------- |
| signatureInfo        | Object<br>SIGNATURE_INFO         | Electronic signature of the certificate                                                                   |
| version              | Integer                          | Certificate request version                                                                                |
| subject              | Object                           | Description of the key owner. Optional                                                                     |
| subjectPublicKeyInfo | Object<br>SUBJECT_PUBLICKEY_INFO | Public key parameters                                                                                      |
| keyId                | Hex                              | Key identifier, calculated on the public key<br>value with the corresponding digest<br>algorithm           |
| keyId2               | Hex                              | Key identifier keyId2 (based on Kupyna-256).<br>Optional, present only for DSTU keys                       |
| attributes           | Object[]<br>ATTRIBUTE_PARAMS[]   | Array of attributes stored in the attributes field.<br>Optional                                            |
| extensionRequest     | Object<br>EXTNREQUEST_INFO       | Certificate request extensions. Optional                                                                   |
| statusSignature      | String                           | Electronic signature status:<br>"VALID", "INVALID", "FAILED"                                               |

### Structure SIGNATURE_INFO

| **Field name** | **Type** | **Description**                           |
| -------------- | ------- | ----------------------------------------- |
| algorithm      | OID     | Signature algorithm identifier            |
| parameters     | Base64  | Signature algorithm parameters. Optional  |
| signature      | Base64  | Signature value                           |

### Structure EXTNREQUEST_INFO

| **Field name**       | **Type**                      | **Description**                        |
| -------------------- | ----------------------------- | -------------------------------------- |
| extensions           | Object[],<br>EXTENSION_INFO[] | Array of extensions                    |
| subjectKeyIdentifier | Hex                           | Key identifier. Optional               |
| extendedKeyUsage     | OID[]                         | Array of identifiers. Optional         |
| pkaBytes             | Base64                        | Private key attestation. Optional      |

### Request example

```
{
  "method": "VERIFY_CSR",
  "parameters": {
    "bytes": "MIIBXDCCAQEC...63/lpcHviw=="
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "VERIFY_CSR",
  "result": {
    "signatureInfo": {
      "algorithm": "1.2.840.10045.4.3.2",
      "signature": "MEYCIQDDNLPc...MFjrf+Wlwe+L"
    },
    "version": 0,
    "subject": { "CN": "Приклад запиту" },
    "subjectPublicKeyInfo": {
      "algorithm": "1.2.840.10045.2.1",
      "parameters": "BggqhkjOPQMBBw==",
      "publicKey": "BIa8LPLIfFJt...Qjd0gjvYJXw=",
      "bytes": "MFkwEwYHKoZI...N3SCO9glfA=="
    },
    "keyId": "643F80BA40B03FB45F0F6249D4AFA79E2EF63143",
    "attributes": [
      {
        "type": "1.2.840.113549.1.9.14",
        "bytes": "MGgwHQYDVR0O...BgQAjkYBBA=="
      }
    ],
    "extensionRequest": {
      "extensions": [
        { "extnId": "2.5.29.14", "extnValue": "BBRkP4C6QLA/tF8PYknUr6eeLvYxQw==" },
        { "extnId": "2.5.29.37", "critical": true, "extnValue": "MAoGCCsGAQUFBwMI" },
        ...
      ],
      "subjectKeyIdentifier": "643F80BA40B0...A79E2EF63143",
      "extendedKeyUsage": ["1.3.6.1.5.5.7.3.8"]
    },
    "statusSignature": "VALID"
  }
}
```

## CHANGE_PASSWORD method

The method is intended for changing the access password of an opened storage. Output parameters: none.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description** |
| -------------- | ------- | ------------ |
| newPassword    | String  | New password |

### Request example
```
{
  "method": "CHANGE_PASSWORD",
  "parameters": {
    "newPassword": "newpass"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "CHANGE_PASSWORD",
  "result": {}
}
```

## INIT_KEY_USAGE method

The method is intended for initializing key usage. The request and result parameters depend on the storage. Most storages do not require calling this method.

### Request example

```
{
  "method": "INIT_KEY_USAGE",
  "parameters": {
    ...
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "INIT_KEY_USAGE",
  "result": {}
}
```

## SIGN method

The method is intended for signing data.

In the offline state, the library can create a signature in the formats CMS, CAdES-BES and XAdES-B-B - verification of the owner's certificate status will be performed using CRLs, without using OCSP.

The data of a RAW signature is read by the key where it is, without a copy: by the pointer "ptr" or from the file "file", which is mapped into memory for reading while it is signed. This data must not be changed until the method ends. On Windows the file is closed to writing by other programs for this time, and a file already open for writing gives the error FILE_OPEN_ERROR; on the other operating systems a change of the file goes into the data that is signed, and cutting the file short crashes the process (SIGBUS).

A key of the PKCS11 provider with the algorithm EdDSA, ML-DSA, SLH-DSA or DSTU 9212 signs the data itself, which the PKCS #11 library is given whole: for Ed25519 and Ed448 it has to be no longer than the device takes (2042 bytes for DIAMOND). A ready message representative ("isDigest") for ML-DSA and DSTU 9212 is signed by a token whose PKCS #11 library has the interface of SPECINFOSYSTEMS with the function SIS_SignMulti (sisp11); with another library the error UNSUPPORTED_ALG is returned. EdDSA and SLH-DSA have no ready representative.

An SLH-DSA key (FIPS 205) of the PKCS12 provider, and of the PKCS11 provider if the device has the mechanism CKM_SLH_DSA (PKCS #11 3.2), signs the data itself (the pure mode, an empty context) and, as EdDSA, has no ready message representative: the method DIGEST with such a "signAlgo" returns an error, and the method VERIFY for the format RAW takes the data from the field "content" only. The identifier of the key, which is the identifier of the signature algorithm as well, names the parameter set (RFC 9909): "2.16.840.1.101.3.4.3.20" – "…3.25" for SLH-DSA-SHA2-128s, 128f, 192s, 192f, 256s, 256f and "…3.26" – "…3.31" for SLH-DSA-SHAKE in the same order. The sets "s" give a shorter signature (7856, 16224 and 29792 bytes), the sets "f" a longer one (17088, 35664 and 49856 bytes), but they sign tens of times faster. In CMS and CAdES the content, when "digestAlgo" is not given, is hashed with the hash function of the parameter set (RFC 9814): SHA-256 for SHA2-128, SHA-512 for SHA2-192 and SHA2-256, SHAKE128 for SHAKE-128, SHAKE256 for SHAKE-192 and SHAKE-256; a hash shorter than 32, 48 and 64 bytes for the sets 128, 192 and 256 respectively is refused (the error INVALID_PARAMETER).

When the content of a CMS or CAdES signature is hashed with SHAKE (Ed448; SLH-DSA-SHAKE without "digestAlgo"), the digestAlgorithm field is id-shake256-len with the parameter 512 for Ed448 (RFC 8419, 3.1) and id-shake128 or id-shake256 without parameters for SLH-DSA (RFC 9814, section 4). Everything else that is hashed for such a signature – the certificate in the signingCertificateV2 attribute, the signature policy, the imprints of the content, signature and archive time-stamps, the index of the archive time-stamp (ats-hash-index-v3), the references of CAdES-C – has the hash function SHA3-256 instead of SHAKE128 and SHA3-512 instead of SHAKE256. With the other hash functions the algorithm there is the one of digestAlgorithm. The imprint of a content time-stamp and of an archive time-stamp is a hash of the content itself, so with SHAKE they need the content: if the data is given by its hash ("isDigest"), the error CONTENT_NOT_PRESENT is returned. EU DSS 6.5.2 reads an Ed448 signature with id-shake256-len; OpenSSL 3.6 and 4.1 do not verify such a CMS signature (unknown digest algorithm).

To the signed attributes of an ML-DSA or SLH-DSA signature (CMS and CAdES) the library adds the CMSAlgorithmProtection attribute (RFC 6211, section 2) with the digestAlgorithm and signatureAlgorithm fields of this signature (RFC 9882, section 4; RFC 9814, section 5). It does not add it to the signatures of other algorithms; an application may give it in "signedAttributes" ("type" – "1.2.840.113549.1.9.52").

Additional signature parameters can be specified in the options (the "options" field).

A signature is created only with a certificate whose status is "GOOD": if the key owner's certificate (or a CA certificate of its chain, or the time-stamp certificate) is revoked, the error CERT_STATUS_REVOKED is returned; if its status is undetermined (the OCSP response "UNKNOWN") - CERT_STATUS_UNKNOWN. The same applies to the certificate of an OCSP responder whose status has to be checked (no id-pkix-ocsp-nocheck, and no trusted list names the certificate as an OCSP service): if it is not "GOOD", the error OCSP_RESPONSE_VERIFY_FAILED is returned.

The answer of a time-stamping service is accepted if its token has one signature - that of the service (RFC 3161, 2.4.2), else the error INVALID_STRUCT is returned; if the token names the certificate of the service (RFC 3161, 2.2), else - TSP_RESPONSE_INVALID; and if the message imprint, the nonce and the policy (the tsp.policyId parameter of the INIT method) in it are those of the request, else - TSP_RESPONSE_NOT_EQUAL_REQUEST. The SignedData of the token goes into the signature with the octets the service gave, also when its elements have the indefinite length (BER). When the library adds an unsigned attribute to the token (the index of an archive time-stamp, the validation data in CAdES-XL and CAdES-A), the elements around that attribute are written with the definite length.

When the "ignoreCertStatus" parameter is set to true, the status of the key owner's certificate (and of the time-stamp certificate) will not be checked during signing. This option is available only for the CMS, CAdES-BES and CAdES-T signature formats; for other CAdES signature formats it will be ignored. For the CMS format the status is checked if the certificate is added to the signature ("includeCert"). For the RAW format the status of the certificate is not checked.

The certificate of the signer must have digitalSignature or nonRepudiation (contentCommitment) in the keyUsage extension, otherwise the error INVALID_KEY_USAGE is returned. The same error is given by the certificate of a time-stamping service that has no extended key usage id-kp-timeStamping, or has the keyUsage extension with neither of these two values (RFC 5280, 4.2.1.12), when its status is checked.

A certificate with the extended key usage id-kp-timeStamping or id-kp-OCSPSigning does not sign documents (RFC 5280, 4.2.1.12): the error INVALID_KEY_USAGE is returned. A certificate with id-kp-timeStamping signs only a content of the type TSTInfo ("type" – "1.2.840.113549.1.9.16.1.4"; RFC 3161, 2.3). A certificate with one of these two key purposes does not sign a document whatever other values its extended key usage has. Other values of the extended key usage, and a certificate without this extension, do not restrict the signer. The rule is applied to a signature that is made with the certificate (CAdES, XAdES, CMS with "includeCert"), and to CMS without "includeCert" if the certificate of the selected key is in the certificate cache. The same in the second pass of the BUILD_CMS_2PASS method: for CMS with "keyId" and without "certId" - if the certificate of that key is in the certificate cache.

The signingCertificateV2 attribute of a CAdES signature holds the hash of the signer certificate and the issuerSerial field – the name of the issuer and the serial number of the certificate.

The type of the signed data (ETSI EN 319 122-1 V1.3.1, 5.2.4.2 and 6.3, requirement t) is named by an application with the mime-type attribute, which it gives in "signedAttributes": "type" – "0.4.0.1733.2.1", "bytes" – the DER encoding of a UTF8String with the MIME type, for example "DA9hcHBsaWNhdGlvbi9wZGY=" for "application/pdf". The library itself does not add this attribute.

When the "checkTrustedRoot" parameter is set to true, the status check of the key owner's certificate (and of the time-stamp certificate) requires the certificate chain to end in a trusted root certificate, otherwise the error CERT_NOT_TRUSTED is returned. Default false: whether to trust is decided by the one who verifies the signature. If the status is not checked ("ignoreCertStatus"), the parameter has no effect.

The "revocationFreshness" parameter (seconds, an integer from 0 to 86400) sets the freshness of the data on the status of the certificates the signature is made with: of the key owner's certificate and its chain, of the certificates of the time-stamping services and their chains, and of the certificates of the OCSP responders that signed the responses used (without the id-pkix-ocsp-nocheck extension and not named as a service of a trusted list). The number has the meaning of the "revocationFreshness" field of the validation policy of the VERIFY method (the VALIDATION_POLICY structure), and the data is judged by the same rule as when a signature is verified. The time the freshness is counted for is the time (genTime) of the signature time-stamp obtained in this call: the number sets how much older than the time-stamp the status data may be. Before signing the status of the certificate of the key owner is determined as without the parameter - by the data of the cache or from the network; the parameter concerns only the data the signature is left with after the time-stamp. A signature that gets no signature time-stamp ("CMS", "CAdES-BES") has no reference time: the parameter is accepted and changes nothing. To sign many documents in a row a value above zero is set: then an OCSP response of the cache issued within that time before the time-stamp is not requested again; with the value 0 the status is requested after every time-stamp. The greatest value is 24 hours: that is the greatest freshness of revocation data ETSI TS 119 172-4 sets (REQ-4.2-03 c) ii)).

The parameter is needed when the status data must be fresh already in this signature. If the signature is augmented later by the AUGMENT_CMS or AUGMENT_XADES method, the freshness is evaluated there, and the parameter may be omitted in the SIGN method. A value less than the interval at which a provider issues its CRLs stops the signing when the status of a certificate of the chain or of a time-stamping service is given by a CRL only: a CRL issued later does not exist yet (the error CERT_STATUS_UNKNOWN is returned). A validation policy (the "validationPolicy" parameter of the INIT method and the "options.validationPolicy" field of the VERIFY method, "UkraineDefault" and "EtsiStrict" among them) is a policy of signature validation: the SIGN method does not use it, and the freshness at signing is set by this parameter only.

A value above zero: an OCSP response and a CRL are fresh if they are issued (thisUpdate) later than this number of seconds before that time - also the ones that have the next update time: a number that is given is a requirement to all the data, and the next update time determines the freshness only when none is given (ETSI EN 319 102-1, 5.2.5.4, step 1 and NOTE 1). After the signature time-stamp is obtained the data the status of the certificates is already determined by is judged by this rule. Fresh data is used: it is not requested again and causes no error, also when a server does not respond. Data that does not meet the freshness is obtained from the network again, once (an OCSP response is requested, a CRL is downloaded); if the data obtained is not fresh either, the error CERT_STATUS_UNKNOWN is returned. A CRL is issued on a schedule: if the status of a certificate of the chain is given by a CRL issued earlier than the number allows, there is no signature until the CA issues a new one. For an OCSP response without the next update time the "ocsp" parameters of the INIT method apply as well: one older than "cacheTime" is not kept in the cache, so the validation before the augmentation (CAdES-B-LT, CAdES-B-LTA, XAdES-B-LT, XAdES-B-LTA) requests it once more, and one older than "maxFreshness" is not accepted from a server whatever the value of "revocationFreshness" (the error OCSP_RESPONSE_INVALID).

The value 0: after the signature time-stamp is obtained the library obtains the status of every certificate from the network: an OCSP response is requested again, a CRL is downloaded again unless a CRL issued not earlier than that time is among the known ones. Data issued (thisUpdate) earlier than the time of the time-stamp does not meet the freshness. thisUpdate has whole seconds, so if the time of the time-stamp has a fraction of a second, the library first waits for the beginning of the next second (less than one second) and counts the freshness for that beginning; a time of the time-stamp without a fraction of a second is not waited for, and a response issued in the same second meets the freshness. The clocks of a time-stamping service and of an OCSP responder may differ: the time of a qualified time-stamp is synchronised with Coordinated Universal Time (UTC) to within a second (the Law of Ukraine No. 2155-VIII, article 26, part two), and so is the time a provider uses when it provides its services (the Requirements approved by the resolution of the Cabinet of Ministers of Ukraine No. 764 of 28.06.2024, point 45), so two services differ by up to two seconds. Therefore an OCSP response issued earlier than the time of the time-stamp by no more than two seconds is requested again a second later, twice at most. If the response is still issued earlier than the time-stamp after that, or the data is older than it by more than two seconds, the error CERT_STATUS_UNKNOWN is returned. The value 0 needs status data issued in real time for every certificate of the chain: an OCSP responder working by CRLs returns thisUpdate of that CRL, and a CRL published before the time-stamp cannot be issued after it - then the answer is the error CERT_STATUS_UNKNOWN.

The certificate of an OCSP responder that a trusted list names as an OCSP service provided at the time of signing is not checked for revocation - with this parameter and without it, as in the VERIFY method (see "Trusted lists and the speed of validation"). With this parameter the status of the certificate of another OCSP responder without the id-pkix-ocsp-nocheck extension is determined as the VERIFY method determines it: by OCSP if the certificate names the address of a responder, otherwise by CRL. An OCSP response about it is judged by the same rule as the data about the other certificates. For a CRL it is enough to be in force at the time the freshness is counted for (its next update time is not reached), whatever the value of the parameter, 0 as well: a CRL of the cache that is in force is not downloaded again, and a CRL whose next update time has passed is not used (the error CRL_EXPIRED).

The data the status is determined by after the time-stamp goes to the signature (CAdES-C, CAdES-XL, CAdES-A, CAdES-B-LT, CAdES-B-LTA). For the formats CAdES-B-LT and CAdES-B-LTA the signature is then validated as in the AUGMENT_CMS method, and all the data of that validation that goes to the signature has to meet the freshness, otherwise the error CERT_STATUS_UNKNOWN is returned. For the format CAdES-T, which holds no validation data, the same check of the status decides whether the signature is returned. The formats CAdES-XL and CAdES-A require the status data of the certificate of the key owner and of the CA certificates of its chain (RFC 5126, 6.2.2 and 6.3.4) and do not require the data of a time-stamping service, whereas CAdES-B-LT and CAdES-B-LTA require the latter as well (ETSI EN 319 122-1, 6.3, requirement o). Therefore for CAdES-XL and CAdES-A data on the status of the certificate of a time-stamping service that does not meet the freshness after the time-stamp, or is not obtained again, for any reason but a revocation (also when the OCSP response is "UNKNOWN"), is not an error: the status of the service is already determined as "GOOD" right after the time-stamp is obtained, and the errors of that first check (CERT_STATUS_REVOKED, CERT_STATUS_UNKNOWN) remain; as without the parameter when the status of a service named by a trusted list is not obtained, the signature is made, the status data of that service is not embedded, and the "warnings" field has the remark "THE REVOCATION STATUS OF THE TSA CERTIFICATE IS NOT EMBEDDED"; when such a signature is verified, the status of the service is told by the trusted list or is obtained by the one who verifies. A certificate of the service that is revoked is the error CERT_STATUS_REVOKED in every format. For CAdES-T, CAdES-B-LT and CAdES-B-LTA such data is the error CERT_STATUS_UNKNOWN. The status of a time-stamping service named by a trusted list (the service "TSA/QTST") is told by the list; the parameter concerns only the OCSP response about its certificate that goes to CAdES-XL and CAdES-A. CAdES-XL and CAdES-A have the same remark without the parameter as well, when the status of the certificate of a time-stamping service is determined by a CRL only: the attributes of these formats hold OCSP responses, and the CRL is not embedded.

The errors: a certificate turns out to be revoked - CERT_STATUS_REVOKED; the data does not meet the freshness - CERT_STATUS_UNKNOWN; the data is not obtained - the error of the request (CONNECTION_ERROR if an OCSP responder does not respond, CRL_NOT_DOWNLOADED if a CRL is not downloaded). In the offline mode the formats with a signature time-stamp give the error OFFLINE_MODE, as without the parameter. The response has no signature then. The parameter is not accepted together with "ignoreCertStatus" set to true (for the formats that option is available for) and for a signature made without the certificate (the RAW format, CMS without "includeCert"): the error INVALID_PARAMETER is returned, as for a value that is not an integer from 0 to 86400. Without the parameter the freshness is not checked: the status of the key owner's certificate is determined before the signature only.

Signature formats are described in Appendix B. In the formats "CAdES-B-LT" and "CAdES-B-LTA" (ETSI EN 319 122-1) the signature is made as CAdES-T with the signingTime attribute, then it is validated and augmented with the validation data (and the archive time-stamp) by the code of the AUGMENT_CMS method; the revocation data obtained when signing is used. If the validation does not give "TOTAL-VALID", the error NOT_ALLOWED is returned. For compatibility the SIGN and BUILD_CMS_2PASS methods accept the names "CAdES-LT" and "CAdES-LTA" as synonyms of "CAdES-XL" and "CAdES-A" respectively. These are not the B-LT and B-LTA levels of the baseline signatures of ETSI EN 319 122-1: those keep the validation data in SignedData and have no reference and value attributes.

### XAdES formats

The formats "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT" and "XAdES-B-LTA" (the baseline signature levels of ETSI EN 319 132-1) give an XML document with a signature. It is returned in the "bytes" field of the SIGNATURE_PARAMS structure, the value of the Id attribute of the new ds:Signature element — in the "signatureId" field. The "packaging" parameter tells the place of the signature:

| **Value** | **Description** |
| --- | --- |
| "ENVELOPED" | The data are an XML document. The signature becomes the last child of its root element, the other octets of the document are not changed |
| "ENVELOPING" | The data are in the signature itself: in a ds:Object element, in Base64. The root element of the result is ds:Signature |
| "DETACHED" | The data stay apart, a reference of the signature names them ("uri"). The root element of the result is ds:Signature |

- The reference to the document of the "ENVELOPED" packaging (URI="") has by default the XPath Filter 2.0 transform that removes all the ds:Signature elements of the document: other persons may sign it too, but nothing that is inside ds:Signature elements (also the data in ds:Object of a signature the document has) is covered by the new signature. With "envelopedSignatureTransform" set to true the reference has the enveloped-signature transform that removes the new signature only: the signatures the document has are signed too, and every signature added later makes this one invalid. If the new signature would make a signature the document has invalid, the error NOT_ALLOWED is returned.
- A document whose root element is ds:Signature is not signed with the "ENVELOPED" packaging: a ds:Signature element has no child ds:Signature (XML Signature, 4.2). The error INVALID_PARAMETER is returned; such a document is signed with the "ENVELOPING" or "DETACHED" packaging.
- "ENVELOPED" takes one document; a hash in place of the data ("isDigest") is taken by "DETACHED" only. "ENVELOPING" and "DETACHED" may cover several objects with one signature (the "references" array). With several objects of "DETACHED" each has a name "uri"; the reference to a single object without a name has no URI attribute, and the data are given to the validation in the "signature.content" field.
- The canonicalization of ds:SignedInfo and of the references is Exclusive XML Canonicalization without comments. The hash of the references and of the signer certificate is given by "digestAlgo", by default the signature algorithm tells it; SHA-1 is not accepted (the error UNSUPPORTED_ALG).
- The signature has the properties SigningTime (the host time), SigningCertificateV2, DataObjectFormat with MimeType for every object ("mimeType"; by default "text/xml" for "ENVELOPED" and "application/octet-stream" for the other packagings); with "includeContentTS" — AllDataObjectsTimeStamp; with "signaturePolicy" — SignaturePolicyIdentifier, which besides "sigPolicyId" needs "digestAlgo" (OID) and "digestValue" (Base64) — the hash of the policy document (ETSI EN 319 132-1, 5.2.9.1), else the error INVALID_PARAMETER is returned. The signer certificate is written to ds:KeyInfo.
- For the formats "XAdES-B-T", "XAdES-B-LT" and "XAdES-B-LTA" the signature is augmented by the code of the AUGMENT_XADES method, its remarks are returned in the "warnings" field.
- The "options.revocationFreshness" parameter: the freshness is counted for the time of the SignatureTimeStamp obtained in this call, by the rule of the CAdES formats (an "XAdES-B-B" signature has no time-stamp: the parameter is accepted and changes nothing); with the value 0 the same rules of waiting and of the repeated request apply. After the time-stamp the status of the certificate of the key owner and its chain is determined as for the CAdES formats, with the same errors. "XAdES-B-B" and "XAdES-B-T": the status of the certificates of the time-stamping services is not determined for these formats, and the parameter does not concern them. "XAdES-B-LT" and "XAdES-B-LTA": the signature with its time-stamp is then validated as in the AUGMENT_XADES method, the data of that validation goes to the signature, and the data about every certificate the validation uses (of the key owner, of the time-stamping services, of the OCSP responders; for the certificate of an OCSP responder whose status is given by a CRL, a CRL in force at that time is enough, as for the CAdES formats) has to meet the freshness. With a value above zero the validation takes the data of the caches; an OCSP response or a CRL that does not meet the freshness is obtained again, once. With 0 the validation obtains again the OCSP responses about the certificates of the time-stamping services, and the OCSP responses and the CRLs issued before the time the freshness is counted for. If the data used does not meet the freshness, the error CERT_STATUS_UNKNOWN is returned; if it is not obtained again - the error of the request; if the validation does not determine the status of the certificate of a time-stamping service, or that certificate is revoked - NOT_ALLOWED.
- The parameters "detachedData", "includeCert", "includeTime" and the fields "type", "signedAttributes", "unsignedAttributes" are of CMS and CAdES only.

The XML document is read with the limits described in the section "Signature of an XML document (XAdES)" of the VERIFY method: a document that is not well-formed XML or exceeds the limits of the reader gives the error INVALID_STRUCT, one with a document type declaration (DOCTYPE) or in another encoding — NOT_SUPPORTED.

### Structure of the parameters field in the request

| **Field name** | **Type**                       | **Description**                             |
| -------------- | ------------------------------ | ------------------------------------------- |
| signParams     | Object,<br>SIGN_PARAMS         | Set of signature parameters                 |
| dataTbs        | Object[],<br>DATA_TBS_PARAMS[] | Array of structures containing the data to be signed |
| options        | Object,<br>OPTION_PARAMS       | Set of additional parameters. Optional      |

### Structure SIGN_PARAMS

| **Field name**   | **Type** | **Description**                                                                                                         |
| ---------------- | ------- | ----------------------------------------------------------------------------------------------------------------------- |
| signatureFormat  | String  | Signature format:<br>"RAW", "CMS", "CAdES-BES", "CAdES-T", "CAdES-C",<br>"CAdES-XL", "CAdES-A", "CAdES-B-LT", "CAdES-B-LTA";<br>of an XML document — "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT",<br>"XAdES-B-LTA" (see "XAdES formats") |
| signAlgo         | OID     | Signature algorithm identifier. Optional                                                                                |
| digestAlgo       | OID     | Digest algorithm identifier. Optional.<br>For the RSASSA-PSS signature algorithm ("1.2.840.113549.1.1.10") —<br>also the hash of the signature, SHA-256 by default.<br>A CMS or CAdES signature with an Ed25519 key is made with SHA-512 only,<br>with an Ed448 key – with SHAKE256 only (RFC 8419, 2.3, 3.1), else<br>the error INVALID_PARAMETER is returned |
| detachedData     | Boolean | Detached signature (data is not encapsulated).<br>Optional, default true                                                |
| includeCert      | Boolean | Add the key owner's certificate to the signature.<br>Optional, default false                                            |
| includeTime      | Boolean | Add the host time (untrusted) to the signature.<br>Optional, default false                                              |
| includeContentTS | Boolean | Add a content timestamp to the signature<br>(for any signature format).<br>Optional, default false                      |
| signaturePolicy  | Object  | Signature policy, contains the sigPolicyId field (OID —<br>signature policy identifier). The signaturePolicyIdentifier<br>attribute has the hash algorithm of the signature and a<br>zero hash of its length: the hash of the policy is not known<br>(ETSI EN 319 122-1, 5.2.9.1). Optional                       |
| packaging        | String  | XAdES: place of the signature — "ENVELOPED", "ENVELOPING" or "DETACHED"<br>(see "XAdES formats"). Optional, default "ENVELOPED" |
| envelopedSignatureTransform | Boolean | XAdES, "ENVELOPED": the reference to the document has the transform<br>enveloped-signature in place of XPath Filter 2.0.<br>Optional, default false |

### Structure DATA_TBS_PARAMS

| **Field name**     | **Type**                        | **Description**                                                                                                                |
| ------------------ | ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| id                 | String                          | Data identifier                                                                                                                |
| bytes              | Base64                          | Data to be signed                                                                                                              |
| file               | String                          | File that stores the data to be signed                                                                                         |
| ptr                | Hex                             | Pointer to the memory where the data to be signed<br>is stored. The pointer size depends on the hardware<br>and software platform |
| size               | Integer                         | Number of bytes of data to be signed                                                                                           |
| type               | OID                             | Data type identifier. Optional, default<br>"1.2.840.113549.1.7.1" (data)                                                       |
| isDigest           | Boolean                         | Type of data to be signed. If true, the bytes field<br>contains a digest, otherwise the original data. Optional,<br>default false |
| signedAttributes   | Object[],<br>ATTRIBUTE_PARAMS[] | Array of structures containing attribute data for the<br>signed part of the signature. An attribute that occurs once<br>(contentType, messageDigest, signingTime, signingCertificate,<br>signingCertificateV2, signaturePolicyIdentifier,<br>CMSAlgorithmProtection) is not<br>repeated: if the library adds it too, or it is given twice,<br>the error INVALID_ATTRIBUTE is returned. Optional                                |
| unsignedAttributes | Object[],<br>ATTRIBUTE_PARAMS[] | Array of structures containing attribute data for the<br>unsigned part of the signature. Optional                              |
| uri                | String                          | XAdES, "DETACHED": name of the data in the signature (the URI attribute of the reference).<br>Optional |
| mimeType           | String                          | XAdES: type of the data (the DataObjectFormat property). Optional |
| references         | Object[]                        | XAdES, "ENVELOPING" and "DETACHED": several objects under one signature<br>in place of the data of this structure; an entry has the fields "bytes", "file" or<br>"ptr" and "size", "uri", "mimeType", "isDigest". Optional |

### Structure ATTRIBUTE_PARAMS

| **Field name** | **Type** | **Description**             |
| -------------- | ------- | --------------------------- |
| type           | OID     | Attribute type identifier   |
| bytes          | Base64  | Attribute data              |

### Structure OPTION_PARAMS

| **Field name**   | **Type** | **Description**                                                                        |
| ---------------- | ------- | ------------------------------------------------------------------------------------- |
| ignoreCertStatus | Boolean | Do not check the status of the key owner's certificate (CMS, CAdES-BES and CAdES-T only).<br>Optional, default false |
| checkTrustedRoot | Boolean | The chain of the key owner's certificate must end in<br>a trusted root certificate.<br>Optional, default false |
| revocationFreshness | Integer | Freshness of the data on the status of the certificates for the time of the signature<br>time-stamp obtained in the call, seconds, 0-86400 (the SIGN method and the second pass of<br>BUILD_CMS_2PASS and BUILD_XADES_2PASS). Optional: without it the freshness is not checked |

### Structure of the result field in the response

| **Field name** | **Type**                         | **Description**                                                                                      |
| -------------- | -------------------------------- | --------------------------------------------------------------------------------------------------- |
| digestAlgo     | OID                              | Identifier of the digest algorithm that was<br>used                                                 |
| signerCertId   | Base64                           | Signer certificate identifier.<br>Optional — absent for the "RAW" format and for<br>signing by keyId (if includeCert is not set) |
| signatures     | Object[],<br>SIGNATURE_PARAMS[]  | Array of SIGNATURE_PARAMS structures containing<br>the signed data                                  |
| expectedCerts  | Object[]<br>EXPECTED_CERT_INFO[] | Array of information about a certificate required<br>for creating the signature. Optional — present<br>only on error (see the VERIFY method)  |
| expectedCrls   | Object[]<br>EXPECTED_CRL_INFO[]  | Array of information about a CRL file required<br>for creating the signature. Optional — present<br>only on error (see the VERIFY method)    |

### Structure SIGNATURE_PARAMS

| **Field name**     | **Type** | **Description**                                                              |
| ------------------ | ------- | ----------------------------------------------------------------------------- |
| id                 | String  | Data identifier                                                              |
| bytes              | Base64  | Signature data                                                               |
| contentType        | OID     | Content type identifier. Optional                                            |
| messageDigest      | Base64  | Message digest value                                                         |
| signingTime        | Time    | Host time (untrusted). Optional                                              |
| contentTimeStamp   | Time    | Content timestamp value. Optional                                            |
| signatureTimeStamp | Time    | Signature timestamp value. Optional                                          |
| archiveTimeStamp   | Time    | Archive timestamp value. Optional                                            |
| warnings           | String[] | Remarks on the augmentation of the signature (the formats "CAdES-B-LT"<br>and "CAdES-B-LTA"), as in the AUGMENT_CMS method;<br>for "CAdES-XL" and "CAdES-A" - "THE REVOCATION STATUS OF THE TSA<br>CERTIFICATE IS NOT EMBEDDED". Optional |
| signatureId        | String  | XAdES: value of the Id attribute of the new ds:Signature element. Optional |

### Request example

```
{
  "method": "SIGN",
  "parameters": {
    "signParams": {
      "signatureFormat": "CAdES-BES",
      "signAlgo": "1.2.804.2.1.1.1.1.3.1.1",
      "detachedData": true,
      "includeCert": false,
      "includeTime": true
    },
    "dataTbs": [
      { "id": "doc-0", "bytes": "VGhlIHF1aWNrIGJyb...p5IGRvZw==" },
      { "id": "doc-1", "bytes": "VHJpcGxlIENyb3duIG9mIE1vdG9yc3BvcnQ=" }
    ]
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "SIGN",
  "result": {
    "signatures": [
      { "id": "doc-0", "bytes": "MIISxQYJKoZIhvcNAQcCo...y26i8X+13kQ/l6" },
      { "id": "doc-1", "bytes": "MIIHcgYJKoZIhvcNAQcCo...C719o6rNlQUrTOsBx8=" }
    ]
  }
}
```

## BUILD_CMS_2PASS method

The method is intended for two-pass generation of a signature according to PKCS#7 (CMS):

1. on the first pass, the data to be signed (the signedAttributes field) is generated;

2. on the second pass - the signature.

The input and output parameters for the first pass are named step1, for the second - step2. The step1 and step2 parameters are optional, but at least one of them must be specified in the request.

The method supports generation of PKCS#7 signatures of the following formats: "CMS", "CAdES-BES", "CAdES-T", "CAdES-XL", "CAdES-A", "CAdES-B-LT" and "CAdES-B-LTA". For "CAdES-B-LT" and "CAdES-B-LTA" the signed attributes of the first pass must contain signingTime (the includeTime or signingTime parameter), otherwise the second pass returns the error ATTRIBUTE_NOT_PRESENT; on the second pass the signature is validated and augmented in the same way as by the SIGN method.

On the first pass, data corresponding to the signedAttributes structure is generated. Additionally, the hash value of this data can be obtained: the digestAlgo parameter must be specified - the result will be in the digestBytes field.

On the second pass, all parameters required for the final generation of the PKCS#7 signature are specified. The signature algorithm is any of those the SIGN method signs with; the algorithms that sign the data itself (EdDSA, ML-DSA, SLH-DSA, DSTU 9212) sign the bytes field of the first pass, not its hash.

The key purpose of the signer certificate is checked as in the SIGN method: on the first pass with "includeSigningCert", on the second pass if the certificate is given. The CMSAlgorithmProtection attribute is added on the first pass only, and only if "certId" of a certificate with an ML-DSA or SLH-DSA key is given there: without it the signature has no such attribute. The hash of the content ("digestAlgo") has to be the one the signature algorithm requires, as in the SIGN method: SHA-512 for Ed25519, SHAKE256 for Ed448 (RFC 8419, 2.3, 3.1), not shorter than the parameter set needs for SLH-DSA (RFC 9814, section 4); else the error INVALID_PARAMETER is returned – on the first pass if "certId" is given, and on the second pass. When the hash of the content is SHAKE, a content time-stamp ("includeContentTS") cannot be made, and an archive time-stamp ("CAdES-A", "CAdES-B-LTA") needs the content in "contentBytes": without it the error CONTENT_NOT_PRESENT is returned.

To generate a CAdES signature, on the first pass the certId and includeSigningCert (value true) parameters must be specified, and on the second pass the certId and signatureFormat parameters with the corresponding CAdES format value. When a CAdES signature is created with a timestamp, the signatureFormat parameter with one of the values "CAdES-T", "CAdES-XL", "CAdES-A", "CAdES-B-LT" and "CAdES-B-LTA" must be specified on the second pass. A content timestamp is added on the first pass with the includeContentTS parameter (value true), for any signature format.

The "options.revocationFreshness" parameter of the second pass acts as in the SIGN method: the freshness of the data on the status of the certificates is counted for the time of the signature time-stamp the second pass obtains; for the formats "CMS" and "CAdES-BES", which have no time-stamp, the parameter changes nothing. The second pass returns the remarks in the "warnings" field, as the SIGN method does.

### Structure of the parameters field in the request

| **Field name** | **Type**                   | **Description**                        |
| -------------- | -------------------------- | -------------------------------------- |
| step1          | Object<br>STEP1_CMS_PARAMS | Data for the first pass. Optional      |
| step2          | Object<br>STEP2_CMS_PARAMS | Data for the second pass. Optional     |

### Structure of STEP1_CMS_PARAMS

| **Field name**     | **Type**                        | **Description**                                                                                                    |
| ------------------ | ------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| digestAlgo         | OID                             | Hash algorithm identifier. Optional                                                                               |
| digestAlgoParams   | Base64                          | Hash algorithm parameters (DER encoding).<br>Optional                                                             |
| contentType        | OID                             | Content type identifier. Optional, defaults<br>to "1.2.840.113549.1.7.1" (data)                                   |
| messageDigest      | Base64                          | Message digest value                                                                                              |
| includeTime        | Boolean                         | Add the current host time (untrusted).<br>Optional, defaults to false                                             |
| signingTime        | Time                            | Add a specified host time (untrusted).<br>Optional                                                                |
| certId             | Base64                          | Certificate identifier in the certificate cache.<br>Optional                                                      |
| includeSigningCert | Boolean                         | Add the signingCertificateV2 attribute (mandatory<br>for a CAdES signature).<br>Optional, defaults to false       |
| includeContentTS   | Boolean                         | Add a content timestamp<br>(for any signature format).<br>Optional, defaults to false                             |
| signedAttributes   | Object[],<br>ATTRIBUTE_PARAMS[] | Add an array of attributes to be signed<br>(as signedAttributes of the SIGN method).<br>Optional                                                              |

### Structure of STEP2_CMS_PARAMS

| **Field name**     | **Type**                        | **Description**                                                                                        |
| ------------------ | ------------------------------- | ----------------------------------------------------------------------------------------------------- |
| bytes              | Base64                          | Signed attributes (the signedAttributes field)                                                         |
| signatureFormat    | String                          | Signature format:<br>"CMS", "CAdES-BES", "CAdES-T",<br>"CAdES-XL", "CAdES-A", "CAdES-B-LT", "CAdES-B-LTA" |
| signAlgo           | OID                             | Signature algorithm identifier                                                                         |
| signAlgoParams     | Base64                          | Signature algorithm parameters (DER encoding).<br>Optional; mandatory for RSASSA-PSS ("1.2.840.113549.1.1.10")<br>(RFC 4055, 3.1): without it the error INVALID_PARAMETER<br>is returned                                                               |
| signBytes          | Base64                          | Signature value of the signed attributes                                                               |
| digestAlgo         | OID                             | Hash algorithm identifier                                                                              |
| digestAlgoParams   | Base64                          | Hash algorithm parameters (DER encoding).<br>Optional                                                  |
| certId             | Base64                          | Certificate identifier in the certificate cache.<br>Mandatory for a CAdES signature; optional for a CMS<br>signature (the certificate for includeCert) |
| keyId              | Hex                             | Key identifier (the value of the id field of the KEYS<br>method).<br>Only for a CMS signature          |
| contentBytes       | Base64                          | Content data. Optional                                                                                 |
| includeCert        | Boolean                         | Add the key owner's certificate. For a CMS signature<br>without certId the certificate is found in the cache<br>by keyId; if it is absent - the error CERT_NOT_FOUND.<br>Optional, defaults to false |
| unsignedAttributes | Object[],<br>ATTRIBUTE_PARAMS[] | Add an array of unsigned attributes.<br>Optional                                                       |
| options            | Object,<br>OPTION_PARAMS        | Set of additional parameters. Optional                                                                 |

### Structure of the result field in the response

| **Field name** | **Type**                   | **Description**                         |
| -------------- | -------------------------- | --------------------------------------- |
| step1          | Object<br>STEP1_CMS_RESULT | Result of the first pass. Optional      |
| step2          | Object<br>STEP2_CMS_RESULT | Result of the second pass. Optional     |

### Structure of STEP1_CMS_RESULT

| **Field name**                    | **Type**             | **Description**                                              |
| --------------------------------- | -------------------- | ------------------------------------------------------------ |
| bytes                             | Base64               | Generated data to be signed (the<br>signedAttributes field)  |
| contentType                       | OID                  | Content type identifier                                      |
| digestBytes                       | Base64               | Hash value of the bytes field. Optional                      |
| signingTime                       | Time                 | Host time. Optional                                          |

### Structure of STEP2_CMS_RESULT

| **Field name** | **Type** | **Description**                  |
| -------------- | ------- | ------------------------------- |
| bytes          | Base64  | Generated data (PKCS#7 signature) |
| warnings       | String[] | Remarks, as in the SIGN method. Optional: the field is absent<br>when there are none |

### Request example (first pass)

```
{
  "method": "BUILD_CMS_2PASS",
  "parameters": {
    "step1": {
      "digestAlgo": "1.2.804.2.1.1.1.1.2.2.1",
      "contentType": "1.2.840.113549.1.7.1",
      "messageDigest": "mWiZ8tdCLOr1UkdQNrLcEgYH7/U4q/K43/RxqYpHQMY=",
      "signingTime": "2026-05-11 11:53:00",
      "certId": "+XQrLHMN+eMH...GkQ82iyeIH0=",
      "includeSigningCert": true,
      "includeContentTS": true
    }
  }
}
```

### Response example (first pass)

```
{
  "errorCode": 0,
  "method": "BUILD_CMS_2PASS",
  "result": {
    "step1": {
      "bytes": "MYIBkTAYBgkq...AFY6AADXvgIA",
      "digestBytes": "NwkHivRMiML5IClu5hXlgmBeDk4dpAxgWWaYhnTL6qs=",
      "contentType": "1.2.840.113549.1.7.1",
      "signingTime": "2026-05-11 11:53:00"
    }
  }
}
```

### Request example (second pass)

```
{
  "method": "BUILD_CMS_2PASS",
  "parameters": {
    "step2": {
      "bytes": "MYIBkTAYBgkq...AFY6AADXvgIA",
      "signatureFormat": "CAdES-T",
      "signAlgo": "1.2.804.2.1.1.1.1.3.6.1.1",
      "signBytes": "vKX9KpnUKB/C...tQ+Se4vhTg==",
      "digestAlgo": "1.2.804.2.1.1.1.1.2.2.1",
      "certId": "+XQrLHMN+eMH...GkQ82iyeIH0=",
      "contentBytes": "VGhlIHF1aWNr...YXp5IGRvZw==",
      "includeCert": true
    }
  }
}
```

### Response example (second pass)

```
{
  "errorCode": 0,
  "method": "BUILD_CMS_2PASS",
  "result": {
    "step2": {
      "bytes": "MIIIiQYJKoZI...XbUPknuL4U4="
    }
  }
}
```

## BUILD_XADES_2PASS method

The method makes a XAdES signature (ETSI EN 319 132-1) with a key the library does not have, in two passes:

1. the first pass builds the document with a signature that has no value yet and returns the data the key signs — the canonical form of ds:SignedInfo;

2. the second pass puts the signature value into the document and augments the signature to the given format.

The input and output parameters of the first pass are named step1, of the second pass - step2. The parameters step1 and step2 are optional, but at least one of them must be given in the request.

The packaging, the transforms, the properties of the signature and the limits of the first pass are those of the SIGN method (the section "XAdES formats"). The signer certificate ("certId") must be in the certificate cache and have digitalSignature or nonRepudiation in its keyUsage extension, else the error INVALID_KEY_USAGE is returned. The same error is given by a certificate with the extended key usage id-kp-timeStamping or id-kp-OCSPSigning.

The signature value ("signBytes") has the same form as in CMS: the SIGN method with the "RAW" format gives it for the data of the "signedInfo" field. The second pass verifies it with the signer certificate of ds:KeyInfo (the error VERIFY_FAILED), and the status of this certificate — as the SIGN method does. For the formats "XAdES-B-T", "XAdES-B-LT" and "XAdES-B-LTA" the signature is augmented by the code of the AUGMENT_XADES method; the data that are not in the document (the "DETACHED" packaging) are given once more for it.

The "options.revocationFreshness" parameter of the second pass acts as in the SIGN method for the XAdES formats: the freshness of the data on the status of the certificates is counted for the time of the SignatureTimeStamp the second pass obtains; for the format "XAdES-B-B", which has no time-stamp, the parameter changes nothing.

### Structure of the parameters field in the request

| **Field name** | **Type**                     | **Description**                    |
| -------------- | ---------------------------- | ---------------------------------- |
| step1          | Object<br>STEP1_XADES_PARAMS | Data for the first pass. Optional  |
| step2          | Object<br>STEP2_XADES_PARAMS | Data for the second pass. Optional |

### STEP1_XADES_PARAMS structure

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| certId | Base64 | Identifier of the signer certificate |
| signAlgo | OID | Signature algorithm identifier |
| digestAlgo | OID | Hash algorithm identifier of the references. Optional,<br>by default the signature algorithm tells it |
| packaging | String | Place of the signature: "ENVELOPED", "ENVELOPING" or "DETACHED".<br>Optional, default "ENVELOPED" |
| envelopedSignatureTransform | Boolean | "ENVELOPED": the enveloped-signature transform in place of<br>XPath Filter 2.0. Optional, default false |
| signingTime | Time | Signing time (the SigningTime property). Optional,<br>by default the host time |
| includeContentTS | Boolean | Add a time-stamp of the data. Optional, default false |
| signaturePolicy | Object | Signature policy: "sigPolicyId" (OID), "digestAlgo" (OID) and<br>"digestValue" (Base64) — the hash of the policy document. Optional |
| bytes | Base64 | Data to be signed |
| file | String | File with the data to be signed |
| ptr | Hex | Pointer to the memory with the data to be signed |
| size | Integer | Number of bytes of the data at the pointer |
| uri | String | "DETACHED": name of the data in the signature. Optional |
| mimeType | String | Type of the data (the DataObjectFormat property). Optional |
| isDigest | Boolean | "DETACHED": the bytes field holds the hash of the data. Optional,<br>default false |
| references | Object[] | "ENVELOPING" and "DETACHED": several objects under one signature<br>in place of the data of this structure, as in DATA_TBS_PARAMS of the SIGN method.<br>Optional |

### STEP2_XADES_PARAMS structure

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| signatureFormat | String | Signature format: "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT",<br>"XAdES-B-LTA". Optional, default "XAdES-B-B" |
| bytes | Base64 | Document of the first pass (the bytes field of its result) |
| signatureId | String | The signatureId field of the result of the first pass |
| signBytes | Base64 | Signature value |
| content | Base64 | "DETACHED": the data. In place of it — "file" or "ptr" and "size".<br>Optional |
| references | Object[] | "DETACHED": the data of several objects, as in SIGNATURE_DATA<br>of the VERIFY method. Optional |
| options | Object<br>OPTION_PARAMS | Set of additional parameters, as in the SIGN method. Optional |

### Structure of the result field in the response

| **Field name** | **Type**                     | **Description**                       |
| -------------- | ---------------------------- | ------------------------------------- |
| step1          | Object<br>STEP1_XADES_RESULT | Result of the first pass. Optional    |
| step2          | Object<br>STEP2_XADES_RESULT | Result of the second pass. Optional   |

### STEP1_XADES_RESULT structure

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| bytes | Base64 | Document with the signature that has no value yet |
| signatureId | String | Value of the Id attribute of the ds:Signature element |
| signedInfo | Base64 | Data the key signs: the canonical form of ds:SignedInfo |
| digestBytes | Base64 | Hash of the signedInfo field |
| digestAlgo | OID | Identifier of the algorithm of this hash |
| signingTime | Time | Signing time |
| contentTimeStamp | Time | Value of the time-stamp of the data. Optional |

### STEP2_XADES_RESULT structure

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| bytes | Base64 | Document with the signature |
| signatureTimeStamp | Time | Value of the signature time-stamp. Optional |
| archiveTimeStamp | Time | Value of the archive time-stamp. Optional |
| warnings | String[] | Remarks on the augmentation of the signature, as in the AUGMENT_XADES method.<br>Optional |

### Request example (first pass)

```
{
  "method": "BUILD_XADES_2PASS",
  "parameters": {
    "step1": {
      "certId": "x1wZKFK43kRirisgXtp3Sd4ejgXQJPi1kPLBJt582Gk=",
      "signAlgo": "1.2.840.10045.4.3.2",
      "packaging": "ENVELOPED",
      "bytes": "PGRvYz4xPC9kb2M+"
    }
  }
}
```

### Response example (first pass)

```
{
  "errorCode": 0,
  "method": "BUILD_XADES_2PASS",
  "result": {
    "step1": {
      "bytes": "PGRvYz4xPGRzOlNpZ25hdHVyZSB4bWxu...L2RvYz4=",
      "signatureId": "id-486a2554b9973f13877b3769f177c099",
      "signedInfo": "PGRzOlNpZ25lZEluZm8geG1sbnM6ZHM9...SW5mbz4=",
      "digestBytes": "3+bEKpnc6pSj/TDRJWY7HY5y7X3HIv6l7HBf5IYBtUA=",
      "digestAlgo": "2.16.840.1.101.3.4.2.1",
      "signingTime": "2026-12-30 01:30:26"
    }
  }
}
```

### Request example (second pass)

```
{
  "method": "BUILD_XADES_2PASS",
  "parameters": {
    "step2": {
      "signatureFormat": "XAdES-B-T",
      "bytes": "PGRvYz4xPGRzOlNpZ25hdHVyZSB4bWxu...L2RvYz4=",
      "signatureId": "id-486a2554b9973f13877b3769f177c099",
      "signBytes": "MEUCIQDv3Gk5...kq2Bw=="
    }
  }
}
```

### Response example (second pass)

```
{
  "errorCode": 0,
  "method": "BUILD_XADES_2PASS",
  "result": {
    "step2": {
      "bytes": "PGRvYz4xPGRzOlNpZ25hdHVyZSB4bWxu...L2RvYz4=",
      "signatureTimeStamp": "2026-12-30 01:30:26"
    }
  }
}
```

## MODIFY_CMS method

The method is intended for manipulations with a PKCS#7 signature that do not change the value of the electronic signature: add/remove content, add/remove a certificate, add/remove a CRL, add/remove a signature (SignerInfo structure).

When generating a new PKCS#7 signature, the removal operations (the remove field) are performed first, and then the additions (the add field).

If the signature has an archive time-stamp of the earlier edition (id-aa-ets-archiveTimestampV2, ETSI TS 101 733), certificates and CRLs are neither added nor removed - the error NOT_SUPPORTED: such a time-stamp covers them as they are written (ETSI EN 319 122-1, 5.5.3).

The version of the SignedData of the new signature is the one of RFC 5652, 5.1: 5 if there are OCSP responses among the CRLs (the type other); 3 if there is a SignerInfo structure of version 3 or the content type is not id-data; otherwise 1. The SIGN, BUILD_CMS_2PASS and AUGMENT_CMS methods assign it in the same way.

### Structure of the parameters field in the request

| **Field name** | **Type**                 | **Description**                     |
| -------------- | ------------------------ | ----------------------------------- |
| bytes          | Base64                   | PKCS#7 signature                    |
| add            | Object<br>MODCMS_ADD     | Add to the signature. Optional      |
| options        | Object<br>MODCMS_OPTIONS | Options. Optional                   |
| remove         | Object<br>MODCMS_REMOVE  | Remove from the signature. Optional |

### Structure of MODCMS_ADD

| **Field name** | **Type**  | **Description**                                                        |
| -------------- | -------- | -------------------------------------------------------------------- |
| bytes          | Base64   | Add a PKCS#7 signature or a signature (SignerInfo<br>structure)       |
| isSignerInfo   | Boolean  | Flag indicating that the bytes field contains a signature<br>(SignerInfo structure) |
| signIndex      | Integer  | Set the order for the signature                                       |
| content        | Base64   | Add content                                                           |
| certificates   | Base64[] | Add certificates                                                      |
| crls           | Base64[] | Add CRLs                                                              |

### Structure of MODCMS_OPTIONS

| **Field name**          | **Type** | **Description**                                              |
| ----------------------- | ------- | ------------------------------------------------------------ |
| returnContent           | Boolean | Return the content value. Optional                           |
| returnCerts             | Boolean | Return the certificate values. Optional                      |
| returnCrls              | Boolean | Return the CRL values. Optional                              |
| returnEncodedSignerInfo | Boolean | Return the DER-encoded SignerInfo structure.<br>Optional     |

### Structure of MODCMS_REMOVE

| **Field name** | **Type** | **Description**             |
| -------------- | ------- | ------------------------ |
| content        | Boolean | Remove the content       |
| signIndex      | Integer | Remove a signature part  |
| certificates   | Boolean | Remove all certificates  |
| crls           | Boolean | Remove all CRLs          |

### Structure of the result field in the response

| **Field name**   | **Type**                      | **Description**                              |
| ---------------- | ----------------------------- | ------------------------------------------- |
| version          | Integer                       | SignedData version                           |
| digestAlgorithms | OID[]                         | Array of hash algorithm identifiers          |
| content          | Object<br>CONTENT_INFO        | CONTENT_INFO structure                       |
| signatureInfos   | Object[]<br>MODCMS_SIGNINFO[] | Array of basic information for each signature |
| certificates     | Base64[]                      | Array of certificates. Optional —<br>present if the returnCerts option is set       |
| crls             | Base64[]                      | Array of CRLs. Optional — present<br>if the returnCrls option is set                 |
| bytes            | Base64                        | Generated data                               |

### Structure of MODCMS_SIGNINFO

| **Field name** | **Type** | **Description**                                                                                 |
| -------------- | ------- | --------------------------------------------------------------------------------------------- |
| version        | Integer | SignatureInfo version                                                                          |
| serialNumber   | Hex     | Serial number of the signature owner's certificate.<br>Optional                                |
| issuerBytes    | Base64  | Issuer of the signature owner's certificate.<br>Optional, in DER-encoded form.<br>Optional     |
| issuer         | Object  | Issuer of the signature owner's certificate.<br>Optional                                       |
| keyId          | Hex     | Key identifier of the signature owner.<br>Optional                                             |
| signAlgo       | OID     | Signature algorithm identifier                                                                 |
| digestAlgo     | OID     | Hash algorithm identifier                                                                      |
| contentType    | OID     | Content type identifier                                                                        |
| messageDigest  | Base64  | Message (content) digest value                                                                 |
| bytes          | Base64  | DER-encoded SignerInfo structure.<br>Optional — present if the<br>returnEncodedSignerInfo option is set |

### Request example “adding Bob's PKCS#7 signature and certificate to Alice's PKCS#7 signature”

```
{
  "method": "MODIFY_CMS",
  "parameters": {
    "bytes": "MIIIiQYJKoZI...t7BYR9fjvW4=",
    "add": {
      "bytes": "MIIIgAYJKoZI...E7uXVgWidTE=",
      "certificates": [ "MIIFRDCCBOug...5AsbTvm6d2s=" ]
    }
  }
}
```

### Response example “adding Bob's PKCS#7 signature and certificate to Alice's PKCS#7 signature”

```
{
  "errorCode": 0,
  "method": "MODIFY_CMS",
  "result": {
    "version": 1,
    "digestAlgorithms": [
      "1.2.804.2.1.1.1.1.2.2.1"
    ],
    "content": {
      "type": "1.2.840.113549.1.7.1"
    },
    "signatureInfos": [
      {
        "version": 1,
        "serialNumber": "29DA764793476CCC04000000563A0000D7BE0200",
        "issuerBytes": "MIG0MSEwHwYD...LTQzMzk1MDMz",
        "issuer": {
          "C": "UA",
          ...
        },
        "signAlgo": "1.2.804.2.1.1.1.1.3.6.1.1",
        "digestAlgo": "1.2.804.2.1.1.1.1.2.2.1",
        "contentType": "1.2.840.113549.1.7.1",
        "messageDigest": "mWiZ8tdCLOr1UkdQNrLcEgYH7/U4q/K43/RxqYpHQMY="
      }
    ],
    "bytes": "MIIQngYJKoZI...sFhH1+O9bg=="
  }
}
```

### Request example “do not modify the PKCS#7 signature, get the content and certificates”

```
{
  "method": "MODIFY_CMS",
  "parameters": {
    "bytes": "MIIIiQYJKoZI...t7BYR9fjvW4=",
    "options": {
      "returnContent": true,
      "returnCerts": true,
      "returnCrls": true
    }
  }
}
```

### Response example “do not modify the PKCS#7 signature, get the content and certificates”

```
{
  "errorCode": 0,
  "method": "MODIFY_CMS",
  "result": {
    "version": 1,
    "digestAlgorithms": [
      "1.2.804.2.1.1.1.1.2.2.1"
    ],
    "content": {
      "type": "1.2.840.113549.1.7.1",
      "bytes": "VGhlIHF1aWNr...YXp5IGRvZw=="
    },
    "signatureInfos": [
      {
        "version": 1,
        "serialNumber": "29DA764793476CCC04000000563A0000D7BE0200",
        "issuerBytes": "MIG0MSEwHwYD...LTQzMzk1MDMz",
        "issuer": {
          "C": "UA",
          ...
        },
        "signAlgo": "1.2.804.2.1.1.1.1.3.6.1.1",
        "digestAlgo": "1.2.804.2.1.1.1.1.2.2.1",
        "contentType": "1.2.840.113549.1.7.1",
        "messageDigest": "mWiZ8tdCLOr1UkdQNrLcEgYH7/U4q/K43/RxqYpHQMY="
      }
    ],
    "certificates": [
      "MIIFTTCCBPSg...7rZDBCa9wkY="
    ],
    "crls": []
  }
}
```

### Request example “get the content and remove the content from the PKCS#7 signature”

```
{
  "method": "MODIFY_CMS",
  "parameters": {
    "bytes": "MIIIiQYJKoZI...t7BYR9fjvW4=",
    "remove": { "content": true },
    "options": { "returnContent": true }
  }
}
```

### Request example “add content to the PKCS#7 signature”

```
{
  "method": "MODIFY_CMS",
  "parameters": {
    "bytes": "MIIIiQYJKoZI...t7BYR9fjvW4=",
    "add": { "content": "VGhlIHF1aWNr...YXp5IGRvZw==" }
  }
}
```

## AUGMENT_CMS method

The method is intended for the augmentation of a CAdES signature (ETSI EN 319 102-1, 4.3.3-4.3.5; ETSI EN 319 122-1): CAdES-BES -> CAdES-T, CAdES-BES or CAdES-T -> CAdES-B-LT or CAdES-B-LTA, CAdES-B-LT -> CAdES-B-LTA. No key is needed.

In a document with several signatures every signature is augmented, or the one "signerInfoIndex" names (the number in the given document). The order of the signatures in the result may be another one: the SignerInfo structures are written as a SET OF in DER.

A time-stamp is added only when the certificate of the time-stamping service has the status "GOOD"; the status is determined as in the SIGN method without the "ignoreCertStatus" parameter. If the certificate is revoked - the error CERT_STATUS_REVOKED, if the issuer of the certificate of the service is not known - CERT_ISSUER_NOT_FOUND, if the status is not determined for another reason - the error of that.

Signatures with the attributes of the CAdES-C, CAdES-XL and CAdES-A formats (certificateRefs, revocationRefs, certValues, revocationValues, CAdES-C-timestamp, time-stamped-certs-crls-references) are not augmented - the error NOT_SUPPORTED: the B-LT and B-LTA levels do not have these attributes.

If the signature already has the CAdES-B-LTA format, the format "CAdES-B-LTA" adds the next archive time-stamp (re-archiving, ETSI EN 319 102-1, 4.3.5): first the validation data of the earlier time-stamps (the TSA certificates and their revocation data) is added to SignedData, then a new archive-time-stamp-v3 whose index covers the earlier archive time-stamps too. Re-archiving is done before the TSA certificate of the earlier archive time-stamp expires or before its algorithms stop being considered strong. No data is added to SignedData if the signature has an archive time-stamp without an index in its token (CAdES-A of earlier versions of the library) - the error NOT_SUPPORTED.

The format "CAdES-A" is for a signature with the attributes of ETSI TS 101 733 (CAdES-C, CAdES-XL, CAdES-A): a new archive-time-stamp-v3 with ats-hash-index-v3 is added. For a signature without such attributes ("CAdES-B-LTA" is used) and for a signature with an archive-time-stamp of the earlier version (id-aa-ets-archiveTimestampV2) - the error NOT_SUPPORTED.

A detached signature (the data is not encapsulated) needs the data: the "content", "file" or "ptr" and "size" field of the SIGNATURE_DATA structure, as in the VERIFY method; with "isDigest" true the "content" field contains the hash of the data by the digest algorithm of the signature. Without the data the validation gives INDETERMINATE, and the signature is not augmented.

The freshness of the revocation data is set by the "options.revocationFreshness" parameter (seconds, an integer from 0 to 86400; another value is the error INVALID_PARAMETER). Without the parameter no freshness is given, and the data of the caches is used as it is: an OCSP response without the next update time is kept in the cache for "ocsp.cacheTime" seconds (the INIT method), a response with the next update time and a CRL - up to that time. With the parameter: if the signature has no revocation data yet, the OCSP responses from the cache and the CRLs from the CRL cache issued (thisUpdate) earlier than the given number of seconds before the call of the method are obtained again; 0 - always new data. When the method itself adds the signature time-stamp and the parameter is given in the request, the seconds are counted back from the time (genTime) of that time-stamp, not from the call of the method; with 0 the data issued in the second of the time-stamp is obtained again too (thisUpdate has whole seconds: such data may have been obtained before the time-stamp). The data obtained again is used as it is received, whatever its thisUpdate: an OCSP responder working by CRLs returns thisUpdate of that CRL. The data the signature already has is used as it is.

### Structure of the parameters field in the request

| **Field name**  | **Type**                 | **Description**                                                                                              |
| --------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------ |
| signature       | Object<br>SIGNATURE_DATA | SIGNATURE_DATA structure (as in the VERIFY method): the signature and, for a detached signature, the data     |
| signatureFormat | String                   | The format the signature is augmented to:<br>"CAdES-T", "CAdES-B-LT", "CAdES-B-LTA", "CAdES-A"               |
| signerInfoIndex | Integer                  | Index of the signature (SignerInfo structure), the first is 0.<br>Optional, by default all the signatures are augmented |
| options         | Object<br>AUGMENT_OPTIONS | Validation parameters. Optional                                                                             |

### Structure of AUGMENT_OPTIONS

| **Field name**          | **Type** | **Description**                                                                                                               |
| ----------------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------ |
| revocationFreshness     | Integer | Freshness of the revocation data (seconds, 0-86400).<br>Optional: without it the data of the caches is used as it is              |
| onlyCrl                 | Boolean | Use CRLs exclusively. Optional, defaults to<br>"validationByCrl" of the initialization                                         |
| checkCriticalExtensions | Boolean | As in the VERIFY method. Optional, defaults to false                                                                           |
| caRemovesExpiredCerts   | Boolean | As in the VERIFY method. Optional, defaults to false                                                                           |

### Structure of the result field in the response

| **Field name** | **Type**                     | **Description**                                                                                                           |
| -------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| bytes          | Base64                       | The augmented signature                                                                                                   |
| signatureInfos | Object[]<br>SIGNATURE_INFO[] | The result of the validation of the augmented signatures, as in the VERIFY method.<br>Present for the formats "CAdES-B-LT" and "CAdES-B-LTA", also on the error NOT_ALLOWED |
| warnings       | String[]                     | Remarks on the augmentation, e.g. "THE CRL OF THE OCSP RESPONDER<br>IS NOT EMBEDDED (SIZE LIMIT)" - the CRL of an OCSP responder is bigger<br>than "ocsp.responderCrlEmbedMaxSize" of INIT and not embedded. Optional |

### Example request

```
{
  "method": "AUGMENT_CMS",
  "parameters": {
    "signature": {
      "bytes": "MIIIiQYJKoZI...t7BYR9fjvW4=",
      "file": "C:/docs/contract.pdf"
    },
    "signatureFormat": "CAdES-B-LTA",
    "options": { "revocationFreshness": 0 }
  }
}
```

### Example response

```
{
  "errorCode": 0,
  "method": "AUGMENT_CMS",
  "result": {
    "signatureInfos": [
      {
        "signerCertId": "LwhpSa4iUUWF...CnkY1bn3STg=",
        "status": "TOTAL-VALID",
        "signatureFormat": "CAdES-T",
        ...
      }
    ],
    "bytes": "MIIUsgYJKoZI...9fjvW4=="
  }
}
```

## AUGMENT_XADES method

The method augments a XAdES signature of an XML document (ETSI EN 319 102-1, 4.3.3–4.3.5; ETSI EN 319 132-1) to the format "XAdES-B-T", "XAdES-B-LT" or "XAdES-B-LTA". No key is needed. New unsigned properties of the signature are only inserted into the document, its other octets are not changed.

- "XAdES-B-T": a signature that has no signature time-stamp gets the SignatureTimeStamp property.
- "XAdES-B-LT": besides that, the signature is validated as the VERIFY method does (the validation type "FULL") and gets the data the validation used and the signature has not: of the signer certificate — in the CertificateValues and RevocationValues properties, of a time-stamp — in the TimeStampValidationData property after it; after an archive time-stamp and when such a property is there already — in the AnyValidationData property (ETSI EN 319 132-1, 5.4, 5.5.1). If the status of the signature is not "TOTAL-VALID" or its signature time-stamp is not used, the signature is not augmented: the error of the validation or NOT_ALLOWED is returned, the "signatureInfos" field shows the reason.
- "XAdES-B-LTA": besides that, the signature gets the archive time-stamp ArchiveTimeStamp (the namespace http://uri.etsi.org/01903/v1.4.1#). A signature that has an archive time-stamp already gets the next one (re-archiving), and before it — the validation data of the time-stamps it has.

The signatures with the signed properties of XAdES are augmented; for an XML Signature without them the error NOT_SUPPORTED is returned. A signature with a wrong value or with a hash of a reference that does not match the data is not augmented — the error NOT_ALLOWED. The same error is returned when the augmentation would make invalid another signature of the document that covers this one (the enveloped-signature transform).

The data that are not in the document (the "DETACHED" packaging) are given as in the VERIFY method: the "content" field or the "references" array of the SIGNATURE_DATA structure. The freshness of the revocation data is set by the "options.revocationFreshness" parameter, as in the AUGMENT_CMS method.

### Structure of the parameters field in the request

| **Field name**  | **Type**                 | **Description**                                                                                              |
| --------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------ |
| signature       | Object<br>SIGNATURE_DATA | SIGNATURE_DATA structure (as in the VERIFY method): the XML document with the signature<br>in the "bytes" field and, for a detached signature, the data |
| signatureFormat | String                   | The format the signature is augmented to:<br>"XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA" |
| signerInfoIndex | Integer                  | Index of the signature in the document (in the order of the ds:Signature elements),<br>the first is 0. Optional, by default all the signatures are augmented |
| options         | Object<br>AUGMENT_OPTIONS | Validation parameters, as in the AUGMENT_CMS method. Optional |

### Structure of the result field in the response

| **Field name** | **Type**                     | **Description**                                                                                                           |
| -------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| bytes          | Base64                       | The document with the augmented signature |
| signatureInfos | Object[]<br>SIGNATURE_INFO[] | The result of the validation of the augmented signatures, as in the VERIFY method.<br>Present for the formats "XAdES-B-LT" and "XAdES-B-LTA", also on an error |
| signatureTimeStamp | Time                     | Value of the added signature time-stamp. Optional |
| archiveTimeStamp | Time                       | Value of the added archive time-stamp. Optional |
| warnings       | String[]                     | Remarks on the augmentation, e.g. "THE CRL OF THE OCSP RESPONDER<br>IS NOT EMBEDDED (SIZE LIMIT)". Optional |

### Request example

```
{
  "method": "AUGMENT_XADES",
  "parameters": {
    "signature": {
      "bytes": "PGRvYz4xPGRzOlNpZ25hdHVyZSB4bWxu...L2RvYz4="
    },
    "signatureFormat": "XAdES-B-LTA"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "AUGMENT_XADES",
  "result": {
    "signatureInfos": [
      {
        "status": "TOTAL-VALID",
        "signatureFormat": "XAdES-B-T",
        ...
      }
    ],
    "bytes": "PGRvYz4xPGRzOlNpZ25hdHVyZSB4bWxu...L2RvYz4=",
    "archiveTimeStamp": "2026-12-30 01:30:26"
  }
}
```

## VERIFY method

The method is intended for validation of a signature in CMS/CAdES format, of an XML document with XAdES signatures (see the section «Signature of an XML document (XAdES)») or in the output format of cryptographic primitives ("RAW"). The description of signature formats is given in Appendix B. The "signature" field is mandatory — the signed data is stored in the "signature.bytes" field

To validate a CMS/CAdES-format signature as a detached signature, the original data is additionally specified in the "signature.content" field. If the CMS/CAdES-format signature has encapsulated data, the "signature.content" field is not used.

The method supports four types of validation of a CMS/CAdES-format signature (the "options.validationType" field): 1) "STRUCT" — validation of the signature structure (default), the signature data structure, the electronic signature of the signed attributes and timestamps (if present) are verified;

2. "CHAIN" — validation of the signature structure and the certificate chain, includes item 1 and building the certificate chain of the signer and of the timestamps (if present), by which the validity of the certificate chain can be verified;

3. "FULL" — full validation of the signature, includes item 2 and validation of the validity of all certificates in the chain at the moment the signature was created.

4. "FULL-ETSI" — full validation of the signature with the report of ETSI EN 319 102-1 and ETSI TS 119 102-2 and a validation policy (see the section «The validation type "FULL-ETSI"»).

For the "CHAIN" and "FULL" types the certificate chain must end in a trusted root certificate (the "trustedCerts" field at initialization or certificates marked as trusted in the certificate cache). If the root certificate is not trusted, or a certificate needed to build the chain is missing (the "expectedCerts" field), the status of the signature is "INDETERMINATE". A root certificate that is not trusted is reported by the warning "THE ROOT CERTIFICATE IS NOT TRUSTED" (the "warnings" field).

Certificate status data (the same rules for VERIFY, VERIFY_CERT and the certificate check before signing):

- An OCSP response counts only if it is about this certificate of this issuer (CertID: hashes of the issuer name and key, the serial number), its signature is valid and the responder is authorized (RFC 6960, 4.2.2.2): the issuer of the certificate itself or a delegated responder with the extended key usage id-kp-OCSPSigning whose certificate is issued by the same key that signed the certificate being checked. If the certificate of a delegated responder has the keyUsage extension, it must have the digitalSignature or the nonRepudiation bit (RFC 5280, 4.2.1.12). A response from a responder issued by another key (even of the same CA) does not count.
- A CRL counts if its issuer (name) is the issuer of the certificate and its signer has a certificate with that name, the cRLSign bit of keyUsage and a path to the same root certificate (RFC 5280, 6.3.3 f). Delegated CRL signers (another key of the same CA) are supported. If the certificate has a path to a trust anchor, a CRL of another key counts only when the path of its signer leads to a trust anchor too: a CRL signed with a key whose path ends at a certificate that is not trusted is not used.
- Segmented CRLs (the issuingDistributionPoint extension): a CRL counts only if it covers the segment of the certificate - the distribution point of the CRL is one of the cRLDistributionPoints of the certificate (freshestCRL for a delta CRL), onlyContainsUserCerts/onlyContainsCACerts match the certificate. Indirect CRLs (indirectCRL) and CRLs for some revocation reasons only (onlySomeReasons) are not supported. The CRL cache keeps the freshest CRL of every segment.
- A downloaded CRL gets into the cache only after its signer is checked (as in the ADD_CRL method).
- A revocation after the best signature time ("bestSignatureTime") does not invalidate the signature: the same for an OCSP response (revocation time "revocationTime") and for a CRL. The revocation time is the date the CA revoked the certificate (revocationDate). The invalidity date (invalidityDate) does not change the status; when it is not later than the best signature time and the revocation is later, the "warnings" field has the warning "THE KEY OF THE SIGNER MAY BE COMPROMISED BEFORE THE SIGNING (INVALIDITY DATE)".
- A suspended certificate (certificateHold) gives the status INDETERMINATE and the warning "THE CERTIFICATE IS SUSPENDED (CERTIFICATE HOLD)": it may become valid again. In the report of the type "FULL-ETSI" the reason is "TRY_LATER" for any policy (ETSI EN 319 102-1, 5.2.6.4, 5.5.4).
- Of several known status data the ones issued last count (ETSI EN 319 102-1, 5.2.6.4). If the newest known CRL is out of date, a new one is downloaded first. If the data brought by the signature are issued before the best signature time, newer ones are asked for when the network is allowed; if they are not obtained, the data of the signature count and the warning is "NEWER REVOCATION DATA THAN THE SIGNATURE HAS IS NOT OBTAINED". For the certificate of a time-stamping service whose time-stamp is used the present status is looked for: who has the key of the service can make a time-stamp of any time (RFC 3161, section 4). When the network is allowed, newer data are asked for when the data of the signature are issued earlier than "ocsp.maxFreshness" seconds before the validation (for the type "FULL-ETSI" with a policy that gives "revocationFreshness" above zero - earlier than that number); without the network the warning is given when the data of the signature about the service are not in force any more (their next update time has passed, for an OCSP response without it - "ocsp.maxFreshness" seconds since it was issued). The status of the signature does not change; for the policy "EtsiStrict" see the field "tsaTrust" of the VALIDATION_POLICY structure.
- A CRL signed with another key of the same CA is used when there is no CRL of the key the certificate is signed with; the warning is "THE STATUS IS BY A CRL SIGNED WITH ANOTHER KEY OF THE CA". An entry about a revocation or a suspension in such a CRL issued later than the other data always counts.
- The address of the delta CRL is taken from the freshestCRL extension of the certificate and, if there is none, from the full CRL. The entry removeFromCRL lifts a suspension but not a revocation for another reason.
- A compromise is of the key, not of one certificate. If the key of a CA has a certificate revoked with the reason keyCompromise or cACompromise, a signature by another certificate of the same key that is in force is accepted only when an acceptable time-stamp proves that it was made before the date of that revocation. Otherwise the result is "INDETERMINATE" ("REVOKED_CA_NO_POE", "CA_KEY_COMPROMISED") with the warning "ANOTHER CERTIFICATE OF THE KEY OF A CA IS REVOKED: THE KEY IS COMPROMISED". The time-stamps of a TSA certified by this key do not count. If the certificate of the CA is trusted itself, the result does not change, there is only the warning. Only the certificates of the key that have a path to a trust anchor tell of the key: a certificate with the key of the CA issued by anybody else and a CRL of its issuer do not change the result.
- The VERIFY method asks the network for status data (a CRL, an OCSP response) only for a certification path that reaches a trust anchor - a trusted certificate, also one trusted by a trusted list at the time the path is built for - and in which the signature of every certificate is verified with the key of the next one. For a path without a trust anchor - of the signer, of the service of a time-stamp, of an OCSP responder or of a CRL issuer - the addresses its certificates name are not asked: the status is determined by the data of the document and of the caches (the CRL cache, an OCSP response kept for the certificate from a request already made). The status of such a signature is "INDETERMINATE" (a root certificate that is not trusted is reported by the warning "THE ROOT CERTIFICATE IS NOT TRUSTED", a certificate that is missing - by the "expectedCerts" field); a revocation these data tell of counts as usual. An application that needs the status of such a certificate obtains the data itself (the VERIFY_CERT, CERT_STATUS_BY_OCSP and ADD_CRL methods) or gives the trust anchor. The rule is of the VERIFY method: SIGN, AUGMENT_CMS, VERIFY_CERT and CERT_STATUS_BY_OCSP ask for the data whatever the path is.
- An address of a CRL or of an OCSP responder that did not respond is asked once in one VERIFY call, whatever the number of the signatures and the time-stamps of the document, and is not asked again for 10 minutes if the status is determined by the data already known (the library remembers up to 1000 such addresses of up to 2048 characters). The downloads of CRLs into one CRL cache (of a session, or of the shared memory its sessions use) wait for one of the 64 mutexes of the cache; the mutex is chosen by the authority key identifier of the certificate. So a CRL of one key of a CA is downloaded by one thread and the others wait for it, and the downloads for two different keys that fall to one mutex wait for each other too. The one that waited does not ask the address that did not respond in the meantime.
- When an OCSP responder does not know the certificate ("unknown") or its response cannot be used, the status is determined by a CRL, and without one it is INDETERMINATE. Of several OCSP responses in a signature the newest acceptable one counts.
- The noRevAvail extension (RFC 9608) counts only in an end-entity certificate without CRL and OCSP addresses; in another certificate it is not allowed and the status is determined as usual.
- The name and policy constraints of CA certificates (nameConstraints, policyConstraints, inhibitAnyPolicy, policyMappings; RFC 5280, 6.1) are checked for the whole chain. When a CA has several certificates of one key, the one that leads to a trusted certificate by a chain without violations is used.
- The value of pathLenConstraint must not be negative (RFC 5280, 4.2.1.9): a certificate where it is negative or greater than 2147483647 is not decoded (the error INVALID_STRUCT) and is not used.

The signature format is determined by the attributes present: CAdES is a signature with the signingCertificateV2 or signingCertificate (ESS v1, SHA-1 hash) attribute, whatever the type of the signer identifier (issuerAndSerialNumber or subjectKeyIdentifier), otherwise CMS. Then: "CAdES-T" - a signature time-stamp is present (the content time-stamp is optional); "CAdES-C" - certificateRefs and revocationRefs are present; "CAdES-XL" ("CAdES-LT") - certValues and revocationValues are present (with or without the references); "CAdES-A" ("CAdES-LTA") - an archive time-stamp is present. For the types "FULL" and "FULL-ETSI" the levels "CAdES-B-LT" and "CAdES-B-LTA" (for XML documents - "XAdES-B-LT", "XAdES-B-LTA", "XAdES-LT", "XAdES-A") are named only when the signature itself has the validation data of all the certificates, also of the certificate of the service of every time-stamp - of one that is not used as well (ETSI EN 319 122-1, 5.5.3; ETSI EN 319 132-1, 6.3, x); otherwise the level with a time-stamp is named ("CAdES-T", "XAdES-B-T", "XAdES-T").

The signer certificate in the signingCertificateV2/signingCertificate attribute is identified by the first entry: its hash must match the signer certificate. If issuerSerial names another issuer or number, a warning tells of it. If the signer is identified by subjectKeyIdentifier and the cache holds several certificates of this key (for example, re-issued by another CA on the same key), the certificate the signingCertificateV2/signingCertificate attribute points to is used, without it the certificate included in the signature. In the same way, among several issuer certificates with the same key identifier the one whose key signed the certificate is used.

The digest algorithm of an Ed448 signature (the digestAlgorithm field) is SHAKE256 with the output of 512 bits; both ways to write it are accepted: id-shake256-len with the parameter 512 (RFC 8419, 3.1) and id-shake256 without parameters (RFC 8702, 3.1). With another parameter of id-shake256-len the status of the signature is "INDETERMINATE" (UNSUPPORTED_ALG).

If the signer certificate has the extended key usage id-kp-timeStamping or id-kp-OCSPSigning (RFC 5280, 4.2.1.12), the status of the signature is "INDETERMINATE" with the warning "THE KEY PURPOSE OF THE SIGNER CERTIFICATE IS TIME-STAMPING OR OCSP SIGNING", in a FULL-ETSI report – CHAIN_CONSTRAINTS_FAILURE. The exception is a signature of a content of the type TSTInfo by a certificate with id-kp-timeStamping: a time-stamp token (RFC 3161) given as a document. Other values of the extended key usage do not change the result.

To simplify the analysis of the signature validation results, the result fields "validSignatures", "validDigests" and "bestSignatureTime" can be used. The "bestSignatureTime" field contains the best trusted signature time: the time of the earliest acceptable time-stamp, of the signature ("signatureTS.genTime") or an archive one ("archiveTS.genTime"), without them the validation time. The "signingTime" attribute is claimed by the signer, so it is only reported and not used as the signature time; the content time-stamp proves the time of the data, not of the signature: the signature was made after it. If the content time-stamp is later than the revocation or the expiration of the signer certificate, the result is "TOTAL-FAILED" with the warning "THE SIGNATURE WAS MADE AFTER THE REVOCATION OF THE CERTIFICATE (CONTENT TIME-STAMP)" or "THE SIGNATURE WAS MADE AFTER THE EXPIRATION OF THE CERTIFICATE (CONTENT TIME-STAMP)" (ETSI EN 319 102-1, 5.3.4).

The certificates and the CRLs of the documents that are verified do not get into the caches or onto the disk: they count for their document only. The CERT_INFO, GET_CERT, VERIFY_CERT and CRL_INFO methods find them by the identifier from the response while the library remembers the document: the last 1000 documents of up to 32 MB in total. LIST_CERTS and LIST_CRLS do not return them; REMOVE_CERT without a certificate releases them too. The data obtained from the network are kept in the caches.

Every time-stamp is validated separately, as a signature of its own by the time-stamping service: the hash, the signature, whether the certificate of the service is the one the time-stamp names (the signingCertificate or signingCertificateV2 attribute, RFC 5816), and for the types "CHAIN", "FULL" and "FULL-ETSI" also the chain and the status of this certificate at the time of the time-stamp (the "statusCertificate" field). A time-stamp that does not pass is not used, as if it were absent, and does not make the signature invalid: the "warnings" field has a warning, for example "THE SIGNATURE TIME-STAMP IS NOT USED: THE TSA CERTIFICATE IS REVOKED" (ETSI EN 319 102-1, 5.5.4, 5.6.3.4). The certificate of the service has the extended key usage id-kp-timeStamping (RFC 3161, 2.3) and, if it has the keyUsage extension, the digitalSignature or the nonRepudiation bit (RFC 5280, 4.2.1.12); otherwise the reason in the warning is "THE TSA CERTIFICATE HAS NO TIME-STAMPING KEY PURPOSE". An acceptable signature time-stamp is needed to augment a signature to B-LT and B-LTA (the AUGMENT_CMS method).

When the "CHAIN" or "FULL" validation type is used, the "certificateChain" field stores information about the certificate chain (an array of CERT_CHAIN_INFO records).

If a certificate is missing for validation, the information for finding it is stored in the "expectedCerts" field (an array of EXPECTED_CERT_INFO records).

If a CRL is missing to determine the certificate status, the information for finding it is stored in the "expectedCrls" field (an array of EXPECTED_CRL_INFO records).

The "warnings" field contains warnings about the signature validation result (an array of text strings). With the validation type "STRUCT" it always has the warning "THE CERTIFICATE CHAIN AND THE REVOCATION STATUS ARE NOT CHECKED (VALIDATION TYPE STRUCT)", with the type "CHAIN" - "THE REVOCATION STATUS OF THE CERTIFICATES IS NOT CHECKED (VALIDATION TYPE CHAIN)": the status of a signature of these types does not take into account what they do not check. If the signature time-stamp is earlier than the content time-stamp (given the accuracy and the ordering field, RFC 3161, 2.4.2), the result is INDETERMINATE with the warning "THE ORDER OF THE TIME-STAMPS IS NOT KEPT" (ETSI EN 319 102-1, 5.5.4 4) e)). The order of the archive time-stamps does not change the result, the warning "THE ORDER OF THE ARCHIVE TIME-STAMPS IS NOT KEPT" tells it is not kept.

The order of the time-stamps is checked with their accuracy (the accuracy field). A token without this field is taken with the accuracy of the "timeStampOrderTolerance" parameter of the INIT method (seconds, default 0): "the accuracy may be available through other means" (RFC 3161, 2.4.2), "unless stated differently by the signature validation constraints" (ETSI EN 319 102-1, 5.5.4 4) e)). The attributes of a signature that cannot be decoded are not used, the signature is validated as if they were not present (ETSI EN 319 102-1, 5.2.8.4.1), with a warning in "warnings", for example "THE CERTIFICATE REFERENCES ARE NOT DECODED AND ARE NOT USED", "THE REVOCATION VALUES ARE NOT DECODED AND ARE NOT USED" or "THE SIGNING TIME IS NOT DECODED AND IS NOT USED" (such references are, for example, in the IIT signatures of 2019-2020, where IssuerSerial.issuer is a Name instead of GeneralNames).

Other warnings about a result they do not change: "THE DELTA CRL IS NOT OBTAINED, THE STATUS IS BY THE FULL CRL" - the CA issues delta CRLs, only the full one is obtained; "THE SIGNING CERTIFICATE ATTRIBUTE HAS ANOTHER ISSUER OR SERIAL NUMBER THAN THE CERTIFICATE" - the hash of the certificate in the attribute is right, the issuer or the serial number there is another one; "THE SIGNATURE HAS TOO MANY TIME-STAMPS, NOT ALL OF THEM ARE USED" - the first 200 time-stamps of each kind are taken; "SOME OF THE CERTIFICATE REFERENCES ARE NOT VERIFIED" - the signature has references to certificates that cannot be compared; "A CERTIFICATE OF THE CHAIN IS NOT YET VALID" - the validity period of the certificate has not begun by the validation time; "THE REVOCATION DATA IS ISSUED AFTER THE EXPIRATION OF THE CERTIFICATE OF ITS ISSUER" - the revocation data are signed after the certificate of their issuer expired (the validity period of another certificate of the same key counts if that certificate has a path to a trust anchor); "THE HASH ALGORITHM OF THE HASH INDEX OF AN ARCHIVE TIME-STAMP DIFFERS FROM THE ONE OF ITS MESSAGE IMPRINT" - the hash algorithm of the ats-hash-index-v3 attribute of an archive time-stamp is not the one of its message imprint (ETSI EN 319 122-1, 5.5.2), the time-stamp is used; "A COUNTERSIGNATURE IS NOT VERIFIED" - the CMS signature has a countersignature (the countersignature attribute, RFC 5652, 11.4), it is not verified and does not change the result (ETSI EN 319 102-1, 5.2.8.4.2.6); "THE NEXT UPDATE TIME OF THE TRUSTED LIST OF A TRUST ANCHOR IS PASSED" - the trust anchor of the signer, or of the service of a time-stamp that is used, is a certificate that a trusted list (not the "certCache.trustedCerts" parameter of the INIT method) makes trusted, and the next update time of that list is passed (ETSI TS 119 612, 5.3.15; ETSI TS 119 615, PRO-4.2.4-10). The warning "THE GIVEN DIGEST IS OF ANOTHER ALGORITHM THAN THE SIGNATURE" explains the result INDETERMINATE: the data are given by their hash of another algorithm.

### Trusted lists and the speed of validation

Trusted lists (the "trustListCache" parameter of the INIT method, the ADD_TRUST_LIST method) are not mandatory, but recommended for signature validation. OCSP responders that are services of a trusted list (for Ukrainian providers - TL-UA-DSTU, the service type National-Certstatus/OCSP) need no status of their own, neither when a signature is validated nor when it is made: the library does not look for it and does not download the CRLs of the providers for it. Without trusted lists the status of the certificate of a responder is determined by OCSP or by CRL (RFC 6960, 4.2.2.2.1); the CRL of a provider may be of tens of megabytes, and for old keys of a provider no longer available, and then the result is INDETERMINATE with the warning "THE STATUS OF THE OCSP RESPONDER IS NOT DETERMINED".

A trusted list also recognizes an OCSP responder whose certificate is issued by another key of the CA (for example, by the new key of a provider for the certificates issued by the old one). RFC 6960, 4.2.2.2 requires for a delegated responder the same key as for the certificate being checked, but allows a local configuration of the authority of a responder (item 1); ETSI TS 119 612, 5.5.1.1 requires a responder with no path to the key of the CA to be listed as a service of its own. The library recognizes such a responder if: its certificate is an OCSP service of a list provided at the time producedAt; the CA service of the certificate being checked (or of the first of its issuers that is a service of a list) and the service of the responder belong to the same provider of the same list - by the registration identifier from TSPTradeName, without it - by the name; the certificate of the responder is issued by a CA service of the same provider. The result of the signature does not change, and the warning "THE OCSP RESPONDER IS AUTHORIZED BY A TRUSTED LIST, NOT BY THE KEY OF THE CA" and the field responderByTrustList show that the responder is recognized this way. If TSPTradeName of the provider has a registration identifier, it must be equal to the organizationIdentifier attribute (ETSI EN 319 412-1, 5.1.4) of the subject field of the certificates of the responder, of the CA service and of the issuer of the responder, where this attribute is present. Such recognition is turned off by the parameter "trustListOcspResponders": false of the INIT method; then, as without trusted lists, the signature of the response of such a responder is INVALID, validateByOCSP has the field responderNotAuthorized, and the warning is "THE OCSP RESPONDER IS NOT AUTHORIZED FOR THE CA OF THE CERTIFICATE".

An OCSP response signed by the very certificate it is about does not determine the status of this certificate: other revocation data are used, and the warning is "THE OCSP RESPONSE IS SIGNED BY THE CERTIFICATE IT IS ABOUT AND PROVES NOTHING".

During full signature validation, the following logic is used to determine the certificate status:
| Signature formats        | Description                                                     |
| ------------------------ | --------------------------------------------------------------- |
| "CAdES-BES",             | The OCSP service is used first; if the online status cannot be  |
| "CAdES-T"                | determined, the CRL is used                                     |
| "CAdES-C",               | The CRL is used first; if the CRL cannot be obtained, the       |
| "CAdES-XL",<br>"CAdES-A",<br>"CAdES-B-LT",<br>"CAdES-B-LTA" | OCSP service is used                                            |

To forbid the use of the OCSP service, the "options.onlyCrl" parameter must be set to true (default — as "validationByCrl" at initialization) or the library must be initialized with the "validationByCrl" parameter set to true. The "options.onlyCrl" parameter has higher priority than the (global) "validationByCrl".

Validating a RAW-format signature requires more parameters:

1. the "signParams" field contains the signature parameters ("signAlgo" - mandatory);

2. the "signerPubkey" field contains the parameters of the signer's public key;

3. the "signature.content" field contains the original data.

### Signature of an XML document (XAdES)

The "signature.bytes" field may contain an XML document with XAdES (ETSI EN 319 132-1) or XML Signature signatures. The encoding of the document is UTF-8, US-ASCII or windows-1251, for another one the error NOT_SUPPORTED is returned. All the signatures of the document are validated except the countersignatures (the CounterSignature property): they are reported by the warning "A COUNTERSIGNATURE IS NOT VERIFIED".

What exactly is signed is shown by the "references" field of every signature (an array of XML_REFERENCE records), there is no "content" field in the response. The application must take the signed data from the "bytes" field of a record: these are the very octets whose hash is signed, after all the transforms. An element found in the document by its name or identifier may be another one, and what is not in "bytes" is not signed.

- The data outside of the document (a detached signature) are given by the "signature.content" field, when there is one external reference, or by the "signature.references" array: the name "uri", as in the signature, and the data. If the data of a reference are not given, the status of the signature is "INDETERMINATE" ("SIGNED_DATA_NOT_FOUND"). Given data that no signature names are reported by the warning "THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED".
- The data named by a signed ds:Manifest (a reference of the type http://www.w3.org/2000/09/xmldsig#Manifest) are verified together with the references of the signature, their records have the "inManifest" field. A ds:Manifest signed without this type is an ordinary element: its entries are not verified, which is reported by the warning "THE REFERENCES OF A MANIFEST ARE NOT VERIFIED".
- A signature that refers only to its own ds:KeyInfo and SignedProperties signs no data: the status is "INDETERMINATE" ("SIGNED_DATA_NOT_FOUND").
- When the transforms leave nothing of the document, the "scope" field is "NONE" and the warning is "THE TRANSFORMS OF A REFERENCE LEAVE NOTHING OF THE DOCUMENT: IT IS NOT SIGNED".
- The supported transforms are Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization, enveloped-signature, base64, and also XPath and XPath Filter 2.0 that exclude signatures. Other XPath expressions, XSLT and Canonical XML 1.1 of an element that inherits xml:base are not supported: the status of the signature is "INDETERMINATE", the warning "A REFERENCE IS NOT VERIFIED, IS NOT SUPPORTED: ..." names the transform, for the type "FULL-ETSI" the reason is "CUSTOM".
- The enveloped-signature transform removes the ds:Signature element the reference belongs to. When the reference names an element inside this very signature (for example, its ds:Object), that element itself is hashed — EU DSS does the same; by the text of XML Signature (6.6.4) the node-set is empty in that case. The "bytes" field shows the signed octets.
- If several elements have the identifier a signature refers to, the status is "TOTAL-FAILED" ("FORMAT_FAILURE").
- The signing certificate is the one whose hash is in the SigningCertificateV2 or SigningCertificate property; it is looked for in ds:KeyInfo, in CertificateValues and in the certificate cache. The property may name several certificates: the signing one is the one whose key verifies the signature, and if there is none, the first one (ETSI EN 319 132-1, 5.2.2). If it is not found, the status is "INDETERMINATE" ("NO_SIGNING_CERTIFICATE_FOUND"). Without this property the signer is identified by the certificate of ds:KeyInfo whose key verifies the signature; if ds:KeyInfo is not signed, the warning is "THE SIGNATURE HAS NO SIGNED REFERENCE TO THE SIGNING CERTIFICATE".
- A property that cannot be decoded is taken as absent, which is reported by a warning (ETSI EN 319 102-1, 5.2.8.4.1): a certificate, a CRL or an OCSP response of the validation data, the signing time, IssuerSerialV2, a reference to a CA certificate.
- The time-stamps ArchiveTimeStamp with Include elements (the distributed case, ETSI EN 319 132-1, 5.5.2.4), ArchiveTimeStamp of the namespace v1.3.2, SigAndRefsTimeStamp(V2) and RefsOnlyTimeStamp(V2) are not verified and are not used, each is reported by a warning.
- A signature may have up to 1000 references together with the entries of ds:Manifest and up to 500 time-stamps, else its status is "INDETERMINATE" with the error NOT_SUPPORTED. All the signatures of a document together may have up to 20000 references. The amount of data that are canonicalized and hashed for all the signatures and time-stamps is limited to 256 MB and 256 more sizes of the document and of the external data that are transformed; the same data are counted once. The references and the time-stamps over these limits are not verified, the warning contains "THE SIGNATURES OF THE DOCUMENT HAVE MORE THAN 20000 REFERENCES" or "THE DOCUMENT IS TO BE HASHED TOO MANY TIMES". Up to 16 MB and 8 more sizes of the document of signed data are returned in the response, the same data once (the "sameDataAs" field).
- A document may have up to 1000 signatures and one more for every 1024 octets of its size; countersignatures are not counted. For a document with more signatures the error NOT_SUPPORTED is returned (also by the methods SIGN, BUILD_XADES_2PASS and AUGMENT_XADES).
- The size of an XML document is up to 64 MB, else the error NOT_SUPPORTED is returned. Every node of the tree of the document (an element, a piece of text, a comment, a processing instruction) takes about 250 octets of memory, however small it is in the document, so a document of small elements needs tens of times more memory than its size. An application that takes documents from outside may set its own, smaller limit of the size.
- The value of an element of a signature (ds:SignatureValue, ds:DigestValue, ds:X509Certificate, the values of the properties) is its text: the comments and processing instructions inside a value are not a part of it (XML Schema Part 1, 3.1.4). A value with a child element is not read.
- Warnings about what is signed: "THE TRANSFORMS OF A REFERENCE LEAVE NOTHING OF THE ELEMENT: IT IS NOT SIGNED" - the element the reference names is removed by the transforms; "ONLY THE TEXT OF WHAT A REFERENCE NAMES IS SIGNED, WITHOUT THE ELEMENTS (BASE64)" - the base64 transform takes the text only, the elements are not signed. Warnings about the structure of the signature: "THE SIGNATURE HAS MORE THAN ONE ELEMENT QualifyingProperties", "THE TARGET OF THE QUALIFYING PROPERTIES IS NOT THE SIGNATURE", "THE REFERENCE TO THE SIGNED PROPERTIES IS NOT TO THE ONES OF THIS SIGNATURE".

The name of the format of an XML signature (the "signatureFormat" field):

| **Name** | **Description** |
| --- | --- |
| "XAdES-B-B" | The mandatory properties of the B-B level are present (ETSI EN 319 132-1, 6.3): SigningTime, SigningCertificateV2, the type of the reference to SignedProperties, DataObjectFormat with MimeType for every signed object (for a ds:Manifest — for itself or for all the data it names), the signing certificate in ds:KeyInfo. The SigningCertificate property, which this clause does not allow, is accepted in place of SigningCertificateV2 |
| "XAdES-B-T",<br>"XAdES-B-LT",<br>"XAdES-B-LTA" | The same, with a signature timestamp, validation data, an archive timestamp |
| "XAdES-BES",<br>"XAdES-T",<br>"XAdES-LT", "XAdES-A" | The same levels of a signature without at least one of the mandatory properties; a reference to the signing certificate is present, or ds:KeyInfo is signed |
| "XMLDSig" | The properties are not signed, or the signature has no reference to the signing certificate and ds:KeyInfo is not signed |

### Structure of the parameters field in the request

| **Field name** | **Type**                 | **Description**                                        |
| -------------- | ------------------------ | ---------------------------------------------------- |
| signature      | Object<br>SIGNATURE_DATA | SIGNATURE_DATA structure containing the signed data  |
| signParams     | Object<br>SIGN_PARAMS    | Set of signature parameters. Conditionally optional  |
| signerPubkey   | Object<br>SIGNER_PUBKEY  | Set of signer parameters.<br>Conditionally optional  |
| options        | Object<br>OPTION_PARAMS  | Set of additional parameters. Optional               |
| returnContent  | Boolean                  | Return the signed data in the response.<br>Optional, defaults to true |

### Structure of SIGNATURE_DATA

| **Field name** | **Type** | **Description**                                                                                                          |
| -------------- | ------- | --------------------------------------------------------------------------------------------------------------------- |
| bytes          | Base64  | Signed data                                                                                                             |
| content        | Base64  | Original data. Conditionally optional                                                                                   |
| file           | String  | File that stores the signature data                                                                                     |
| ptr            | Hex     | Pointer to the memory where the signature data is stored.<br>The pointer size depends on the hardware-software<br>platform |
| size           | Integer | Number of bytes of signature data                                                                                       |
| isDigest       | Boolean | If set to true, the content field contains the hash<br>of the data (with "file" or "ptr" - the error<br>INVALID_PARAMETER). Defaults to false |
| digestAlgo     | OID     | For "isDigest": the algorithm of the hash in the content field.<br>Without it the algorithm is told by the length of the hash. A<br>hash of another algorithm than the one of the signature is not<br>compared: the result is INDETERMINATE. Optional |
| references     | Object[] | The data of a detached signature of an XML document: "uri" (String) — the<br>name of the data in the signature, "bytes" (Base64), "file" or "ptr" and<br>"size" — the data, "isDigest" (Boolean) — the bytes field contains the<br>hash, "digestAlgo" (OID) — the algorithm of this hash, as above. Optional |

### Structure of SIGN_PARAMS

| **Field name** | **Type** | **Description**                 |
| -------------- | ------- | ------------------------------- |
| signAlgo       | OID     | Signature algorithm identifier  |
| digestAlgo     | OID     | Digest algorithm identifier for the RSASSA-PSS signature<br>algorithm ("1.2.840.113549.1.1.10").<br>Optional, SHA-256 by default |

### Structure of SIGNER_PUBKEY

| **Field name** | **Type** | **Description**                                                                                                            |
| -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------ |
| certificate    | Base64  | Signer's certificate. Optional                                                                                            |
| certId         | Base64  | Identifier of the signer's certificate. Optional                                                                          |
| spki           | Base64  | Signer's public key with key parameters,<br>a SubjectPublicKeyInfo structure per the “x.509” standard.<br>Optional        |

### Structure of OPTION_PARAMS

| **Field name**        | **Type** | **Description**                                                                                                                                                   |
| --------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| validationType        | String  | Signature validation type:<br>"STRUCT", "CHAIN", "FULL", "FULL-ETSI".<br>Optional, defaults to "STRUCT"                                                                       |
| validationPolicy      | String,<br>Object<br>VALIDATION_POLICY | Validation policy for the type "FULL-ETSI": a name<br>("UkraineDefault", "EtsiStrict") or a VALIDATION_POLICY object.<br>Optional, defaults to the policy of the "validationPolicy"<br>parameter of the INIT method, and without it to "UkraineDefault" |
| verifySignerInfoIndex | Integer | Verify an individual user (the first index<br>equals 0). If the index equals -1, all<br>users are verified.<br>Optional, defaults to -1                          |
| proofOfExistenceTime | String | The type "FULL-ETSI": the time ("YYYY-MM-DD hh:mm:ss", UTC) the<br>application attests the signature with all its objects existed<br>at (a proof of existence given as an input, ETSI EN 319 102-1,<br>5.6.3). The best signature time is determined starting from it,<br>and the past validation uses it. Optional |
| onlyCrl               | Boolean | Use CRLs exclusively. Optional, defaults to<br>"validationByCrl" of the initialization                                                                           |
| checkCriticalExtensions | Boolean | A certificate with an unknown critical extension is unusable<br>(RFC 5280, 4.2). Optional, defaults to false                                                   |
| caRemovesExpiredCerts | Boolean | The CAs remove the expired certificates from their revocation<br>data (RFC 5280, 3.3): data issued after a certificate expired<br>does not prove it is not revoked, except data whose issuer keeps the<br>status of such certificates since a date not later than the expiry:<br>the data itself tells it (expiredCertsOnCRL in a CRL, ArchiveCutoff<br>in an OCSP response) or a trusted list does<br>(ExpiredCertsRevocationInfo, ETSI TS 119 612, 5.5.9.1).<br>Optional, defaults to false (the CAs keep the status of such<br>certificates) |

Depending on the format of the signed data, the structure of the result field in the response differs.

### Structure of the result field in the response for validation of signed data in “CMS/CAdES” format

| **Field name** | **Type**                     | **Description**                                                        |
| -------------- | ---------------------------- | ---------------------------------------------------------------------- |
| content        | Object<br>CONTENT_INFO       | CONTENT_INFO structure                                                 |
| certIds        | Base64[]                     | Array of identifiers of certificates present in the<br>signed data     |
| signatureInfos | Object[]<br>SIGNATURE_INFO[] | Array of information for each signature                                |

### Structure of the result field in the response for validation of signed data in “RAW” format

| **Field name**  | **Type** | **Description**                                                |
| --------------- | ------- | ------------------------------------------------------------ |
| statusSignature | String  | Electronic signature status:<br>"VALID", "INVALID", "FAILED" |

### Structure of CONTENT_INFO

| **Field name** | **Type** | **Description**                |
| -------------- | ------- | --------------------------------- |
| type           | OID     | Data type identifier              |
| bytes          | Base64  | Encapsulated data. Optional       |

### Structure of SIGNATURE_INFO

| **Field name**      | **Type** | **Description**                                                                                                           |
| ------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------- |
| signerCertId        | Base64  | Identifier of the signer's certificate.<br>Optional                                                                      |
| signatureFormat     | String  | CMS/CAdES signature format:<br>"CMS", "CAdES-BES", "CAdES-T", "CAdES-C",<br>"CAdES-XL", "CAdES-A", "CAdES-B-LT", "CAdES-B-LTA";<br>of an XML document — see «Signature of an XML document (XAdES)» |
| status              | String  | Signed data status:<br>"UNDEFINED", "INDETERMINATE", "TOTAL-FAILED",<br>"TOTAL-VALID"                                    |
| validSignatures     | Boolean | All cryptographic signatures related to the<br>signature format structure are valid                                      |
| validDigests        | Boolean | All hashes related to the signature format<br>structure are valid                                                        |
| bestSignatureTime   | Time    | Best signature time                                                                                                      |
| signAlgo            | OID     | Signature algorithm identifier                                                                                           |
| statusSignature     | String  | Electronic signature status:<br>"UNDEFINED", "INDETERMINATE", "FAILED",<br>"INVALID", "VALID WITHOUT KEYUSAGE", "VALID"  |
| digestAlgo          | OID     | Data hash algorithm identifier                                                                                           |
| statusMessageDigest | String  | Data digest status:<br>"UNDEFINED", "INDETERMINATE", "FAILED",<br>"INVALID", "VALID"                                     |
| signingTime         | Time    | Local signing time. Optional — present<br>if the signed data has the corresponding attribute                             |
| signaturePolicy       | Object<br>SIGN_POLICY_INFO        | Signature policy. Optional — present if<br>the signed data has the corresponding attribute                                                                                                                            |
| statusEssCert         | String                            | Status of the signer certificate identification<br>(optional):<br>"UNDEFINED", "NOT PRESENT", "INDETERMINATE",<br>"FAILED", "INVALID", "VALID"                                                                        |
| contentTS             | Object<br>TIMESTAMP_INFO          | Content timestamp; of several acceptable ones —<br>the latest. Optional —<br>present if the signed data has the corresponding<br>attribute                                                                                                                        |
| contentTimeStamps     | Object[]<br>TIMESTAMP_INFO[]      | All the content timestamps. Optional — present if there<br>is more than one |
| signatureTS           | Object<br>TIMESTAMP_INFO          | Signature timestamp; of several acceptable ones —<br>the earliest. Optional —<br>present if the signed data has the corresponding<br>attribute                                                                                                                      |
| signatureTimeStamps   | Object[]<br>TIMESTAMP_INFO[]      | All the signature timestamps. Optional — present if there<br>is more than one |
| statusCertificateRefs | String                            | Status of the references to all certificates in the<br>certificateRefs attribute (present in the signature formats<br>"CAdES-C", "CAdES-XL" and "CAdES-A"):<br>"UNDEFINED", "NOT PRESENT", "INDETERMINATE",<br>"FAILED", "INVALID", "VALID" |
| certificateRefs       | Object[]<br>CERT_REF_INFO[]       | Array of references to all certificates in the<br>certificateRefs attribute. Optional — present if<br>the signature has the corresponding attribute                                                                  |
| certValues            | Base64[]                          | Array of identifiers of certificates present in the<br>certValues attribute (present in the signature formats<br>"CAdES-XL" and "CAdES-A"). Optional                                                                 |
| revocationRefs        | Object[]<br>REVOCATION_REF_INFO[] | Array of references to all revocation elements in the<br>revocationRefs attribute (present in the signature formats<br>"CAdES-C", "CAdES-XL" and "CAdES-A"). Optional                                                 |
| archiveTS             | Object<br>TIMESTAMP_INFO          | Archive timestamp (the first). Optional — present<br>if the signed data has the corresponding attribute                                                                                                               |
| archiveTimeStamps     | Object[]<br>TIMESTAMP_INFO[]      | All the archive timestamps from the earliest one<br>(re-archiving). Optional — present if there is more than one                                                                                               |
| signedAttributes      | Object[]<br>ATTRIBUTE_PARAMS[]    | Array of attributes stored in the<br>signedAttributes field                                                                                                                                                           |
| unsignedAttributes    | Object[]<br>ATTRIBUTE_PARAMS[]    | Array of attributes stored in the<br>unsignedAttributes field. Optional                                                                                                                                               |
| references            | Object[]<br>XML_REFERENCE[]       | What is signed in an XML document.<br>Optional — present for a signature of an XML document |
| certificateChain      | Object[]<br>CERT_CHAIN_INFO[]     | Array of certificate chain validation results.<br>Optional — present when the signature validation<br>type is "CHAIN" or "FULL"                                                                                       |
| expectedCerts         | Object[]<br>EXPECTED_CERT_INFO[]  | Array of information about a certificate required<br>for signature validation. Optional                                                                                                                               |
| expectedCrls          | Object[]<br>EXPECTED_CRL_INFO[]   | Array of information about a CRL file required<br>for signature validation. Optional                                                                                                                                  |
| warnings              | String[]                          | Array of warnings about the verification result.<br>Optional                                                                                                                                                          |
| reportError           | String                            | The error the report on this signature is not complete because<br>of. It does not concern the reports on the other signatures.<br>Optional |

### Structure of XML_REFERENCE

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| uri | String | The reference as in the signature (the URI attribute). Optional |
| scope | String | What is named: "DOCUMENT" — the whole document, "ELEMENT" — an<br>element of it, "EXTERNAL" — data outside of the document;<br>"NONE" — the transforms leave nothing of the document, it is<br>not signed |
| element | String | The name of the signed element ("ELEMENT"). Optional |
| inManifest | Boolean | The data are named by a signed ds:Manifest, not by the signature<br>itself. Optional — present with the value true |
| type | String | Type of the reference (the Type attribute). Optional |
| mimeType | String | Type of the data of the DataObjectFormat property. Optional |
| description | String | Description of the data of the DataObjectFormat property. Optional |
| digestAlgo | OID | Hash algorithm identifier |
| digestValue | Base64 | The hash of the data in the signature |
| status | String | Status of the hash: "VALID", "INVALID", "INDETERMINATE" (there are<br>no data, or a transform is not supported), "FAILED", "UNDEFINED" |
| bytes | Base64 | The signed octets after the transforms. Optional — absent for the<br>data outside of the document and when "returnContent" is false |
| sameDataAs | Integer | Instead of "bytes": the index of the record of the "references"<br>array (the first one is 0) with the same data. Optional |

### Structure of the SIGN_POLICY_INFO field

| **Field name** | **Type** | **Description**                |
| -------------- | ------- | ------------------------------ |
| sigPolicyId    | OID     | Signature policy identifier    |

### Structure of TIMESTAMP_INFO

| **Field name**  | **Type** | **Description**                                                                                                                     |
| --------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------- |
| genTime         | Time    | Timestamp value                                                                                                                    |
| policyId        | OID     | TSP policy identifier                                                                                                              |
| hashAlgo        | OID     | Hash algorithm identifier                                                                                                          |
| hashedMessage   | Base64  | Hash value                                                                                                                         |
| statusDigest    | String  | Timestamp value status:<br>"UNDEFINED", "NOT PRESENT", "INDETERMINATE",<br>"FAILED", "INVALID", "VALID"                            |
| statusSignature | String  | Timestamp signature verification status:<br>"UNDEFINED", "NOT PRESENT", "INDETERMINATE",<br>"FAILED", "INVALID", "VALID"           |
| statusCertificate | String | Status of the certificate of the time-stamping service at the<br>time of the timestamp: "VALID" — the timestamp is used,<br>"INVALID", "INDETERMINATE" — it is not. Optional — absent for<br>the validation type "STRUCT" and for a timestamp whose hash or<br>signature does not pass the check |
| signerCertId    | Base64  | Identifier of the timestamp signer's<br>certificate. Optional — present if the certificate<br>is found in the certificate cache    |

### Structure of the CERT_REF_INFO field

| **Field name** | **Type**               | **Description**                                                                             |
| -------------- | --------------------- | ----------------------------------------------------------------------------------------- |
| certHash       | Object<br>HASH_INFO   | Information about the certificate hash                                                    |
| issuer         | Object<br>RDNAME_INFO | Certificate description. Certificate description<br>elements are listed in Appendix E. Optional |
| serialNumber   | Hex                   | Certificate serial number. Optional                                                       |
| status         | String                | Status of the match between the certificate hash and the certificate                      |

### Structure of the HASH_INFO field

| **Field name** | **Type** | **Description**                                                       |
| -------------- | ------- | ------------------------------------------------------------------- |
| hashAlgo       | OID     | Hash algorithm identifier                                            |
| hashAlgoParams | Base64  | Hash algorithm parameters (ASN1 DER<br>encoding). Optional           |
| hashValue      | Base64  | Hash value                                                           |

### Structure of the REVOCATION_REF_INFO field

| **Field name** | **Type**                    | **Description**                                            |
| -------------- | -------------------------- | --------------------------------------------------------- |
| crlIds         | Object<br>CRLID_INFO       | Array of CRL references. Optional                          |
| ocspIds        | Object[]<br>OCSPID_INFO    | Array of references to OCSP responses. Optional            |
| otherRev       | Object<br>ATTRIBUTE_PARAMS | Alternative revocation information.<br>Optional            |

### Structure of the CRLID_INFO field

| **Field name** | **Type**                      | **Description**                   |
| -------------- | ---------------------------- | ------------------------------- |
| crlHash        | Object<br>HASH_INFO          | Information about the CRL hash  |
| crlIdentifier  | Object<br>CRLIDENTIFIER_INFO | CRL identifier. Optional        |

### Structure of the CRLIDENTIFIER_INFO field

| **Field name** | **Type**     | **Description**                                     |
| -------------- | ----------- | ------------------------------------------------ |
| crlIssuer      | Object<br>RDNAME_INFO | CRL description. CRL description elements are listed in<br>Appendix E. Optional |
| crlIssuedTime  | Time        | CRL issue time                                   |
| crlNumber      | Hex         | CRL number. Optional                             |

### Structure of the OCSPID_INFO field

| **Field name** | **Type**                        | **Description**                                     |
| -------------- | ----------------------------- | ----------------------------------------------- |
| ocspIdentifier | Object<br>OCSPIDENTIFIER_INFO | OCSP response identifier                        |
| ocspHash       | Object<br>HASH_INFO           | Information about the OCSP response hash. Optional |

### Structure of the OCSPIDENTIFIER_INFO field

| **Field name** | **Type**                             | **Description**                                                                                                                      |
| -------------- | ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| responderId    | Object<br>RDNAME_INFO<br>or<br>Hex  | Certificate description or key identifier of the OCSP<br>service. Optional. Certificate description<br>elements are listed in Appendix E |
| producedAt     | Time                                | OCSP response creation time                                                                                                          |

### Structure of CERT_CHAIN_INFO

| **Field name**  | **Type**                 | **Description**                                                                               |
| --------------- | ----------------------- | -------------------------------------------------------------------------------------------- |
| subjectCertId   | Base64                  | Certificate identifier                                                                       |
| CN              | String                  | Name of the certificate owner (commonName)                                                   |
| entity          | String                  | Purpose:<br>"UNDEFINED", "SIGNER", "INTERMEDIATE",<br>"CRL", "OCSP", "TSP", "CA", "ROOT"     |
| source          | String                  | Source:<br>"UNDEFINED", "SIGNATURE", "STORE"                                                 |
| validity        | Object<br>CERT_VALIDITY | Certificate validity period                                                                  |
| expired         | Boolean                 | Flag indicating that the certificate has expired                                             |
| selfSigned      | Boolean                 | Flag indicating that the certificate is self-signed                                          |
| trusted         | Boolean                 | Flag indicating that the certificate is trusted                                              |
| issuerCertId    | Base64                  | Identifier of the issuer certificate. Optional                                               |
| statusSignature | String                  | Certificate electronic signature status:<br>"UNDEFINED", "INDETERMINATE", "FAILED",<br>"INVALID", "VALID WITHOUT KEYUSAGE", "VALID" |
| validateByCRL    | Object<br>VALIDATE_BY_CRL_INFO  | Result of verifying the user certificate<br>using a CRL. Optional                        |
| validateByOCSP   | Object<br>VALIDATE_BY_OCSP_INFO | Result of verifying the user certificate<br>using OCSP. Optional                         |
| statusValidation | String                          | Certificate validation status:<br>"UNDEFINED", "NONE", "VALID", "INVALID", "EXPIRED"     |

### Structure of the CERT_VALIDITY field

| **Field name** | **Type** | **Description**                                    |
| -------------- | ------- | -------------------------------------------- |
| notBefore      | Time    | Date from which the certificate becomes valid |
| notAfter       | Time    | Date from which the certificate ceases to be valid |

### Structure of VALIDATE_BY_CRL_INFO

| **Field name**    | **Type** | **Description**                                                                                                                                                                                                                                                              |
| ----------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| crlId             | Base64  | CRL identifier in the CRL cache                                                                                                                                                                                                                                              |
| CN                | String  | Name of the CRL issuer (commonName)                                                                                                                                                                                                                                          |
| thisUpdate        | Time    | Creation time of the current CRL                                                                                                                                                                                                                                             |
| nextUpdate        | Time    | Creation time of the next CRL                                                                                                                                                                                                                                                |
| crlNumber         | Hex     | Sequence number of the CRL issue                                                                                                                                                                                                                                             |
| deltaCrlIndicator | Hex     | Number of the full CRL issue. Optional                                                                                                                                                                                                                                       |
| issuerCertId      | Base64  | Identifier of the issuer certificate. Optional                                                                                                                                                                                                                               |
| statusSignature   | String  | CRL electronic signature status:<br>"UNDEFINED", "INDETERMINATE", "FAILED", "INVALID",<br>"VALID WITHOUT KEYUSAGE", "VALID"                                                                                                                                                  |
| status            | String  | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"                                                                                                                                                                                                             |
| revocationReason  | String  | Revocation reason. The following values are possible:<br>"UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",<br>"AFFILIATION_CHANGED", "SUPERSEDED",<br>"CESSATION_OF_OPERATION", "CERTIFICATE_HOLD",<br>"REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN",<br>"AA_COMPROMISE". Optional |
| revocationTime    | Time    | Revocation time. Optional                                                                                                                                                                                                                                                    |

### Structure of VALIDATE_BY_OCSP_INFO

| **Field name** | **Type** | **Description**                                                                                                                                 |
| -------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| source         | String  | Source:<br>"UNDEFINED", "SIGNATURE", "STORE"                                                                                                  |
| responseStatus | String  | OCSP response status:<br>"UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST",<br>"INTERNAL_ERROR", "TRY_LATER", "SIG_REQUIRED",<br>"UNAUTHORIZED"  |
| producedAt       | Time   | OCSP response creation time                                                                                                                                                                                                                                                  |
| statusSignature  | String | OCSP response electronic signature status:<br>"UNDEFINED", "NOT PRESENT", "INDETERMINATE",<br>"FAILED", "INVALID", "VALID"                                                                                                                                                   |
| signerCertId     | Base64 | Identifier of the OCSP response signer's certificate.<br>Optional                                                                                                                                                                                                            |
| responderByTrustList | Boolean | The responder is recognized by a trusted list (an OCSP service of the same<br>provider as the CA), not by the key of the CA. Optional — present with the value true |
| responderNotAuthorized | Boolean | The signature of the response is right, but the responder is not authorized<br>for the CA of the certificate (RFC 6960, 4.2.2.2); the signature of the<br>response is INVALID. Optional — present with the value true |
| status           | String | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"                                                                                                                                                                                                             |
| thisUpdate       | Time   | Creation time of the current OCSP record                                                                                                                                                                                                                                     |
| nextUpdate       | Time   | Creation time of the next OCSP record. Optional                                                                                                                                                                                                                              |
| revocationReason | String | Revocation reason. The following values are possible:<br>"UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",<br>"AFFILIATION_CHANGED", "SUPERSEDED",<br>"CESSATION_OF_OPERATION", "CERTIFICATE_HOLD",<br>"REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN",<br>"AA_COMPROMISE". Optional |
| revocationTime   | Time   | Revocation time. Optional                                                                                                                                                                                                                                                    |

### Structure of EXPECTED_CERT_INFO

| **Field name** | **Type**                             | **Description**                                                                                                                      |
| -------------- | ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| entity         | String                              | Purpose:<br>"UNDEFINED", "SIGNER", "INTERMEDIATE",<br>"CRL", "OCSP", "TSP", "CA", "ROOT"                                            |
| issuer         | Object<br>RDNAME_INFO               | Certificate description. Certificate description elements<br>are listed in Appendix E. Optional                                     |
| serialNumber   | Hex                                 | Certificate serial number. Optional                                                                                                 |
| keyId          | Hex                                 | Key identifier. Optional                                                                                                            |
| responderId    | Object<br>RDNAME_INFO<br>or<br>Hex  | Certificate description or key identifier of the OCSP service.<br>Optional. Certificate description elements<br>are listed in Appendix E |

### Structure of EXPECTED_CRL_INFO

| **Field name** | **Type**                 | **Description**                                                              |
| -------------- | ----------------------- | -------------------------------------------------------------------------- |
| authorityKeyId | Hex                     | Issuer key identifier                                                       |
| issuer         | Object<br>RDNAME_INFO   | CRL description. CRL description elements are listed in<br>Appendix E. Optional |
| url            | String                  | CRL storage URL. Optional                                                   |
| full           | Object<br>CRL_FULL_INFO | Information about the full CRL. Optional                                    |

### Structure of the CRL_FULL_INFO field

| **Field name** | **Type** | **Description**                    |
| -------------- | ------- | ---------------------------- |
| thisUpdate     | Time    | Creation time of the current CRL |
| nextUpdate     | Time    | Creation time of the next CRL    |
| crlNumber      | Hex     | Sequence number of the CRL issue |

### The validation type "FULL-ETSI"

The validation type "FULL-ETSI" performs the full validation of a signature and returns a report with the status indications of ETSI EN 319 102-1 (clause 5.1.3, tables 5 and 6) in the structure of ETSI TS 119 102-2 (the field names are those of the XML Schema of that standard, with the first letter in lower case). The structure of the result field for this type is FULL_ETSI_RESULT; it differs from the structure for the types "STRUCT", "CHAIN" and "FULL".

The "errorCode" field of the response of the method is 0 when the report is produced; everything found for a signature is in its report. A non-zero code is returned when the signed data cannot be parsed, the request is not correct or an internal error occurred.

A signature is to be accepted only with the status "TOTAL-PASSED". The status "INDETERMINATE" means that the available data is not enough for a conclusion; its reasons are in the "subIndications" field.

A CMS signature that the library does not process has the status "INDETERMINATE" with the reason "CUSTOM" and the name of the error in "reportData" (for example, "INVALID_STRUCT_VERSION"). If the signed attributes have no content-type or message-digest, or such an attribute is repeated or has several values (RFC 5652, 5.3, 11.1, 11.2), the signature is not conformant: the status is "TOTAL-FAILED" with the reason "FORMAT_FAILURE" (ETSI EN 319 102-1, 5.2.2.3) and the name of the error "INVALID_ATTRIBUTE". For the types "STRUCT", "CHAIN" and "FULL" the status of such a signature is "INDETERMINATE".

The validation constraints are set by a policy (the "options.validationPolicy" field): the name of a predefined policy, or a VALIDATION_POLICY object with the values that differ from a predefined one. For the type "FULL-ETSI" the fields "options.checkCriticalExtensions" and "options.caRemovesExpiredCerts" are not used: they are defined by the policy. The field "options.onlyCrl" is in effect: the data on the status of a certificate that the signature has (CRL, OCSP) is used as it is, and if there is none or it does not meet the requirements, no request to an OCSP service is made and the status is determined by CRL.

### Structure of VALIDATION_POLICY

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| basedOn | String | The predefined policy whose values are changed:<br>"UkraineDefault", "EtsiStrict".<br>Optional, defaults to "UkraineDefault" |
| revocationFreshness | Integer | Maximum accepted freshness of the data on the status of a<br>certificate (ETSI EN 319 102-1, 5.2.5.4), seconds: an integer<br>from 0 to 86400 (24 hours is the greatest freshness of revocation<br>data by ETSI TS 119 172-4, REQ-4.2-03 c) ii)), another value is<br>the error INVALID_PARAMETER. A number that is given is a<br>requirement to all the data, the same for every certificate, for<br>OCSP responses and CRLs, with the next update time or without it:<br>the data must be issued later than this before the best signature<br>time; 0 - not before the best signature time. For the certificate<br>of an OCSP responder a CRL in force at that time is enough. Data<br>that does not meet the requirement: if its next update time is<br>not reached - "TRY_LATER" (in "reportData" - "tryAfter", that<br>time), it is not asked again; if there is no next update time<br>(an OCSP response) - newer data is asked.<br>Without the field no freshness is given: data with the next<br>update time is usable until that time is reached; data without<br>it - by the policy "UkraineDefault" is issued later than<br>"ocsp.maxFreshness" seconds (the INIT method) before the best<br>signature time, by the policy "EtsiStrict" - not before the best<br>signature time. Data whose next update time is not later than the<br>best signature time is not used, whatever the requirement. The<br>constraint "revocationFreshnessChecker" of<br>the report has a parameter only when the number is given. Optional |
| tsaExtendedKeyUsage | String | Extended key usage of a time-stamping service certificate:<br>"allowAdditional" — key purposes besides id-kp-timeStamping<br>are allowed; "strict" — only id-kp-timeStamping. Optional |
| tsaTrust | String | The time a time-stamping service must be trusted at:<br>"timeStampTime" — the time of its time-stamp (RFC 3161, section 4:<br>a time-stamp made before the service was taken out of use is valid<br>unless the key of the service is compromised); "proofOfExistence" —<br>a time proven apart from the time-stamp: of a later time-stamp that<br>covers it, and without one — the validation time (ETSI EN 319 102-1):<br>such a time-stamp is not used when the status data about the<br>certificate of its service are not in force at that time (their next<br>update time has passed; an OCSP response without it is older than<br>"ocsp.maxFreshness" seconds; if the policy gives "revocationFreshness"<br>above zero - the data are older than that number) — the reason is "TRY_LATER",<br>"REVOCATION_DATA_NOT_FRESH" (5.2.5, 5.2.6.4).<br>For a service named by a trusted list the trust is that this time is<br>within the period in which the list provides the service, the<br>revocation of its certificate is not looked up; a service trusted through a path to<br>a CA is checked by the revocation data of its certificate (see<br>the ADD_TRUST_LIST method). Optional |
| pastValidation | String | The past validation (ETSI EN 319 102-1, 5.6):<br>"bestSignatureTime" - the certification path is validated at the<br>best signature time; "proofOfExistence" - a signature is accepted<br>if it is proven to have existed at the control time of the path<br>(the trust anchor sunset date, the revocation of a CA certificate<br>before the best signature time, the end of the reliability of an algorithm) and there are proofs of<br>existence of the certificates and revocation data of the path at<br>that time (an archive time-stamp). Optional |
| certificatePathModel | String | The model of the path in the past validation (5.6.2.2):<br>"shell" - the revocation of any certificate of the path moves<br>the control time; "chain" - the revocation of a CA certificate<br>moves it only if the reason is a compromise or is not given.<br>Optional |
| timeStampDelay | Integer | Time-stamp delay, minutes (0-525600): the claimed signing time<br>(signing-time) plus the delay must be after the time of the<br>signature time-stamp, else "SIG_CONSTRAINTS_FAILURE"; the same<br>if a signature with a time-stamp has no signing time<br>(ETSI EN 319 102-1, 5.5.4, step 5). 0 - no delay is specified.<br>Optional |
| cryptographicConstraints | String | Constraints on cryptographic algorithms (ETSI EN 319 102-1,<br>5.2.8.4.1): "off" - not applied; "warning" - a violation is<br>reported and does not change the result; "fail" - a violation<br>gives "CRYPTO_CONSTRAINTS_FAILURE_NO_POE" (INDETERMINATE), and a<br>signature made after the date (by a content time-stamp) -<br>"CRYPTO_CONSTRAINTS_FAILURE" (INDETERMINATE). Optional |
| cryptographicAlgorithms | Object[]<br>CRYPTO_ALGORITHM[] | Changes to the constraints of the library: a record replaces<br>the constraint of the same algorithm and key size or adds<br>a new one. Optional |
| signerKeyUsage | String | Key usage of the signing certificate:<br>"digitalSignatureOrNonRepudiation" or "nonRepudiation".<br>Optional |
| caRemovesExpiredCerts | Boolean | The CAs remove the expired certificates from the revocation<br>data (see the "options" field). Optional |
| checkCriticalExtensions | Boolean | A certificate with an unknown critical extension is unusable;<br>false — such an extension is a remark. Optional |

An object with the "basedOn" field only is the predefined policy without changes. An unknown policy name, an unknown field of the VALIDATION_POLICY object or of a CRYPTO_ALGORITHM record, an unknown algorithm or a date that does not exist is the error INVALID_PARAMETER.

The values of the predefined policies:

| **Constraint** | **UkraineDefault** | **EtsiStrict** |
| --- | --- | --- |
| revocationFreshness | not given | not given |
| tsaExtendedKeyUsage | "allowAdditional" | "strict" |
| tsaTrust | "timeStampTime" | "proofOfExistence" |
| pastValidation | "bestSignatureTime" | "proofOfExistence" |
| certificatePathModel | "shell" | "shell" |
| timeStampDelay | 0 | 0 |
| cryptographicConstraints | "warning" | "fail" |
| signerKeyUsage | "digitalSignatureOrNonRepudiation" | "digitalSignatureOrNonRepudiation" |
| caRemovesExpiredCerts | false | true |
| checkCriticalExtensions | false | true |

Structure of the CRYPTO_ALGORITHM record:

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| algorithm      | String  | A hash algorithm ("SHA1", "SHA224", "SHA256", "SHA384", "SHA512",<br>"SHA512-224", "SHA512-256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512", "GOST34311", "DSTU7564-256",<br>"DSTU7564-384", "DSTU7564-512") or a family of keys ("RSA", "EC") |
| keySizeBelow   | Integer | For keys only: the constraint concerns the keys shorter than this<br>number of bits (1-65536). Optional: without it the constraint concerns<br>all the keys of the family and replaces all the previous constraints<br>of the family |
| reliableUntil  | String  | The date (YYYY-MM-DD) the algorithm is considered reliable until;<br>an empty string - no limit |

The constraints of the library (ETSI TS 119 312; for the algorithms it lists no more - the dates of its earlier versions; for SHA512-224 and SHA3-224, which it does not list, - the date of SHA224, a function of the same strength):

| **Algorithm** | **Reliable until** |
| ------------- | ------------------ |
| SHA1 | 2012-08-01 |
| SHA224 | 2029-01-01 |
| SHA512-224 | 2029-01-01 |
| SHA3-224 | 2029-01-01 |
| RSA, a key shorter than 1024 bits | 2010-08-01 |
| RSA, a key shorter than 1900 bits | 2019-10-01 |
| RSA, a key shorter than 3000 bits | 2029-01-01 |
| EC, a key shorter than 224 bits | 2012-08-01 |
| EC, a key shorter than 256 bits | 2021-10-01 |
| GOST34311 | 2026-09-01, taken out of use |

The algorithms of the signature and of the signing certificate are assessed at the best signature time; the algorithms of the CA certificates of its path, of the revocation data and of the certificates of their signers - at the time this very object is proven to have existed at: the time of an archive time-stamp that covers it, without one - the validation time (ETSI EN 319 102-1, 5.5.4, step 10). For an algorithm taken out of use only a certificate issued after the date does not meet the constraint; the certificates issued before meet it, and a signature or a time-stamp made after the date gives the warning "withdrawnAlgorithms". There are no constraints for the keys of DSTU 4145. The algorithms that are not in ETSI TS 119 312 (SM2 and the SLH-DSA parameter sets of the 128-bit level) are reported by the warning "unlistedAlgorithms": it does not change the result of the validation.

### Structure of FULL_ETSI_RESULT (the result field for the validation type "FULL-ETSI")

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| content | Object<br>CONTENT_INFO | The CONTENT_INFO structure |
| signatureValidationReports | Object[]<br>SIGNATURE_VALIDATION_REPORT[] | The report for every signature that was validated |
| signatureValidationObjects | Object[]<br>VALIDATION_OBJECT[] | The objects used in the validation (certificates,<br>time-stamps); the reports refer to them by the "id" field |

### Structure of SIGNATURE_VALIDATION_REPORT

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| signerInfoIndex | Integer | Index of the signer (the first one is 0) |
| reportError | String | The error the report on this signature is not complete because<br>of. It does not concern the reports on the other signatures.<br>Optional |
| signatureIdentifier | Object<br>SIGNATURE_IDENTIFIER | Identification of the signature |
| signatureValidationStatus | Object<br>VALIDATION_STATUS | Status of the signature: "mainIndication" is<br>"TOTAL-PASSED", "TOTAL-FAILED" or "INDETERMINATE" |
| signatureValidationProcess | Object | The "signatureValidationProcessId" field — the validation<br>process of ETSI EN 319 102-1: "Basic" (5.3), "LTVM" (5.5),<br>"LTA" (5.6) |
| validationTimeInfo | Object<br>VALIDATION_TIME_INFO | The validation time and the best signature time |
| pastValidation | Object | The past validation (ETSI EN 319 102-1, 5.6.2): the "signature"<br>field and the "timeStamps" array (with the "id" field - the<br>identifier of the time-stamp). The fields of a record: "status" -<br>"PASSED" or "NO_POE"; "reason" - the reason if not "PASSED";<br>"controlTime" - the time the path is validated at;<br>"controlTimeReason" - why it is not the validation time<br>("TRUST_ANCHOR_SUNSET", "CERTIFICATE_REVOKED",<br>"CA_CERTIFICATE_REVOKED", "ALGORITHM_NOT_RELIABLE"); "poe" - the<br>proof of existence of the object ("poeTime", "typeOfProof",<br>"poeObject" - the time-stamp that gives it) |
| signersDocument | Object | The "digestAlgAndValue" field (the DIGEST_ALG_AND_VALUE<br>structure) — the hash of the signed data, as signed. Optional |
| signerInformation | Object | The "signerCertificate" field (Base64) — the identifier of the<br>signing certificate, the "signer" field (String) — the name of<br>its subject, the "pseudonym" field (Boolean) — true when the<br>name of its subject has the pseudonym attribute (ETSI TS 119<br>102-2, 4.3.9.1); without the attribute the field is absent.<br>Optional — when the certificate is identified |
| signatureQuality | Object<br>SIGNATURE_QUALITY | Quality of the signature. Optional — present with the<br>status "TOTAL-PASSED" |
| validationConstraintsEvaluationReport | Object<br>CONSTRAINTS_REPORT | The validation policy and the result of every constraint |
| signatureFormat | String | Format of the signature (as in the SIGNATURE_INFO<br>structure) |
| signAlgo | OID | Signature algorithm identifier |
| signingTime | Time | Local signing time. Optional |
| timeStamps | String[] | Identifiers of the time-stamps of the signature in the<br>"signatureValidationObjects" field |
| certificates | Object[]<br>CERT_CHAIN_INFO[] | The certificates used, with the data on their status |
| expectedCerts | Object[]<br>EXPECTED_CERT_INFO[] | The certificates missing for the validation. Optional |
| expectedCrls | Object[]<br>EXPECTED_CRL_INFO[] | The CRLs missing for the validation. Optional |
| references | Object[]<br>XML_REFERENCE[] | What is signed in an XML document. Optional — present for a<br>signature of an XML document |
| warnings | String[] | Warnings about the result, the same as of the other validation<br>types. Optional |
| signedAttributes | Object[]<br>ATTRIBUTE_PARAMS[] | Signed attributes |
| unsignedAttributes | Object[]<br>ATTRIBUTE_PARAMS[] | Unsigned attributes. Optional |

### Structure of SIGNATURE_IDENTIFIER

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| digestAlgAndValue | Object<br>DIGEST_ALG_AND_VALUE | The hash of the signed attributes |
| signatureValue | Base64 | The signature value |
| hashOnly | Boolean | Only the hash of the data to be signed was processed<br>(always false) |
| docHashOnly | Boolean | The hash of the signed data was given instead of the data |

### Structure of DIGEST_ALG_AND_VALUE

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| digestMethod | OID | Hash algorithm identifier |
| digestValue | Base64 | Hash value. Optional |

### Structure of VALIDATION_STATUS

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| mainIndication | String | Status. For a signature: "TOTAL-PASSED", "TOTAL-FAILED",<br>"INDETERMINATE"; for a constraint and a validation object:<br>"PASSED", "FAILED", "INDETERMINATE" |
| subIndications | String[] | The reasons of a status that is not a success (ETSI EN 319 102-1,<br>table 6):<br>"FORMAT_FAILURE", "HASH_FAILURE", "SIG_CRYPTO_FAILURE",<br>"REVOKED", "EXPIRED", "NOT_YET_VALID",<br>"CHAIN_CONSTRAINTS_FAILURE", "CERTIFICATE_CHAIN_GENERAL_FAILURE", "NO_SIGNING_CERTIFICATE_FOUND",<br>"NO_CERTIFICATE_CHAIN_FOUND", "NO_CERTIFICATE_CHAIN_FOUND_NO_POE",<br>"REVOKED_NO_POE", "REVOKED_CA_NO_POE",<br>"OUT_OF_BOUNDS_NO_POE", "REVOCATION_OUT_OF_BOUNDS_NO_POE",<br>"TRY_LATER", "TIMESTAMP_ORDER_FAILURE",<br>"SIG_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE",<br>"CRYPTO_CONSTRAINTS_FAILURE_NO_POE", "SIGNED_DATA_NOT_FOUND",<br>"CUSTOM".<br>Optional |
| associatedValidationReportData | Object[]<br>VALIDATION_REPORT_DATA[] | The data of the status. Optional |

### Structure of VALIDATION_REPORT_DATA

An entry holds either the certificate chain (the fields "trustAnchor", "certificateChain") or the data of one reason of the status (the other fields).

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| trustAnchor | Base64 | Identifier of the trusted root certificate. Optional |
| certificateChain | Object | The chain of the signing certificate: "signingCertificate"<br>(Base64), "intermediateCertificates" (Base64[]), "trustAnchor"<br>(Base64, optional). Optional |
| relatedValidationObject | Base64 | Identifier of the certificate the reason is about. Optional |
| revocationStatusInformation | Object | The revocation: "validationObjectId" (Base64) — the<br>certificate, "revocationTime" (Time), "revocationReason"<br>(String, optional): "unspecified", "keyCompromise",<br>"cACompromise", "affiliationChanged", "superseded",<br>"cessationOfOperation", "certificateHold", "removeFromCRL",<br>"privilegeWithdrawn", "aACompromise". Optional |
| cryptoInformation | Object | The algorithm that is not considered reliable any more (ETSI<br>TS 119 102-2, 4.3.12.7): "validationObjectId" (Base64,<br>optional) - the certificate, without it - the signature itself;<br>"algorithm" (String) - the URI of the algorithm; "keySize"<br>(Integer, optional) - the size of the key, bits;<br>"secureAlgorithm" (Boolean) - false; "notAfter" (Time) - the<br>time the algorithm was considered reliable up to. Optional |
| additionalValidationReportData | Object | The "reportData" field — an array of "type"/"value" pairs<br>(String): "mainIndication", "subIndication" — the status and<br>the reason the entry is about; "info" — a detail of the reason (for<br>the data of an XML document — their URI).<br>Optional |

### Structure of VALIDATION_TIME_INFO

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| validationTime | Time | The validation time |
| bestSignatureTime | Object | The best signature time: "poeTime" (Time), "typeOfProof"<br>(String, "validation" or "provided" — the time given in the<br>"proofOfExistenceTime" parameter), "poeObject" (String, optional)<br>— the identifier of the time-stamp that proves it. Optional |

### Structure of SIGNATURE_QUALITY

If the certificate of a CA of the chain of the signer is in a trusted list (the ADD_TRUST_LIST method), the "basis" field is "trustedList": the quality is confirmed when the service issuing qualified certificates of the kind (for signatures or for seals) was provided both when the certificate was issued and at the best signature time; if it is not confirmed, the value is "AdESig" or "AdESeal". What the trusted list says about particular certificates (the Qualifications extension, ETSI TS 119 612, 5.5.9.2) prevails over the statements of the certificate: for example, "NotQualified" — the certificate is not qualified, "QCWithQSCD" and "QCNoQSCD" — the key is in a qualified device or not. The rules are those of ETSI TS 119 615, 4.4 and 4.5; in particular, the country of the issuer field of the signing certificate must match the territory of the list (the case is ignored; GB matches UK, GR matches EL), and the organization, if it is present, the name of the provider in the list (TSP name or TSP trade name). The service is looked for in the certificates of the whole chain up to the root, also above the first trusted certificate. One list has to name one provider of the service; the names in different lists may differ. If the certificate has the id-etsi-qcs-QcCClegislation statement (ETSI EN 319 412-5, 4.2.4), the territory of the list has to be among the countries it names. A certificate with the policy 1.2.804.2.1.1.1.2.2 is qualified too (the certificates issued in Ukraine before the statements of ETSI EN 319 412-5 were introduced). Otherwise the "basis" field is "certificate" and the quality is "AdESig" or "AdESeal": the statements of the certificate (the "qcStatements" field) are not confirmed without a trusted list.

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| signatureQualityInformation | String[] | Quality of the signature, one value (see the table below) |
| basis | String | The basis of the conclusion: "trustedList" or "certificate" |
| confirmedByTrustedList | Boolean | Flag indicating that the trusted list confirms what the certificate<br>states. Optional — present for "basis" equal to "trustedList" |
| notConfirmedReason | String | Why the trusted list does not confirm the quality (see the table<br>below). Optional — present for "confirmedByTrustedList" equal to<br>false |
| notConfirmedTime | Time | The time the reason is about: the best signature time or the time<br>the certificate was issued at. Optional |
| warnings | String[] | Remarks on the trusted lists that have the CAs of the chain: the<br>values "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN" of the<br>ADD_TRUST_LIST method. They do not change the quality. Optional |
| trustService | Object | The service of the trusted list: "listId", "type", "tspName",<br>"serviceName" (String) — as in the TRUST_SERVICE structure of the<br>CERT_INFO method. Optional |
| qualifiers | String[] | What the trusted list says about this certificate<br>(ETSI TS 119 612, 5.5.9.2.3): "NotQualified", "QCWithQSCD",<br>"QCNoQSCD", "QCForESig" and others. Optional |
| qcStatements | String[] | Identifiers of the statements of the qcStatements extension<br>of the signing certificate |

| **Value** | **Description** |
| --- | --- |
| "QESig", "QESeal" | The certificate is qualified, the key is in a qualified device |
| "AdESig-QC", "AdESeal-QC" | The certificate is qualified |
| "AdESig-QC-old", "AdESeal-QC-old" | A qualified ("посилений") certificate under the former law of Ukraine on the electronic digital signature (the certificate policy 1.2.804.2.1.1.1.2.2), without the id-etsi-qcs-QcCompliance statement |
| "AdESig", "AdESeal" | No trusted list confirms that the certificate is qualified, or there is no list |

| **Value of notConfirmedReason** | **Description** |
| --- | --- |
| "NO_QUALIFIED_SERVICE" | At this time the list has no service issuing qualified certificates of<br>this kind (for signatures or for seals) |
| "SERVICE_WITHDRAWN" | The service is withdrawn at this time |
| "LIST_OF_ANOTHER_COUNTRY" | The service is only in a list of another country than the one of the<br>issuer of the certificate |
| "ANOTHER_PROVIDER" | The organization of the issuer of the certificate is not the provider<br>the list names |
| "SEVERAL_PROVIDERS" | One list names different providers of the service |
| "LEGISLATION_OF_ANOTHER_COUNTRY" | The certificate is qualified by the law of other countries<br>(the id-etsi-qcs-QcCClegislation statement) |
| "SERVICE_NOT_UNDERSTOOD" | The status or a critical extension of the service is not known, or the<br>history of the service is not in order |
| "CERTIFICATE_NOT_QUALIFIED" | Neither the statements of the certificate nor the qualifiers of the<br>list tell that it is a qualified certificate of this kind |
| "QUALIFICATION_NOT_DETERMINED" | The qualifiers of the list and the statements of the certificate<br>contradict each other or do not tell what it is for: for signatures<br>or for seals |

The values with "Seal" are for a certificate of an electronic seal: the id-etsi-qcs-QcType statement with the value id-etsi-qct-eseal, or the extended key usage 1.2.804.2.1.1.1.3.9.

### Structure of CONSTRAINTS_REPORT

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| signatureValidationPolicy | Object | The validation policy: "policyName" (String) — "UkraineDefault",<br>"EtsiStrict" or "custom"; "basedOn" (String) — for "custom" |
| validationConstraints | Object[]<br>VALIDATION_CONSTRAINT[] | The result of every constraint |

### Structure of VALIDATION_CONSTRAINT

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| validationConstraintIdentifier | String | Identifier of the constraint (see the table below) |
| validationConstraintParameter | Object | The value the policy gives to the constraint: "type"<br>("value"), "value" (String). Optional |
| constraintStatus | Object | The "status" field: "applied" or "disabled" (not applied) |
| level | String | "fail" — the result of the constraint defines the status of<br>the signature; "warning" — the result is a remark and does<br>not change the status of the signature. Optional — for an<br>applied constraint |
| validationStatus | Object<br>VALIDATION_STATUS | The result of the constraint. Optional — for an applied<br>constraint |

| **Identifier** | **What is checked** |
| --- | --- |
| formatChecking | Format of the signature |
| identificationOfTheSigningCertificate | Identification of the signing certificate |
| x509CertificateValidation | The chain of the signing certificate: building, validity periods, status |
| x509ValidationOfTimeStampsAndRevocationData | The certificates of the time-stamps and of the status data |
| cryptographicVerification | The hash of the signed data and the signature value |
| validationMaterialReferences | The references to the certificates and to the status data match them (when the attributes are present) |
| unknownCriticalExtensions | Unknown critical extensions of the certificates |
| revocationFreshnessChecker | Freshness of the data on the status of a certificate |
| caRemovesExpiredCerts | Status data issued after a certificate expired |
| statusOfRevocationDataSigners | Status of the certificates of OCSP responders and CRL signers |
| tsaExtendedKeyUsage | Extended key usage of a time-stamping service certificate |
| tsaTrust | The time a time-stamping service must be trusted at |
| signerKeyUsage | Key usage of the signing certificate |
| cryptographicConstraints | Constraints on cryptographic algorithms: the hash algorithms<br>and key sizes of the signature, the certificates and the<br>time-stamps, for an XML document the hashes of all the<br>references and the entries of ds:Manifest (a hash that is not<br>reliable in a reference to a certificate is only a warning, the<br>"warnings" field). In a "reportData" record - "algorithm" (the<br>algorithm, for a key with its size) and "reliableUntil" (the<br>date it was considered reliable until) |
| withdrawnAlgorithms | Algorithms taken out of use by a decision of a regulator (not<br>for a cryptographic weakness): a signature or a time-stamp made<br>after the date. Always a warning |
| unlistedAlgorithms | Key algorithms of the certificates that are not in the constraints of<br>the policy (ETSI TS 119 312): SM2, SLH-DSA of the 128-bit level. In a<br>"reportData" record - "info" with the value<br>"ALGORITHM_NOT_IN_CONSTRAINTS" and "algorithm". Always a warning |
| invalidityDate | The invalidity date (invalidityDate) of a certificate revoked after<br>the best signature time is not later than that time. Always a<br>warning |
| pastValidation | The past validation of the signature (the value of "pastValidation") |
| timeStampOrderAndDelay | Order of the time-stamps (the signature time-stamp is not earlier<br>than the content one given the accuracy and the ordering field,<br>RFC 3161, 2.4.2; else "TIMESTAMP_ORDER_FAILURE") and the<br>time-stamp delay (the value of "timeStampDelay") |
| archiveTimeStampOrder | Order of the archive time-stamps: each is not earlier than the<br>time-stamps it covers. Always a warning |
| signaturePolicy | Signature policy (not applied) |

### Structure of VALIDATION_OBJECT

| **Field name** | **Type** | **Description** |
| --- | --- | --- |
| id | String | Identifier of the object in the report: for a certificate —<br>its identifier in the cache (Base64), for a time-stamp —<br>"TS-&lt;signer index&gt;-&lt;type&gt;[-&lt;number&gt;]" |
| objectType | String | Type of the object: "certificate", "timestamp" |
| CN, validity, selfSigned,<br>trusted, issuerCertId |  | For a certificate — as in the CERT_CHAIN_INFO structure |
| revocationNotChecked | String | For the certificate of an OCSP responder or a CRL signer whose<br>status was not looked for - the reason: "ocspNoCheck" (the<br>id-pkix-ocsp-nocheck extension), "noRevocationAvailable" (the<br>noRevAvail or validity-assured-short-term extension),<br>"trustedList" (a service of a trusted list). Optional |
| timeStampType | String | For a time-stamp: "CONTENT", "SIGNATURE", "ARCHIVE",<br>"ARCHIVE-V2" |
| timeStampQualification | String | For a time-stamp whose service a trusted list names by the certificate<br>of the service itself or of a CA of its chain: "QTSA" —<br>the qualified time-stamping service was provided at the time of the<br>time-stamp (ETSI TS 119 615, 4.6 and 4.7: not before<br>2016-06-30T22:00:00Z, the country and the organization of the<br>subject field of the certificate match the territory of the list and<br>the name of the provider; when a list names several services for the<br>chain, all of them were provided and are of this provider), "TSA" —<br>otherwise. Optional |
| poeProvisioning | Object | For a time-stamp: "poeTime" (Time) — the time of the<br>time-stamp. Optional |
| validationReport | Object | For a time-stamp: the "signatureValidationStatus" field (the<br>VALIDATION_STATUS structure) — the result of its validation.<br>A time-stamp that does not pass the validation is not used |
| genTime, policyId, hashAlgo,<br>hashedMessage, statusDigest,<br>statusSignature, statusCertificate,<br>signerCertId |  | For a time-stamp — as in the TIMESTAMP_INFO structure |

### Request example for the validation type "FULL-ETSI"

```
{
  "method": "VERIFY",
  "parameters": {
    "signature": {
      "bytes": "MIIa2wYJKoZI...AAAAAAAAAAAA"
    },
    "options": {
      "validationType": "FULL-ETSI",
      "validationPolicy": {
        "basedOn": "UkraineDefault",
        "checkCriticalExtensions": true
      }
    }
  }
}
```

### Response example for the validation type "FULL-ETSI"

```
{
  "errorCode": 0,
  "method": "VERIFY",
  "result": {
    "content": {
      "type": "1.2.840.113549.1.7.1"
    },
    "signatureValidationReports": [
      {
        "signerInfoIndex": 0,
        "signatureIdentifier": {
          "digestAlgAndValue": {
            "digestMethod": "2.16.840.1.101.3.4.2.1",
            "digestValue": "ns1xBg+UvlJJ...Qo5cF1c="
          },
          "signatureValue": "MEUCIQCEYV9s...8Xw5Aw==",
          "hashOnly": false,
          "docHashOnly": false
        },
        "signatureValidationStatus": {
          "mainIndication": "INDETERMINATE",
          "subIndications": [
            "REVOKED_NO_POE"
          ],
          "associatedValidationReportData": [
            {
              "trustAnchor": "MDAwKzEUMBIG...AgEB",
              "certificateChain": {
                "signingCertificate": "MCwwJzEQMA4G...AgEL",
                "intermediateCertificates": [
                  "MDAwKzEUMBIG...AgEC"
                ],
                "trustAnchor": "MDAwKzEUMBIG...AgEB"
              }
            },
            {
              "relatedValidationObject": "MCwwJzEQMA4G...AgEL",
              "revocationStatusInformation": {
                "validationObjectId": "MCwwJzEQMA4G...AgEL",
                "revocationTime": "2026-01-01 00:00:00",
                "revocationReason": "keyCompromise"
              },
              "additionalValidationReportData": {
                "reportData": [
                  { "type": "mainIndication", "value": "INDETERMINATE" },
                  { "type": "subIndication", "value": "REVOKED_NO_POE" }
                ]
              }
            }
          ]
        },
        "signatureValidationProcess": {
          "signatureValidationProcessId": "LTVM"
        },
        "validationTimeInfo": {
          "validationTime": "2026-10-11 14:27:04",
          "bestSignatureTime": {
            "poeTime": "2026-10-11 14:27:04",
            "typeOfProof": "validation",
            "poeObject": "TS-0-SIGNATURE"
          }
        },
        "signersDocument": {
          "digestAlgAndValue": {
            "digestMethod": "2.16.840.1.101.3.4.2.1",
            "digestValue": "auinVVUgn9bE...Yjbb0Ns="
          }
        },
        "signerInformation": {
          "signerCertificate": "MCwwJzEQMA4G...AgEL",
          "signer": "Test Leaf Revoked"
        },
        "validationConstraintsEvaluationReport": {
          "signatureValidationPolicy": {
            "policyName": "custom",
            "basedOn": "UkraineDefault"
          },
          "validationConstraints": [
            {
              "validationConstraintIdentifier": "formatChecking",
              "constraintStatus": { "status": "applied" },
              "level": "fail",
              "validationStatus": { "mainIndication": "PASSED" }
            },
            {
              "validationConstraintIdentifier": "x509CertificateValidation",
              "constraintStatus": { "status": "applied" },
              "level": "fail",
              "validationStatus": {
                "mainIndication": "INDETERMINATE",
                "subIndications": [ "REVOKED_NO_POE" ],
                "associatedValidationReportData": [ ... ]
              }
            },
            {
              "validationConstraintIdentifier": "revocationFreshnessChecker",
              "constraintStatus": { "status": "applied" },
              "level": "fail",
              "validationStatus": { "mainIndication": "PASSED" }
            },
            {
              "validationConstraintIdentifier": "cryptographicConstraints",
              "constraintStatus": { "status": "disabled" }
            },
            ...
          ]
        },
        "signatureFormat": "CAdES-T",
        "signAlgo": "1.2.840.10045.4.3.2",
        "timeStamps": [
          "TS-0-SIGNATURE"
        ],
        "certificates": [ ... ],
        "signedAttributes": [ ... ],
        "unsignedAttributes": [ ... ]
      }
    ],
    "signatureValidationObjects": [
      {
        "id": "TS-0-SIGNATURE",
        "objectType": "timestamp",
        "timeStampType": "SIGNATURE",
        "poeProvisioning": {
          "poeTime": "2026-10-11 14:27:04"
        },
        "validationReport": {
          "signatureValidationStatus": {
            "mainIndication": "PASSED"
          }
        },
        "genTime": "2026-10-11 14:27:04",
        "policyId": "1.2.3.4.1",
        "hashAlgo": "2.16.840.1.101.3.4.2.1",
        "hashedMessage": "Lm0QBajhkgfg...3aE1U0I=",
        "statusDigest": "VALID",
        "statusSignature": "VALID",
        "signerCertId": "rFjAAu2l6snX...6v15FC4dJNc="
      },
      {
        "id": "MCwwJzEQMA4G...AgEL",
        "objectType": "certificate",
        "CN": "Test Leaf Revoked",
        "validity": {
          "notBefore": "2026-10-09 20:21:28",
          "notAfter": "2026-11-08 20:21:28"
        },
        "selfSigned": false,
        "trusted": false,
        "issuerCertId": "66v0250numF5...xBfFo1D7+sI="
      },
      ...
    ]
  }
}
```

### Request example for validation of signed data in “RAW” format

```
{
  "method": "VERIFY",
  "parameters": {
    "signature": {
      "bytes": "MEYCIQCpNEQQ...b0Icmdl+yPst",
      "content": "MWkwGAYJKoZI...AgUj+NmRJtw="
    },
    "signParams": {
      "signAlgo": "1.2.840.10045.4.3.2"
    },
    "signerPubkey": {
      "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY="
    }
  }
}
```

### Request example for validation of signed data in “CMS/CAdES” format

```
{
  "method": "VERIFY",
  "parameters": {
    "signature": {
      "bytes": "MIIHkQYJKoZI...ZNcGXe57GF5j"
    }
  }
}
```

### Response example for validation of signed data in "CMS/CAdES" format

```
{
  "errorCode": 0,
  "method": "VERIFY",
  "result": {
    "content": {
      "type": "1.2.840.113549.1.7.1",
      "bytes": "QWxpY2UgYW5k...ZV9hbmRfQm9i"
    },
    "certIds": [ "MH1Q8zF77okt...X/cOYSsKobQ=", ... ],
    "signatureInfos": [
      {
        "signerCertId": "MH1Q8zF77okt...X/cOYSsKobQ=",
        "signatureFormat": "CAdES-T",
        "status": "TOTAL-VALID",
        "validSignatures": true,
        "validDigests": true,
        "bestSignatureTime": "2021-07-08 12:32:41",
        "signAlgo": "1.2.804.2.1.1.1.1.3.1.1",
        "statusSignature": "VALID",
        "digestAlgo": "1.2.804.2.1.1.1.1.2.1",
        "statusMessageDigest": "VALID",
        "signingTime": "2021-07-08 12:32:39",
        "statusEssCert": "VALID",
        "contentTS": {
          "genTime": "2021-07-08 12:32:40",
          "policyId": "1.2.804.2.1.1.1.2.3.1",
          "hashAlgo": "1.2.804.2.1.1.1.1.2.1",
          "hashedMessage": "DxNVEwtKggoeT...le3BwYCYMrIzM=",
          "statusDigest": "VALID",
          "statusSignature": "VALID",
          "signerCertId": "KkXCdrWbpxA/...6IrvBfUdeCI="
        },
        "signatureTS": {
          "genTime": "2021-07-08 12:32:41",
          "policyId": "1.2.804.2.1.1.1.2.3.1",
          "hashAlgo": "1.2.804.2.1.1.1.1.2.1",
          "hashedMessage": "cgdf4po1UowRj...4QmGX3iyPAMFg=",
          ...
        },
        "signedAttributes": [
          { "type": "1.2.840.113549.1.9.3", "bytes": "BgkqhkiG9w0BBwE=" },
          { "type": "1.2.840.113549.1.9.5", "bytes": "Fw0yMzAyMTUxNTI1MDda" },
          { "type": "1.2.840.113549.1.9.4", "bytes": "BCAPE1UTC0qCC...7cHBgJgysjMw==" },
          ...
        ]
      }
    ]
  }
}
```

### Response example for validation of signed data in "RAW" format

```
{
  "errorCode": 0,
  "method": "VERIFY",
  "result": {
    "statusSignature": "VALID"
  }
}
```

## ENCRYPT method

The method is intended for encrypting data for one or more recipients.

A recipient is given by its certificate. For a DSTU 4145, ECDSA, X25519 or X448 key the content-encryption key is protected by key agreement, for an RSA key – by key transport, for a key of a key encapsulation mechanism (ML-KEM, DSTU 8961 "Skelya") – by key encapsulation: KEMRecipientInfo of RFC 9629, the certificate of the recipient has keyEncipherment in keyUsage. ML-KEM follows RFC 9936: HKDF with SHA-256 and AES Key Wrap (AES-128 for ML-KEM-512, AES-256 for ML-KEM-768 and ML-KEM-1024). DSTU 8961 has no published profile: the library uses its own proposal, not agreed with other developers – the same KEMRecipientInfo with the key identifiers "1.2.804.2.1.1.1.1.3.10.1" – "…10.3", the key derivation function KDF2 (ANSI X9.44, "1.3.133.16.840.9.44.1.1") with DSTU 7564-256 and DSTU 7624 key wrap with a 256-bit key, as in the national envelope.

The key agreement is always the dynamic one: an ephemeral key of the sender is generated for every recipient and written to the originatorKey field; there is no ukm field. The method does not use the static key agreement (with a key of the sender from a storage); the DECRYPT method reads the envelopes of both kinds. For a recipient with a DSTU 4145 key the originatorKey field is written as the Technical specifications to RFC 5652 (clause 3) define it: the algorithm identifier is chosen by the basis of the key of the recipient and by the hash function of the key agreement ("kdfAlgo") - "1.2.804.2.1.1.1.1.3.6.1.1" (the polynomial basis) or "1.2.804.2.1.1.1.1.3.6.1.2" (the optimal normal basis) with DSTU 7564, "1.2.804.2.1.1.1.1.3.1.1" or "1.2.804.2.1.1.1.1.3.1.2" with GOST 34.311; the parameters of the algorithm are NULL; the key is an OCTET STRING in a BIT STRING.

The encryption key value is generated from random data by default. If necessary, the value is specified in the dataEncryptionKey parameter.

Encryption parameters depend on the encryption algorithm. By default, the values of the encryption parameters (for example, the IV initialization vector) are generated from random data. The default parameters of DSTU 9311:2024 (DSTU GOST 28147:2009) are GOST28147Parameters with both fields: the initialization vector (iv) and the long-term key element (dke) the data is encrypted with (the Technical specifications to RFC 5652, clause 4). If necessary, the values are specified in the encryptionAlgoParams parameter. DER encoding of ASN1 is used for encoding the parameters; the structure of the encryption parameters must be valid for the selected encryption algorithm (Kalyna or DSTU 9311:2024 (GOST 28147)).

In the case of external encryption, there must be no data in the content parameter (bytes, file or ptr), the dataEncryptionKey parameter is mandatory, and the encryptionAlgoParams parameter is optional and may have any valid encryption parameter value. Data of zero length that is given (for example, an empty file) is not the same: it is encrypted.

The key wraps of DSTU 7624 and DSTU 9311:2024 (GOST 28147) (a recipient with a DSTU 4145 or DSTU 8961 key) are for a content-encryption key of 256 bits only: AES-128, AES-192 or a dataEncryptionKey of another length gives the error UNSUPPORTED_ALG.

Data from a file (file) or from memory (ptr), and a result written to a file or to memory (the output parameter), are not copied as a whole: the library encrypts them in portions, so the memory used does not depend on the size of the data. The data must not be changed until the method ends (see the SIGN method).

The format of enveloped data (EnvelopedData, RFC 5652) has no integrity check of the content: a changed or damaged ciphertext may be decrypted into other data without an error. If integrity matters, the data has to be signed.

### Structure of the parameters field in the request

| **Field name**   | **Type**                        | **Description**                                                                              |
| ---------------- | ------------------------------- | ------------------------------------------------------------------------------------------- |
| content          | Object<br>CONTENT_PARAMS        | Structure with data and encryption parameters.<br>Optional                                  |
| recipientInfos   | Object[],<br>RECIPINFO_PARAMS   | Array of structures containing recipient parameters                                         |
| originatorCertIds | Base64[]                       | Array of originator certificate identifiers.<br>Optional                                    |
| unprotectedAttrs | Object[],<br>ATTRIBUTE_PARAMS[] | Array of structures containing attribute data for<br>the unencrypted part of the data. Optional |
| output           | Object<br>OUTPUT_PARAMS         | Place for the result: a file or the memory of the user.<br>Optional, by default the result is in the bytes field of the response |

### Structure CONTENT_PARAMS

| **Field name**       | **Type** | **Description**                                                                                              |
| -------------------- | ------- | ------------------------------------------------------------------------------------------------------------ |
| bytes                | Base64  | Data to be encrypted, if the data is given directly                                                           |
| file                 | String  | File that stores the data to be encrypted                                                                     |
| ptr                  | Hex     | Pointer to the memory where the data to be encrypted<br>is stored. The pointer size depends on the hardware<br>and software platform |
| size                 | Integer | Number of bytes of data to be encrypted at the pointer ptr                                                    |
| encryptionAlgo       | OID     | Encryption algorithm identifier: DSTU 7624 CFB<br>"1.2.804.2.1.1.1.1.1.3.3.2", DSTU 9311:2024 (GOST 28147) CFB "1.2.804.2.1.1.1.1.1.1.3",<br>AES-CBC "2.16.840.1.101.3.4.1.2" (128), "…1.22" (192), "…1.42" (256).<br>Optional, the default is DSTU 7624 if the key of the first<br>recipient is DSTU 4145 or DSTU 8961, otherwise AES-256-CBC |
| encryptionAlgoParams | Base64  | Encryption parameters in DER encoding.<br>Optional, random values are used<br>by default                      |
| dataEncryptionKey    | Base64  | Encryption key value. Optional, random<br>values are used by default                                          |
| type                 | OID     | Data type identifier. Default is<br>"1.2.840.113549.1.7.1" (pkcs7-data)                                       |

### Structure OUTPUT_PARAMS

The same for the ENCRYPT and DECRYPT methods. Either file, or ptr and size are given.

| **Field name** | **Type** | **Description**                                                              |
| -------------- | ------- | ---------------------------------------------------------------------------- |
| file           | String  | File the result is written to. An existing file is replaced                  |
| ptr            | Hex     | Pointer to the memory of the user for the result. The pointer<br>size depends on the hardware and software platform |
| size           | Integer | Size of this memory in bytes                                                 |

The file is written under a temporary name ("<file name>.<random number>.tmp") in the same directory and gets its name only after success. In case of an error the temporary file is deleted, and an existing file with this name stays as it was. So the input file and the file of the result may be the same file: it is replaced with the result. The access rights of the file that is replaced are kept; a new file gets the default ones. A symbolic link is replaced with the file itself.

If the memory of the user is too small, the error BUFFER_TOO_SMALL is returned and the size field of the response (content.size in DECRYPT) contains the size needed; nothing is written beyond the memory, its contents after an error are undefined. For DECRYPT memory of the size of the enveloped data is always enough. For ENCRYPT the result is larger than the data by a service part that depends on the recipients. The memory for the result must not overlap the memory of the input data (the error INVALID_PARAMETER).

### Structure RECIPINFO_PARAMS

| **Field name** | **Type** | **Description**                                                              |
| -------------- | ------- | ---------------------------------------------------------------------------- |
| certId         | Base64  | Recipient certificate identifier                                              |
| kdfAlgo        | OID     | Key derivation function algorithm identifier (a recipient<br>with a DSTU 4145, ECDSA, X25519, X448, ML-KEM or DSTU 8961 key). Optional, the default is<br>"1.2.804.2.1.1.1.1.3.7" for DSTU 4145, "1.3.132.1.11.1" for ECDSA,<br>"1.2.840.113549.1.9.16.3.19" for X25519 and X448,<br>"1.2.840.113549.1.9.16.3.28" (HKDF with SHA-256; "…3.29" – SHA-384, "…3.30" – SHA-512) for ML-KEM,<br>"1.3.133.16.840.9.44.1.1" (KDF2 with DSTU 7564-256) for DSTU 8961 |
| keyWrapAlgo    | OID     | Key wrap algorithm identifier.<br>Optional, depends on kdfAlgo; for ML-KEM – AES Key Wrap<br>"2.16.840.1.101.3.4.1.5" (128, the default for ML-KEM-512), "…1.25" (192), "…1.45" (256, the default for ML-KEM-768 and ML-KEM-1024), for DSTU 8961 – DSTU 7624 wrap "1.2.804.2.1.1.1.1.1.3.11". For other values see "Protection of the data encryption key" |
| keyEncryptionAlgo | OID  | Key encryption algorithm identifier (a recipient with an RSA key):<br>"1.2.840.113549.1.1.7" (RSAES-OAEP) or "1.2.840.113549.1.1.1"<br>(RSAES-PKCS1-v1_5). Optional, the default is RSAES-OAEP |
| digestAlgo     | OID     | Digest algorithm identifier for RSAES-OAEP.<br>Optional, SHA-256 by default |

### Structure ATTRIBUTE_PARAMS

| **Field name** | **Type** | **Description**             |
| -------------- | ------- | --------------------------- |
| type           | OID     | Attribute type identifier    |
| bytes          | Base64  | Attribute data               |

### Recommended data encryption schemes

| **№** | **encryptionAlgo**          | **kdfAlgo**             | **keyWrapAlgo**            |
| ----- | --------------------------- | ----------------------- | -------------------------- |
| 1     | "1.2.804.2.1.1.1.1.1.3.3.2" | "1.2.804.2.1.1.1.1.3.7" | "1.2.804.2.1.1.1.1.1.3.11" |
| 2     | "1.2.804.2.1.1.1.1.1.3.3.2" | "1.2.804.2.1.1.1.1.3.8" | "1.2.804.2.1.1.1.1.1.3.11" |
| 3     | "1.2.804.2.1.1.1.1.1.1.3"   | "1.2.804.2.1.1.1.1.3.4" | "1.2.804.2.1.1.1.1.1.1.5"  |
| 4     | "1.2.804.2.1.1.1.1.1.1.3"   | "1.2.804.2.1.1.1.1.3.5" | "1.2.804.2.1.1.1.1.1.1.5"  |
| 5     | "2.16.840.1.101.3.4.1.42"   | "1.3.132.1.11.1"        | "2.16.840.1.101.3.4.1.45"  |
| 6     | "2.16.840.1.101.3.4.1.42"   | "1.2.840.113549.1.9.16.3.19" | "2.16.840.1.101.3.4.1.45" |

Schemes 1–4 are for a recipient with a DSTU 4145 key, scheme 5 is for a recipient with an ECDSA key (NIST curves), scheme 6 is for a recipient with an X25519 or X448 key.

For a recipient with an ECDSA key: kdfAlgo — "1.3.132.1.11.0" (SHA-224), "1.3.132.1.11.1" (SHA-256), "1.3.132.1.11.2" (SHA-384), "1.3.132.1.11.3" (SHA-512) and the corresponding cofactor schemes "1.3.132.1.14.0" – "1.3.132.1.14.3"; keyWrapAlgo — "2.16.840.1.101.3.4.1.5" (AES-128), "2.16.840.1.101.3.4.1.25" (AES-192), "2.16.840.1.101.3.4.1.45" (AES-256, the default). The schemes with SHA-1 ("1.3.133.16.840.63.0.2", "1.3.133.16.840.63.0.3") are not used in a new envelope (the error UNSUPPORTED_ALG); the DECRYPT method decrypts such envelopes.

For a recipient with an X25519 or X448 key (RFC 8418): kdfAlgo — HKDF "1.2.840.113549.1.9.16.3.19" (SHA-256, the default), "1.2.840.113549.1.9.16.3.20" (SHA-384), "1.2.840.113549.1.9.16.3.21" (SHA-512) or the ANSI X9.63 KDF "1.3.132.1.11.1" (SHA-256), "1.3.132.1.11.2" (SHA-384), "1.3.132.1.11.3" (SHA-512); keyWrapAlgo — as for an ECDSA key.

Protection of the data encryption key (keyWrapAlgo):

| **Algorithm**                      | **OID**                                                                                          | **Data encryption key**   | **Recipient**                                              |
| ---------------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------- | ---------------------------------------------------------- |
| DSTU 7624 wrap                     | "1.2.804.2.1.1.1.1.1.3.11"                                                                       | 256 bits only             | DSTU 4145 (kdfAlgo with DSTU 7564), ML-KEM, DSTU 8961       |
| DSTU 9311:2024 (GOST 28147) wrap   | "1.2.804.2.1.1.1.1.1.1.5"                                                                        | 256 bits only             | DSTU 4145 (kdfAlgo with GOST 34.311)                        |
| AES KW (RFC 3394)                  | "2.16.840.1.101.3.4.1.5" (128), "…1.25" (192), "…1.45" (256)                                     | a multiple of 64 bits     | DSTU 4145 (kdfAlgo with DSTU 7564), ECDSA, X25519, X448, ML-KEM, DSTU 8961 |
| AES KWP (RFC 5649)                 | "2.16.840.1.101.3.4.1.8" (128), "…1.28" (192), "…1.48" (256)                                     | any                       | the same                                                   |
| DSTU 7624, KW mode                 | "1.2.804.2.1.1.1.1.1.3.10.1" (128), "…10.2" (256), "…10.3" (512)                                 | not shorter than the block (128, 256, 512 bits) | the same                             |

The KW mode of DSTU 7624 takes a key not shorter than the block (DSTU 7624:2014, 15.1) and applies padding if the length of the key is not a multiple of the block (15.4); a shorter key gives the error INVALID_DATA_LEN. So AES-128 and AES-192 content goes only with "…10.1", and "…10.3" is not applicable to content. AES KW takes a key of 128 bits or more. For a recipient with a DSTU 4145 key the AES and DSTU 7624 modes are only with a 256-bit key-encryption key. An envelope with a mode outside the recommended schemes may not be supported by other software.

The recipient certificate must have the key usage keyAgreement (DSTU 4145, ECDSA, X25519, X448) or keyEncipherment (RSA, ML-KEM, DSTU 8961).

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                                                                       |
| -------------- | ------- | ------------------------------------------------------------------------------------- |
| bytes          | Base64  | Encrypted data. Absent if the output parameter is given                               |
| size           | Integer | Number of bytes of the result written to the file or the memory<br>(the output parameter). Optional |

### Request example
```
{
  "method": "ENCRYPT",
  "parameters": {
    "content": {
      "bytes": "VGhlIHF1aWNrIGJyb...p5IGRvZw==",
      "encryptionAlgo": "1.2.804.2.1.1.1.1.1.1.3"
    },
    "recipientInfos": [
      {
        "certId": "kGajMcQrXUFS...7T/7uarGdns=",
        "kdfAlgo": "1.2.804.2.1.1.1.1.3.4"
      }
    ]
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "ENCRYPT",
  "result": {
    "bytes": "MIIBSAYJKoZIhvcNAQcDo...srvSh3rZYugDU="
  }
}
```

### Request example, data from a file, result to a file
```
{
  "method": "ENCRYPT",
  "parameters": {
    "content": {
      "file": "C:/docs/contract.pdf"
    },
    "recipientInfos": [
      {
        "certId": "kGajMcQrXUFS...7T/7uarGdns="
      }
    ],
    "output": {
      "file": "C:/docs/contract.pdf.p7e"
    }
  }
}
```

### Response example, result in a file
```
{
  "errorCode": 0,
  "method": "ENCRYPT",
  "result": {
    "size": 10000457
  }
}
```

## DECRYPT method

The method is intended for decrypting data.

The content-encryption key is obtained with the selected key of the opened storage: by key agreement (DSTU 4145, ECDSA, X25519, X448), key transport (RSA) or key encapsulation (ML-KEM, DSTU 8961 – KEMRecipientInfo of RFC 9629, see the ENCRYPT method). An ephemeral DSTU 4145 key of the sender (the originatorKey field) is read with the algorithm identifier with GOST 34.311 as well as with DSTU 7564 - "1.2.804.2.1.1.1.1.3.1.1" and "1.2.804.2.1.1.1.1.3.6.1.1" for a key of the recipient in the polynomial basis, "1.2.804.2.1.1.1.1.3.1.2" and "1.2.804.2.1.1.1.1.3.6.1.2" in the optimal normal basis, - with the parameters NULL, without parameters or with the parameters of the curve (the Technical specifications to RFC 5652, clause 3): the key is on the curve of the key of the recipient. A key of the PKCS11 provider decapsulates on the device (C_DecapsulateKey of PKCS #11 3.2). The shared secret of X25519 and X448 keys is computed by the device (CKM_ECDH1_DERIVE); if the device does not give the secret to the library, only the schemes with the ANSI X9.63 KDF and AES KW or KWP are supported, not HKDF.

Data decryption options are set in the optional options parameter:

- noDecrypt — do not perform key unwrapping; used to identify the recipient;
- returnEncryptedContent — return the encrypted data value;
- returnEncryptionKey — return the encryption key value.

In the case of external encryption, to decrypt the data it is necessary to obtain the key value and encryption parameters — the returnEncryptionKey parameter must be set to true.

The key value and encryption parameters are returned in the encryptedContent field of the response.

Enveloped data from a file (file) or from memory (ptr), and decrypted data written to a file or to memory (the output parameter, the OUTPUT_PARAMS structure of the ENCRYPT method), are not copied as a whole. The enveloped data must not be changed until the method ends. If the enveloped data has no encrypted content (external encryption) or noDecrypt is given, the output parameter is not used: no file is made.

The format of enveloped data (EnvelopedData, RFC 5652) has no integrity check of the content: a changed or damaged ciphertext may be decrypted into other data without an error. An error is returned only if the structure, the encrypted key or the padding of the last block (AES-CBC) is damaged.

### Structure of the parameters field in the request

| **Field name** | **Type**                  | **Description**                                     |
| -------------- | ------------------------- | --------------------------------------------------- |
| bytes          | Base64                    | Encrypted data, if the data is given directly       |
| file           | String                    | File that stores the encrypted data                 |
| ptr            | Hex                       | Pointer to the memory where the encrypted data is<br>stored. The pointer size depends on the hardware<br>and software platform |
| size           | Integer                   | Number of bytes of encrypted data at the pointer ptr |
| output         | Object<br>OUTPUT_PARAMS   | Place for the decrypted data: a file or the memory<br>of the user (see the ENCRYPT method). Optional, by<br>default the data is in the content.bytes field of the response |
| options        | Object<br>DECRYPT_OPTIONS | DECRYPT_OPTIONS structure. Optional<br>parameter    |
| noDecrypt      | Boolean                   | Do not perform data decryption (alternative to<br>options.noDecrypt). Optional, default<br>false |

### Structure DECRYPT_OPTIONS

| **Field name**         | **Type** | **Description**                                                              |
| ---------------------- | ------- | ---------------------------------------------------------------------------- |
| noDecrypt              | Boolean | Do not perform data decryption.<br>Optional, default false                   |
| returnEncryptedContent | Boolean | Return the encrypted data value.<br>Optional, default false                   |
| returnEncryptionKey    | Boolean | Return the encryption key value.<br>Optional, default false                   |

### Structure of the result field in the response

| **Field name**   | **Type**                    | **Description**                                                                                        |
| ---------------- | --------------------------- | ------------------------------------------------------------------------------------------------------ |
| content          | Object<br>CONTENT_INFO      | CONTENT_INFO structure containing the decrypted<br>data                                                |
| encryptedContent | Object<br>ENCRYPTED_CONTENT | ENCRYPTED_CONTENT structure containing<br>encryption parameters/data. Optional                          |
| originatorCertIds | Base64[]                   | Array of originator certificate identifiers                                                             |
| originatorCertId | Base64                      | Originator certificate identifier.<br>Optional                                                          |
| recipientKeyId   | Hex                         | Identifier of the recipient key that was<br>used for decryption. Optional                               |
| recipientKeys    | Object[]<br>RECIPIENT_KEY[] | Array of data about recipient keys in the<br>RECIPIENT_KEY structure. Optional                          |
| unprotectedAttrs | Object[]                    | Array of attributes in the ATTRIBUTE_PARAMS structure<br>stored in the unprotectedAttrs field. Optional |
| expectedCerts    | Object[]<br>EXPECTED_CERT_INFO[] | Array of information about the certificate required<br>for decryption. Optional — present if<br>the required certificates were not found (see the VERIFY method) |

### Structure CONTENT_INFO

| **Field name** | **Type** | **Description**          |
| -------------- | ------- | ------------------------ |
| bytes          | Base64  | Decrypted data. Absent if the output parameter is given |
| size           | Integer | Number of bytes of decrypted data written to the file<br>or the memory (the output parameter). Optional |
| type           | OID     | Data type identifier     |

### Structure ENCRYPTED_CONTENT

| **Field name**    | **Type** | **Description**                                     |
| ----------------- | ------- | --------------------------------------------------- |
| bytes             | Base64  | Encrypted data. Optional                             |
| algorithm         | OID     | Encryption algorithm identifier.<br>Optional         |
| parameters        | Base64  | Encryption parameters. Optional                      |
| dataEncryptionKey | Base64  | Encryption key value. Optional                       |

### Structure RECIPIENT_KEY

| **Field name** | **Type** | **Description**                                         |
| -------------- | ------- | ------------------------------------------------------- |
| issuer         | Object  | Description of the certificate issuer. Optional          |
| serialNumber   | Hex     | Serial number of the recipient certificate.<br>Optional  |
| issuerBytes    | Base64  | DER-encoded description of the certificate issuer.<br>Optional |
| certId         | Base64  | Recipient certificate identifier.<br>Optional            |
| keyId          | Hex     | Recipient key identifier. Optional                       |

### Request example

```
{
  "method": "DECRYPT",
  "parameters": {
    "bytes": "MIIDTwYJKoZIhvcNAQcDoIID...q+YjNBPU2y7lM/4="
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "DECRYPT",
  "result": {
    "content": {
      "bytes": "VGhlIHF1aWNrIGJyb...p5IGRvZw==",
      "type": "1.2.840.113549.1.7.1"
    },
    "recipientKeys": [
      {
        "issuer": { ... },
        "serialNumber": "3ED5083160DBC59B04000000A91E060074A57600",
        "issuerBytes": "MIHhMRYwFAYDVQQK...UlVBLTQzMzk1MDMz",
        "certId": "kGajMcQrXUFS...7T/7uarGdns=",
        "keyId": "6B1B77C0D1A1B604...CDEDB782"
      }
    ],
    "originatorCertIds": [],
    "originatorCertId": "MIH6MIHhMRYw...HgYAdKV2AA==",
    "recipientKeyId": "6B1B77C0D1A1B604...CDEDB782"
  }
}
```

## ADD_CERT method

The method is intended for adding certificates to the local certificate cache or to the storage. Certificates can be added to the cache permanently (with saving to disk) or temporarily (only for the current session, until DEINIT is executed or the application is restarted). If the permanent certificate cache has not been initialized (the path to the corresponding directory was not specified during library initialization), only temporary addition is possible.

Certificates can be added in two ways: as an array of certificates or as a certificate bundle (p7b file). The bundle and certificates fields cannot be present in the request at the same time.

If a certificate being added to the certificate cache is already stored in the cache, it will not be added — the response will return the identifier of the existing certificate (the isUnique flag will have the value false).

If the storage field has the value true, the certificates will be saved to the currently opened storage. The certificate of a key of a PIV slot is written to this slot (see the CREATE_KEY method).

### Structure of the parameters field in the request

| **Field name** | **Type**  | **Description**                                                                          |
| -------------- | -------- | --------------------------------------------------------------------------------------- |
| bundle         | Base64   | Certificate bundle. Optional                                                              |
| certificates   | Base64[] | Array of certificates. Optional                                                           |
| permanent      | Boolean  | Save the certificate in the certificate cache.<br>Optional, default is false              |
| storage        | Boolean  | Add certificates to the storage. Optional,<br>default is false                            |

### Structure of the result field in the response

| **Field name** | **Type**                  | **Description**                          |
| -------------- | ------------------------- | ---------------------------------------- |
| added          | Object[]<br>CERT_ADDED[]  | Array of information about added certificates |

### Structure CERT_ADDED

| **Field name** | **Type** | **Description**                                                                           |
| -------------- | ------- | ----------------------------------------------------------------------------------------- |
| errorCode      | Integer | Error code of certificate addition (0 — success)                                           |
| certId         | Base64  | Certificate identifier in the certificate cache.<br>Present if errorCode equals 0          |
| isUnique       | Boolean | Certificate uniqueness flag.<br>Present if errorCode equals 0                              |

### Request example

```
{
  "method": "ADD_CERT",
  "parameters": {
    "certificates": [ "MIIErjCCBFag...Fp23iPeya2s=", ... ]
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "ADD_CERT",
  "result": {
    "added": [
      { "errorCode": 0, "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY=", "isUnique": true },
      ...
    ]
  }
}
```

## SEARCH_CERTS method

The method is intended for finding the certificates of a key by the key identifiers on the CMP servers of CAs. The certificates that are found are added to the certificate cache.

All the servers are asked at the same time, an answer is waited for up to 10 seconds; in a browser the servers are asked one after another, each for up to 60 seconds. The first answer that has a certificate of this key is used, the others are not waited for. An answer without such a certificate, or one that is not decoded, does not stop the search.

The servers are asked with the protocol of the Ukrainian CAs, not with the CMP protocol of the international standards.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| urls           | String[] | Addresses of the CMP servers: from 1 to 64 |
| keyIds         | HEX[]    | Identifiers of one key: from 1 to 4, of 20 or 32 octets.<br>A DSTU 4145 key has two of them: the fields id and keyId2<br>of the KEYS method |
| permanent      | Boolean  | Save the certificates in the certificate cache.<br>Optional, default is false |

### Structure of the result field in the response

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| added          | Object[]<br>CERT_ADDED[] | The certificates of the answer, as in the ADD_CERT method: the certificate of the key and, if the server gives them, others. Empty if the certificate is not found |
| url            | String   | Address of the server that has the certificate.<br>Present if the certificate is found |
| notAnswered    | String[] | Addresses of the servers that did not answer or whose answer<br>cannot be used: the certificate may be there.<br>Present if the certificate is not found |

If none of the servers answers, the method returns the CONNECTION_ERROR error. If there are more than 64 addresses, the method returns the INVALID_PARAMETER error.

### Request example

```
{
  "method": "SEARCH_CERTS",
  "parameters": {
    "urls": [ "http://ca1/services/cmp/", "http://ca2/services/cmp/" ],
    "keyIds": [ "3B6A27BCCEB6A42D62A3A8D02A6F0D73653215771DE243A63AC048A18B59DA29" ]
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "SEARCH_CERTS",
  "result": {
    "added": [
      { "errorCode": 0, "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY=", "isUnique": true }
    ],
    "url": "http://ca2/services/cmp/"
  }
}
```

## CERT_INFO method

The method is intended for obtaining information about a certificate. The certificate must comply with the x.509 standard and be version 3.

The method returns an array of certificate extensions in the order in which they are stored in the certificate. If a certificate extension is known to the library, it will be decoded. The list of certificate extensions that can be decoded in CERT_INFO is given in Appendix C. The list of certificate subject and issuer description fields that can be decoded is given in Appendix E.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                             |
| -------------- | ------- | ----------------------------------------------------------- |
| bytes          | Base64  | Certificate. Mutually exclusive with the certId field       |
| certId         | Base64  | Certificate identifier. Mutually exclusive with the<br>bytes field |

### Structure of the result field in the response

| **Field name**       | **Type**                         | **Description**                        |
| -------------------- | -------------------------------- | -------------------------------------- |
| version              | Integer                          | Certificate version                     |
| serialNumber         | Hex                              | Unique number of the certificate in the CA |
| issuer               | Object                           | Description of the certificate issuer   |
| validity             | Object<br>CERT_VALIDITY          | Certificate validity period             |
| subject              | Object                           | Description of the certificate subject  |
| subjectPublicKeyInfo | Object<br>SUBJECT_PUBLICKEY_INFO | Public key of the certificate subject   |
| extensions           | Object[],<br>EXTENSION_INFO[]    | Array of extensions the certificate has |
| signatureInfo        | Object<br>SIGNATURE_INFO         | Electronic signature of the certificate |
| selfSigned           | Boolean                          | Flag indicating the certificate is self-signed |
| trusted              | Boolean                          | Flag indicating the certificate is trusted at this time: given at<br>initialization or a certificate of a service of a trusted list within<br>its period of trust (see the ADD_TRUST_LIST method). For<br>a certificate given by the bytes field that is not in the certificate<br>cache — false |
| trustListSigner      | Boolean                          | Flag indicating the certificate is for verifying the signature of<br>trusted lists (trustListCache.trustListSignerCerts of the INIT method). Optional |
| trustServices        | Object[]<br>TRUST_SERVICE[]      | The services of trusted lists this certificate is the certificate of.<br>Optional |

### Structure TRUST_SERVICE

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| listId         | String   | Identifier of the trusted list |
| type           | String   | Service type: the part of the type identifier after "/Svctype/",<br>for example "CA/QC", "TSA/QTST", "Certstatus/OCSP/QC",<br>"NationalRootCA-QC" |
| tspName        | String   | Name of the trust service provider |
| tspId          | String   | Registration identifier of the provider from TSPTradeName (ETSI TS 119 612, 5.4.2),<br>for example "NTRUA-36865753". Optional |
| serviceName    | String   | Name of the service |
| forESignatures | Boolean  | The service is for electronic signatures. Optional |
| forESeals      | Boolean  | The service is for electronic seals. Optional |
| statuses       | Object[]<br>TRUST_SERVICE_STATUS[] | Statuses of the service: the first is the current one, then the<br>previous ones |

### Structure TRUST_SERVICE_STATUS

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| status         | String   | Service status: the last part of the status identifier, for example<br>"granted", "withdrawn", "recognisedatnationallevel" |
| from           | String   | Time the status started (UTC) |
| to             | String   | Time the status ended (UTC). Optional — absent for the current<br>status |

### Structure SUBJECT_PUBLICKEY_INFO

| **Field name** | **Type** | **Description**                          |
| -------------- | ------- | ---------------------------------------- |
| bytes          | Base64  | DER-encoded subjectPublicKeyInfo field    |
| algorithm      | OID     | Public key algorithm identifier           |
| parameters     | Base64  | Public key algorithm parameters           |
| publicKey      | Base64  | Public key value                          |

### Structure EXTENSION_INFO

| **Field name** | **Type**                         | **Description**                              |
| -------------- | -------------------------------- | -------------------------------------------- |
| extnId         | String                           | Extension identifier                          |
| critical       | Boolean                          | Flag indicating the extension is critical. Optional |
| extnValue      | Base64                           | Encoded extension value                       |
| decoded        | Object<br>DECODED_EXTENSION_INFO | Decoded extension value. Optional             |

### Structure DECODED_EXTENSION_INFO

| **Field name** | **Type** | **Description**         |
| -------------- | ------- | ----------------------- |
| id             | String  | Extension name           |
| value          | Object  | Extension value.         |

### Structure SIGNATURE_INFO

| **Field name** | **Type** | **Description**                           |
| -------------- | ------- | ----------------------------------------- |
| algorithm      | OID     | Signature algorithm identifier             |
| parameters     | Base64  | Signature algorithm parameters. Optional   |
| signature      | Base64  | Signature value                            |

### Request example

```
{
  "method": "CERT_INFO",
  "parameters": {
    "bytes": "MIIErjCCBFagAwIBAgIUFXeRu...NcYCFp23iPeya2s="
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "CERT_INFO",
  "result": {
    "version": 3,
    "serialNumber": "157791B9508857ED0400...0000",
    "issuer": { "C": "UA", "SERIALNUMBER": "UA-12345678-0001", "CN": "Центр сертифікації ключів", "O": "Test CA", "L": "Київ" },
    "validity": { "notBefore": "2020-08-26 12:34:56", "notAfter": "2022-08-26 12:34:56" },
    "subject": { "C": "UA", "CN": "Серпень Аугусто", "L": "Київ", "SN": "Серпень", "G": "Аугусто" },
    "subjectPublicKeyInfo": {
      "bytes": "MFkwEwYHKoZIzj0CAQY...nZOCZhbZMl3XsA==",
      "algorithm": "1.2.804.2.1.1.1.1.3.1.1",
      "parameters": "MFEGDSqGJAIBAQEBAwEB...uPrFeQQ=",
      "publicKey": "BCEhu7U+dG5kWwuTfPV30tf...8SjmlDitQE="
    },
    "extensions": [
      {
        "extnId": "2.5.29.14",
        "extnValue": "BCAzM/MjlbJMdildTG...98Wazw8wPoj+g==",
        "decoded": {
          "id": "subjectKeyIdentifier",
          "value": {
            "keyIdentifier": "BCB3BE7274D075DD...1370"
          }
        }
      },
      {
        "extnId": "2.5.29.35",
        "extnValue": "BCC8s75ydNB13VIlK2...PPVx/adALwTcA==",
        "decoded": {
          "id": "authorityKeyIdentifier",
          "value": {
            "keyIdentifier": "D0069AA0A8DF7D70...11A6"
          }
        }
      },
      {
        "extnId": "2.5.29.15",
        "critical": true,
        "extnValue": "AwIGwA==",
        "decoded": {
          "id": "keyUsage",
          "value": {
            "digitalSignature": true,
            "contentCommitment": true
          }
        }
      },
      ...
    ],
    "signatureInfo": {
      "algorithm": "1.2.804.2.1.1.1.1.3.1.1",
      "signature": "MIIErjCCBFagAwIBAg...cYCFp23iPeya2s="
    },
    "selfSigned": false
  }
}
```

## GET_CERT method

The method is intended for obtaining a certificate (in DER encoding) from the certificate cache. The method returns the certificate if it is present in the certificate cache; otherwise an error is returned — certificate not found ("CERT_NOT_FOUND").

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**           |
| -------------- | ------- | ------------------------- |
| certId         | Base64  | Certificate identifier     |

### Structure of the result field in the response

| **Field name** | **Type** | **Description** |
| -------------- | ------- | ---------- |
| bytes          | Base64  | Certificate |

### Request example

```
{
  "method": "GET_CERT",
  "parameters": {
    "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY="
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "GET_CERT",
  "result": {
    "bytes": "MIIErjCCBFag...Fp23iPeya2s="
  }
}
```

## LIST_CERTS method

The method is intended for obtaining a list of certificate identifiers from the certificate cache.

The subjectKeyIdentifiers parameter specifies which certificates to return, namely by matching the value of the certificate's subjectKeyIdentifier extension against any value from the array of identifiers. By default the subjectKeyIdentifiers parameter is absent — data for all certificates will be obtained.

### Structure of the parameters field in the request

| **Field name**        | **Type** | **Description**                                                                     |
| --------------------- | ------- | ----------------------------------------------------------------------------------- |
| showCertInfos         | Boolean | Output information for each certificate.<br>Optional, default false    |
| storage               | Boolean | Flag indicating that certificates are stored on the storage.<br>Optional, default false |
| subjectKeyIdentifiers | Hex[]   | Array of private key identifiers.<br>Optional                             |
| subjectKeyId          | Hex     | Private key identifier (deprecated<br>parameter, use<br>subjectKeyIdentifiers). Optional |
| publicKeyBytes        | Base64  | Public key value for filtering<br>certificates. Optional              |
| offset                | Integer | Index of the first certificate.<br>Optional, default 0                       |
| pageSize              | Integer | Maximum number of certificates. Optional                                    |

### Structure of the result field in the response

| **Field name** | **Type**               | **Description**                                                                |
| -------------- | --------------------- | ----------------------------------------------------------------------- |
| certIds        | Base64[]              | Array of certificate identifiers                                      |
| certInfos      | Object[]<br>CERT_INFO | Array of certificate information<br>(CERT_INFO structure). Optional |
| count          | Integer               | Number of certificates                                                  |
| offset         | Integer               | Index of the first certificate                                              |
| pageSize       | Integer               | Maximum number of certificates                                      |

### Structure of the CERT_INFO field

| **Field name**         | **Type**                 | **Description**                                                             |
| ---------------------- | ----------------------- | -------------------------------------------------------------------- |
| certId                 | Base64                  | Certificate identifier                                            |
| serialNumber           | Hex                     | Unique certificate number in the CA                                   |
| issuer                 | Object                  | Description of the certificate issuer                                             |
| validity               | Object<br>CERT_VALIDITY | Certificate validity period                                               |
| subject                | Object                  | Description of the certificate owner                                             |
| keyAlgo                | OID                     | Key algorithm identifier                                        |
| subjectKeyIdentifier   | Hex                     | Key identifier of the certificate owner                             |
| authorityKeyIdentifier | Hex                     | Key identifier of the certificate issuer                              |
| keyUsage               | Object<br>KEY_USAGE     | Key usage, the KEY_USAGE structure<br>is described in Appendix C      |
| extendedKeyUsage       | OID[]                   | Array of extended key usage<br>identifiers. Optional |
| extKeyUsage            | OID[]                   | Array of extended key usage<br>identifiers (deprecated parameter). Optional |
| isCa                   | Boolean                 | Flag indicating a CA certificate. Optional,<br>default false      |
| isCmp  | Boolean | Flag indicating a CMP-service certificate. Optional,<br>default false  |
| isOcsp | Boolean | Flag indicating an OCSP-service certificate. Optional,<br>default false |
| isTsp  | Boolean | Flag indicating a TSP-service certificate. Optional,<br>default false  |
| statusByCRL  | Object<br>CERT_STATUS_INFO | Known certificate status by CRL. Optional    |
| statusByOCSP | Object<br>CERT_STATUS_INFO | Known certificate status by OCSP. Optional   |

### Structure of CERT_STATUS_INFO

| **Field name** | **Type** | **Description**                                                         |
| -------------- | ------- | ---------------------------------------------------------------- |
| status         | String  | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN" |
| validTime      | Time    | Time at which the status is valid                                    |

### Request example

```
{
  "method": "LIST_CERTS",
  "parameters": {
    "offset": 10,
    "pageSize": 10
  }
}
```

### Response example (with certificate information)

```
{
  "errorCode": 0,
  "method": "LIST_CERTS",
  "result": {
    "certIds": [ "dvVFmadZhcck...q1Dz1jiMbQc=", ... ],
    "certInfos": [
      ...,
      {
      "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY=",
      "serialNumber": "05E19E2CD92EA29...10000004A010000",
      "issuer": { "O": "Test CA", "CN": "Test CA", "C": "UA", "L": "Київ" },
      "validity": { "notBefore": "2023-05-08 08:30:00", "notAfter": "2028-05-08 08:30:00" },
      "subject": { "O": "Test CA", "CN": "OCSP-service", "C": "UA", "L": "Київ" },
      "keyAlgo": "1.2.804.2.1.1.1.1.3.1.1",
      "subjectKeyIdentifier": "BCB3BE7274D075DD...1370",
      "authorityKeyIdentifier": "D0069AA0A8DF7D70...11A6",
      "keyUsage": { "digitalSignature": true },
      "extKeyUsage": ["1.3.6.1.5.5.7.3.9"],
      "isOcsp": true
      },
      ...
    ],
    "count": 29,
    "offset": 10,
    "pageSize": 10
  }
}
```

### Response example (without certificate information)

```
{
  "errorCode": 0,
  "method": "LIST_CERTS",
  "result": {
    "certIds": [ "dvVFmadZhcck...q1Dz1jiMbQc=", ... ],
    "count": 29,
    "offset": 10,
    "pageSize": 10
  }
}
```

## REMOVE_CERT method

The method removes a certificate from the certificate cache or from the opened storage.

If the certificate to be removed is not specified (bytes and certId are absent), all temporary certificates are removed from the cache (those that were added by the ADD*CERT method without the \_permanent = true* flag or added indirectly in other methods).

A certificate trusted at the initialization (the "certCache.trustedCerts" parameter of the INIT method) is not removed: the method returns the error CERT_TRUSTED_NOT_REMOVABLE.

From the opened storage (storage = true) exactly the specified certificate is removed: by the certId parameter – the identifier of the certificate (the SHA-256 hash of the DER-encoded certificate) – or by the bytes parameter, from which that identifier is computed. One of the two parameters is mandatory. Other certificates of the same key stay in the storage; the certificate does not have to be in the certificate cache. If the storage has no such certificate, the method returns the error CERTIFICATE_NOT_FOUND.

Output parameters: none.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                                        |
| -------------- | ------- | -------------------------------------------------------------------------------------- |
| bytes          | Base64  | Certificate. Optional                                                               |
| certId         | Base64  | Certificate identifier. Optional                                                |
| permanent      | Boolean | Remove the certificate from the permanent cache.<br>Optional, default false |
| storage        | Boolean | Remove the certificate from the storage. Optional,<br>default false              |

### Request example

```
{
  "method": "REMOVE_CERT",
  "parameters": {
    "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY="
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "REMOVE_CERT",
  "result": {}
}
```

## VERIFY_CERT method

The method is intended for certificate validation. If the certificate is self-signed, the issuerCertId field is absent from the response.

The validateTime field sets the time value at which the certificate's validity must be determined. If this field is present, validation is performed only by CRL. If this field is absent, the current time is used.

When the checkTrustedRoot parameter is set to true, the certificate chain up to the root is built (as when verifying a signature); if it does not end in a trusted root certificate, the error CERT_NOT_TRUSTED is returned, and if a certificate is missing, the information to find it is in the "expectedCerts" field. Default false: only the certificate and its issuer are checked.

OCSP responses and CRLs are checked by the rules given in the description of the VERIFY method. If the check is by OCSP and a known CRL issued later than the response tells of a revocation, the "status" field of validateByOCSP is "REVOKED" and the data of the CRL are returned in the validateByCRL field.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                                                                |
| -------------- | ------- | -------------------------------------------------------------------------------------------------------------- |
| bytes          | Base64  | Certificate. Mutually exclusive with the certId field                                                                     |
| certId         | Base64  | Key identifier. Mutually exclusive with the<br>certificate field                                                    |
| validationType | String  | Types of certificate validation by revocation status.<br>Has the following values: "CRL" and "OCSP".<br>Optional |
| validateTime   | Time    | Validation time value. Optional                                                                          |
| checkTrustedRoot | Boolean | The certificate chain must end in a trusted<br>root certificate. Optional, default false |

### Structure of the result field in the response

| **Field name**  | **Type**                    | **Description**                                                                   |
| --------------- | -------------------------- | --------------------------------------------------------------------------------- |
| validateTime    | Time                       | Validation check time value                                                 |
| subjectCertId   | Base64                     | User certificate identifier                                             |
| validity        | Object<br>CERT_VALIDITY    | User certificate validity period                                                |
| expired         | Boolean                    | Flag indicating that the certificate has expired                                      |
| selfSigned      | Boolean                    | Flag indicating that the certificate is self-signed                                              |
| trusted         | Boolean                    | Flag indicating that the certificate is trusted                                                   |
| statusSignature | String                     | Status of the certificate's electronic signature:<br>"VALID", "INVALID", "FAILED"          |
| issuerCertId    | Base64                     | Issuer certificate identifier. Optional                                   |
| validateByCRL   | Object<br>VALIDATE_BY_CRL  | Result of checking the user certificate<br>using CRL. Optional  |
| validateByOCSP  | Object<br>VALIDATE_BY_OCSP | Result of checking the user certificate<br>using OCSP. Optional |
| expectedCerts   | Object[]<br>EXPECTED_CERT_INFO[] | Array of information about the certificate required<br>for validation. Optional — present only on<br>error (see VERIFY method) |
| expectedCrls    | Object[]<br>EXPECTED_CRL_INFO[]  | Array of information about the CRL file required<br>for validation. Optional — present only on<br>error (see VERIFY method)   |

### Structure of the VALIDATE_BY_CRL field

| **Field name**   | **Type** | **Description**                                                                                                                                                                                                                                                                              |
| ---------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| status           | String  | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"                                                                                                                                                                                                                             |
| revocationReason | String  | Revocation reason. Possible values:<br>"UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE",<br>"CA_COMPROMISE", "AFFILIATION_CHANGED",<br>"SUPERSEDED", "CESSATION_OF_OPERATION",<br>"CERTIFICATE_HOLD", "REMOVE_FROM_CRL",<br>"PRIVILEGE_WITHDRAWN", "AA_COMPROMISE".<br>Optional |
| revocationTime   | Time    | Revocation time. Optional                                                                                                                                                                                                                                                              |
| full             | Object<br>CRL_INFO | Information about the full CRL                                                                                                                                                                                                                                                        |
| delta            | Object<br>CRL_INFO | Information about the delta CRL. Optional                                                                                                                                                                                                                                       |

### Structure of the CRL_INFO field

| **Field name**  | **Type** | **Description**                                                         |
| --------------- | ------- | ---------------------------------------------------------------- |
| url             | String  | CRL storage URL. Optional                                 |
| crlId           | Base64  | CRL identifier in the CRL cache                                     |
| statusSignature | String  | Status of the CRL's electronic signature:<br>"VALID", "INVALID", "FAILED" |

### Structure of the VALIDATE_BY_OCSP field

| **Field name**   | **Type**                             | **Description**                                                                                                                                                                                                                                                                              |
| ---------------- | ----------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| status           | String                              | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"                                                                                                                                                                                                                             |
| revocationReason | String                              | Revocation reason. Possible values:<br>"UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE",<br>"CA_COMPROMISE", "AFFILIATION_CHANGED",<br>"SUPERSEDED", "CESSATION_OF_OPERATION",<br>"CERTIFICATE_HOLD", "REMOVE_FROM_CRL",<br>"PRIVILEGE_WITHDRAWN", "AA_COMPROMISE".<br>Optional |
| revocationTime   | Time                                | Revocation time. Optional                                                                                                                                                                                                                                                                |
| responseStatus   | String                              | OCSP response status:<br>"UNDEFINED", "SUCCESSFUL",<br>"MALFORMED_REQUEST", "INTERNAL_ERROR",<br>"TRY_LATER", "SIG_REQUIRED", "UNAUTHORIZED"                                                                                                                                                |
| responderId      | Object<br>RDNAME_INFO<br>or<br>Hex | Certificate description or key identifier of the OCSP<br>service. Optional. The list of certificate description<br>elements is given in Appendix E                                                                                                                                          |
| statusSignature  | String                              | Status of the OCSP response's electronic signature:<br>"VALID", "INVALID", "FAILED"                                                                                                                                                                                                          |
| producedAt       | Time                                | OCSP response creation time                                                                                                                                                                                                                                                                 |
| thisUpdate       | Time                                | Creation time of the current OCSP record                                                                                                                                                                                                                                          |
| nextUpdate       | Time                                | Creation time of the next OCSP record.<br>Optional                                                                                                                                                                                                                                        |
| certIds          | Base64[]                            | Array of identifiers of the certificates present in the<br>OCSP response. Optional                                                                                                                                                                                                           |
| certId           | Base64                              | Certificate identifier of the OCSP response<br>signer. Optional                                                                                                                                                                                                                        |
| ocspNoCheck | Boolean | The certificate is of an OCSP responder and has the<br>ocsp-no-check extension (id-pkix-ocsp-nocheck): its status is not<br>asked for, "status" is "UNDEFINED". Only for a certificate with<br>id-kp-OCSPSigning (RFC 6960, 4.2.2.2.1); in any other certificate<br>the extension does not count, the status is asked for.<br>Optional |
| revocationNotChecked | String | Why the status was not asked for: "ocspNoCheck" or<br>"noRevocationAvailable" (the extension noRevAvail, RFC 9608, or<br>validity-assured-short-term, ETSI EN 319 412-1). Optional |

### Request example

```
{
  "method": "VERIFY_CERT",
  "parameters": {
    "bytes": "MIIErjCCBFag...Fp23iPeya2s="
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "VERIFY_CERT",
  "result": {
    "validateTime": "2021-04-29 12:34:56",
    "subjectCertId": "Z9YzIsL17nPQ...KNcbmWAjNxY=",
    "validity": { "notBefore": "2020-08-26 23:13:07", "notAfter": "2022-08-26 23:13:07" },
    "expired": false,
    "selfSigned": false,
    "trusted": false,
    "statusSignature": "VALID",
    "issuerCertId": "53lWgzixwlOQ...E0h51aTj6Wg="
  }
}
```

### Response example with OCSP response

```
{
  "errorCode": 0,
  "method": "VERIFY_CERT",
  "result": {
    "validateTime": "2021-04-29 12:34:56",
    "subjectCertId": "Z9YzIsL17nPQ...KNcbmWAjNxY=",
    "validity": { "notBefore": "2020-08-26 23:13:07", "notAfter": "2022-08-26 23:13:07" },
    "expired": false,
    "selfSigned": false,
    "trusted": false,
    "statusSignature": "VALID",
    "issuerCertId": "53lWgzixwlOQ...E0h51aTj6Wg=",
    "validateByOCSP": {
      "status": "GOOD",
      "responseStatus": "SUCCESSFUL",
      "responderId": { "O": "Test CA", "CN": "OCSP-service", "C": "UA", "L": "Київ" },
      "statusSignature": "VALID",
      "producedAt": "2021-04-29 12:34:56",
      "thisUpdate": "2021-04-29 12:34:56"
    }
  }
}
```

## GENERATE_CERTBUNDLE method

The method is intended for generating a file containing a certificate bundle and CRLs in PKCS#7 format. It is used for storing several certificates in a single file, usually a trust chain (root and intermediate certificates). The certificates and crls parameters are optional; one of them must be specified.

For storage in a binary file, it is recommended to use the p7b file extension. The result can be used in the ADD_CERT method (bundle parameter).

### Structure of the parameters field in the request

| **Field name** | **Type**  | **Description**                         |
| -------------- | -------- | -------------------------------- |
| certificates   | Base64[] | Array of certificates. Optional |
| crls           | Base64[] | Array of CRL files. Optional   |

### Structure of the result field in the response

| **Field name** | **Type** | **Description**         |
| -------------- | ------- | ---------------- |
| bytes          | Base64  | Generated data |

### Request example

```
{
  "method": "GENERATE_CERTBUNDLE",
  "parameters": {
    "certificates": [ "MIIDLzCCAtSg...XSqzC+Q0k4jq", "MIIEuDCCA6Cg...4/swFO0jGQNQ" ]
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "GENERATE_CERTBUNDLE",
  "result": {
    "bytes": "MIIIGgYJKoZI...FO0jGQNQMQA="
  }
}
```

## CERT_STATUS_BY_OCSP method

The method is intended for forming an OCSP request and obtaining an OCSP response. The method allows forming an OCSP request based on the issuer certificate and the certificate serial number, or based on individual parameters. If the url field is not specified in the method request, the OCSP request will not be sent to the OCSP service — the result of the method will be only the requestBytes field in the method response.

The hashes of the issuer name and public key in an OCSP request (issuerNameHash, issuerKeyHash) are computed with the hash algorithm the CA signed the certificate with; when the certificate is given in the method request only by its serial number - with the one the certificate of the issuer is signed with. For a signature algorithm whose identifier names no hash algorithm (RSASSA-PSS, EdDSA) SHA-1 is taken. The OCSP requests made during signing and signature validation are formed in the same way.

It is a service method: it is intended for the diagnostics of an OCSP responder and for finding the certificates a responder adds to its response. A certificate is validated by the rules of the standards by the VERIFY_CERT method; the CERT_STATUS_BY_OCSP method builds no chain to a trust anchor.

If the responder is reached and its response is parsed, the method ends without an error and returns the response itself, the certificates of it, the status of the certificate and the assessment of the response: the status of its signature ("statusSignature"), the right of the responder to answer for the issuer ("responderAuthorization"; RFC 6960, 4.2.2.2: the issuer of the certificate itself, a responder it delegated or a responder of a trusted list) and the match of the nonce ("nonceMatches"). The assessment is applied by the application: a response with a wrong signature or from a responder that is not authorized is returned without an error too. When the request is formed from individual parameters (without "issuerCertId"), the library looks for the issuer certificate by the hashes of the name and of the key among the certificates it knows and among the certificates of the response; if it is not found, the right of the responder is not checked ("NOT_CHECKED").

An error is returned only when there is no result: wrong parameters, the responder did not answer, the response is not parsed or does not answer the request (OCSP_RESPONSE_INVALID) or has a status other than "SUCCESSFUL" (OCSP_RESPONSE_NOT_SUCCESSFUL; the "bytes" and "responseStatus" fields are present then).

The status of the certificate is written to the certificate cache only when the signature of the response is right, the right of the responder is confirmed and, if the request has a nonce, the nonce matches; a response issued earlier than the one the cache already has does not replace it. The certificates of the response are not added to the certificate cache.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                                                                                                                  |
| -------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| url            | String  | OCSP-service URL. Optional                                                                                                                                     |
| hashAlgo       | OID     | Hash algorithm identifier                                                                                                                                         |
| issuerCertId   | Base64  | Issuer certificate identifier. Optional                                                                                                                           |
| serialNumber   | Hex     | Unique certificate number in the CA                                                                                                                                        |
| issuerBytes    | Base64  | Value of the issuer field of the certificate issuer.<br>Optional                                                                                                                 |
| issuerNameHash | Hex     | Hash value of the issuer field of the certificate issuer.<br>Optional                                                                                                            |
| issuerKeyHash  | Hex     | Hash value of the public key of the certificate<br>issuer. Optional                                                                                                       |
| nonceLen       | Integer | Length of the one-time random number in the OCSP<br>request: 8..64. If the value is 0, absent or out of this<br>range, the random number is not used in the OCSP<br>request. Optional |

### Structure of the result field in the response

| **Field name**  | **Type**                             | **Description**                                                                                                                                   |
| --------------- | ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| requestBytes    | Base64                              | OCSP request                                                                                                                                 |
| bytes           | Base64                              | OCSP response                                                                                                                             |
| certificates    | Base64[]                            | Certificates of the OCSP response                                                                                                         |
| responseStatus  | String                              | OCSP response status: "UNDEFINED", "SUCCESSFUL",<br>"MALFORMED_REQUEST", "INTERNAL_ERROR",<br>"TRY_LATER", "SIG_REQUIRED", "UNAUTHORIZED" |
| status          | String                              | Certificate status:<br>"UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"                                                                           |
| revocationReason | String                             | Revocation reason (see the VERIFY_CERT method).<br>Optional — present if the status is "REVOKED"                                          |
| revocationTime  | Time                                | Revocation time. Optional — present if the<br>status is "REVOKED"                                                                        |
| certIds         | Base64[]                            | Array of identifiers of the certificates present in the<br>OCSP response                                                                       |
| certId          | Base64                              | Certificate identifier                                                                                                                  |
| producedAt      | Time                                | OCSP response creation time                                                                                                               |
| thisUpdate      | Time                                | Creation time of the current OCSP record                                                                                                        |
| nextUpdate      | Time                                | Creation time of the next OCSP record.<br>Optional                                                                                      |
| responderId     | Object<br>RDNAME_INFO<br>or<br>Hex | Certificate description or key identifier of the OCSP<br>service. Optional. The list of certificate description<br>elements is given in Appendix E        |
| statusSignature | String                              | Status of the OCSP response's electronic signature:<br>"VALID" - right, "INVALID", "FAILED" - wrong,<br>"INDETERMINATE" - not verified: the certificate of the responder<br>is not found |
| responderAuthorization | String                       | The right of the responder to answer for the issuer of the<br>certificate (RFC 6960, 4.2.2.2): "AUTHORIZED" - it has the right,<br>"NOT_AUTHORIZED" - it has not, "NOT_CHECKED" - not checked: the<br>certificate of the issuer or of the responder is not known |
| responderByTrustList | Boolean                        | true - the right of the responder is given by a trusted list.<br>Optional |
| nonceMatches    | Boolean                             | true - the nonce of the response is the one of the request, false - it<br>differs or the response has none. Optional - present if the<br>request has a nonce |
| signedBySubject | Boolean                             | true - the response is signed with the key of the certificate<br>itself: it tells its status itself, the CA does not confirm it.<br>Optional |

### Request example

```
{
  "method": "CERT_STATUS_BY_OCSP",
  "parameters": {
    "url": "http://url_ca/services/ocsp/",
    "hashAlgo": "1.2.804.2.1.1.1.1.2.1",
    "issuerCertId": "53lWgzixwlOQ...E0h51aTj6Wg=",
    "serialNumber": "157791B9508857ED04000000...0000"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "CERT_STATUS_BY_OCSP",
  "result": {
    "requestBytes": "MHAwbjBsMGow...AKkeBgBzpXYA",
    "bytes": "MII2ZwoBAKCC...uvw4P7wsFTk=",
    "responseStatus": "SUCCESSFUL",
    "certificates": [ "MIIFzjCCBXag...Qm4Z1hF7cWk=", "MIIGLDCCBaig...pX0fN2aQ3yE=" ],
    "certIds": [ "Z9YzIsL17nPQ...KNcbmWAjNxY=", "53lWgzixwlOQ...E0h51aTj6Wg=" ],
    "certId": "Z9YzIsL17nPQ...KNcbmWAjNxY=",
    "producedAt": "2023-08-01 12:34:56",
    "status": "GOOD",
    "thisUpdate": "2023-08-01 12:34:56",
    "responderId": { "O": "Test CA", "CN": "OCSP-service", "C": "UA", "L": "Київ" },
    "statusSignature": "VALID",
    "responderAuthorization": "AUTHORIZED"
  }
}
```

## ADD_TRUST_LIST method

The method is intended for adding a trusted list (ETSI TS 119 612, an XML document with a XAdES signature). The method does not download a trusted list; the lists of the addresses given in the "trustListCache.trustListUrls" field of the INIT method are downloaded by the library itself (see "Trusted lists by their addresses" in the description of the INIT method).

A trusted list is accepted if:

- it is signed by one of the certificates given in the trustListCache.trustListSignerCerts field of the INIT method, and the country in the name of this certificate is the scheme territory of the list (GB matches UK, GR matches EL; ETSI TS 119 612, 5.7.1);
- the signing certificate is not a CA certificate, has digitalSignature or nonRepudiation in its keyUsage extension and has the subjectKeyIdentifier extension (ETSI TS 119 612, 5.7.1), else the error TRUST_LIST_SIGNER_NOT_TRUSTED is returned;
- the references of its signature match the document: to the whole list (an empty URI or the identifier of the root element), to the signed properties and, if present, to other elements of the list by their identifiers with Exclusive XML Canonicalization as the only transform (ETSI TS 119 612, B.1.0);
- its sequence number is not less than the number of the trusted list with the same identifier accepted before;
- it has no critical extensions the library does not know (ETSI TS 119 612, 5.3.17, annex B).

The canonicalization algorithm of the signature of a trusted list is Exclusive XML Canonicalization without comments only (ETSI TS 119 612, B.1.0), in the transforms of the references and in ds:CanonicalizationMethod; its InclusiveNamespaces PrefixList parameter is taken into account (Exclusive XML Canonicalization 1.0, section 4). Another algorithm in ds:CanonicalizationMethod gives the error UNSUPPORTED_ALG, other transforms of the references — TRUST_LIST_INVALID. The hashes SHA-1 and GOST 34.311, the signature algorithms with these hashes, and also unknown hash and signature algorithms are not accepted: the error UNSUPPORTED_ALG is returned.

A trusted list is read by a strict XML reader that accepts only what has one meaning for every XML processor: the UTF-8 encoding, elements, attributes, namespaces, text, the five predefined entities and character references. Not accepted are: a document type declaration (DOCTYPE), CDATA sections, processing instructions, a declaration of the prefix xml, equal values of the Id attribute; a comment is accepted only outside the values — outside the root element or among the child elements that have no text between them but white space. The size of a list is up to 64 MB, the nesting of elements is up to 64, and the tree of a list has no more than 262 144 nodes (elements, pieces of text, comments) and one more for every 16 octets of the list. In these cases the error TRUST_LIST_INVALID is returned, and the "xmlError" field is "NOT_SUPPORTED", "NAMESPACE", "DUPLICATE_ID", "NOT_UTF8", "NOT_WELL_FORMED", "DUPLICATE_ATTRIBUTE", "TOO_DEEP" or "TOO_BIG".

The history instances of a service (ServiceHistoryInstance) with the same starting time of the status are not an error, though ETSI TS 119 615 (PRO-4.3.4-03A, b)) requires to stop the processing in that case: the trusted list of Ukraine has such instances. The instances with the same status are merged into one period, and of those with different statuses the one that is first in the list is in effect; the period of the second one has no duration.

The identifier of a trusted list is the address it is published at. When the address is changed, the list with the new address is a separate list, and the previous one stays in effect until it is removed by the REMOVE_TRUST_LIST method.

The certificates of the services of the trusted list are added to the certificate cache (without saving to disk) with the information about the services; a certificate of a service becomes trusted for the period from the first time the service was provided to the end of the last period it was provided in (without a limit while the service is provided). The trust is decided at a time: for the certificate of the signer — at the best signature time, for the certificate of a time-stamping service — at the time of its time-stamp (with the validation policy value "tsaTrust" equal to "proofOfExistence" — at the time of a later valid time-stamp that covers it, and without one — at the validation time), for the VERIFY_CERT method — at the validation time; if the certificate of a trusted list was not trusted at that time, the report of the validation type "FULL-ETSI" has the sub-indication "NO_CERTIFICATE_CHAIN_FOUND_NO_POE". Breaks in the provision of the service within this period do not affect the trust and are taken into account in the signature quality only. A certificate that is trusted itself at that time (a certificate of a service of a trusted list — a time-stamping service, an OCSP responder) ends its own chain: the certificates of its issuers are not needed and the revocation of the certificate is not looked up when a signature is verified — not in the CRL cache, not in the data of the signature, not in the network. For a time-stamping service named by the list the trust comes from the list: that time is within the period in which the list provides the service. A time-stamping service that no list names and that is trusted through a path to a CA is checked by the revocation data of its certificate: the time-stamps of a service whose certificate is revoked for a key compromise or with no reason given are not accepted, except the ones an archive time-stamp of another service proves to have existed before the revocation; of one revoked for another reason — are accepted if made before the revocation (RFC 3161, section 4). Adding a trusted list again replaces the information received from its previous version. The information about the services is returned by the CERT_INFO method and used by the VERIFY method.

For a session with a shared memory the trusted list is applied to the shared memory and is in effect for all its sessions; the certificates for signing trusted lists and the directory of trusted lists are the ones given at the initialization of the shared memory.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| bytes          | Base64   | Trusted list (XML document). Mutually exclusive with the text field |
| text           | String   | Trusted list as the text of the XML document (UTF-8). Mutually<br>exclusive with the bytes field |

### Structure of the result field in the response

| **Field name**    | **Type** | **Description** |
| ----------------- | -------- | --------------- |
| listId            | String   | Identifier of the trusted list: its first distribution point<br>(DistributionPoints), or the territory and the type of the list if<br>there is none |
| type              | String   | Type of the trusted list: the last part of the TSLType identifier |
| territory         | String   | Scheme territory (SchemeTerritory) |
| schemeName        | String  | Name of the scheme: in English if the list has it, else the first one. May be empty |
| schemeOperatorName | String | Name of the scheme operator: the same. May be empty |
| sequenceNumber    | Integer  | Sequence number of the trusted list (TSLSequenceNumber) |
| listIssueDateTime | String   | Issue time of the trusted list (UTC). Optional |
| nextUpdate        | String   | Time of the next update (UTC). Optional |
| signerCertId      | Base64   | Identifier of the certificate the trusted list is signed with |
| countProviders    | Integer  | Number of trust service providers |
| countServices     | Integer  | Number of services |
| countCerts        | Integer  | Number of certificates of the services |
| countAddedCerts   | Integer  | Number of certificates that were not in the certificate cache |
| countTrustedCerts | Integer  | Number of certificates of the trusted list that are trusted at this time |
| countSkippedCerts | Integer  | Number of certificates the library did not parse (for example,<br>x.509 version 1); their services are not taken into account |
| stored            | Boolean  | Flag indicating the trusted list is saved in the directory<br>trustListCache.path |
| warnings          | String[] | Remarks on the certificate that signs the trusted list<br>(ETSI TS 119 612, clause 5.7.1) and on the list itself. Optional |

In case of an error the result field may contain: "detail" (String) — the reason of the refusal; "xmlError" (String) and "xmlErrorOffset" (Integer) — the error of parsing the XML document and its offset.

| **Value of warnings** | **Description** |
| --- | --- |
| "SIGNER_WITHOUT_TSL_SIGNING_KEY_PURPOSE" | The certificate has no extended key usage<br>id-tsl-kp-tslSigning (0.4.0.2231.3.0) |
| "SIGNER_WITH_OTHER_KEY_USAGE" | The key usage of the certificate has values other than<br>digitalSignature and nonRepudiation |
| "SIGNER_ORGANIZATION_IS_NOT_SCHEME_OPERATOR_NAME" | The organization in the name of the certificate is none of the<br>scheme operator names |
| "SIGNER_ISSUER_IS_NOT_A_SERVICE_OF_THE_LIST" | The certificate is not self-signed and its issuer is not a service<br>of this trusted list |
| "LIST_NEXT_UPDATE_PASSED" | The next update time of the list (NextUpdate) is passed: the list<br>is accepted, it is to be obtained again (ETSI TS 119 612, 5.3.15) |
| "LIST_VERSION_NOT_KNOWN" | The version of the format of the list (TSLVersionIdentifier) is neither<br>5 nor 6: the list is accepted, but the library may not understand a<br>part of its information (ETSI TS 119 612, 5.3.1) |

Errors of the method: TRUST_LIST_INVALID, TRUST_LIST_VERIFY_FAILED, TRUST_LIST_SIGNER_NOT_TRUSTED, TRUST_LIST_OBSOLETE, UNSUPPORTED_ALG (Appendix A).

### Request example

```
{
  "method": "ADD_TRUST_LIST",
  "parameters": {
    "bytes": "PD94bWwgdmVy...dExpc3Q+"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "ADD_TRUST_LIST",
  "result": {
    "listId": "https://czo.gov.ua/download/tl/TL-UA-DSTU.xml",
    "type": "CClist",
    "territory": "UA",
    "sequenceNumber": 196,
    "listIssueDateTime": "2026-09-17 13:33:00",
    "nextUpdate": "2027-03-17 13:33:00",
    "signerCertId": "rYYF03OTT9bY...wNqeSjN1cHA=",
    "countProviders": 34,
    "countServices": 416,
    "countCerts": 416,
    "countAddedCerts": 416,
    "countTrustedCerts": 255,
    "countSkippedCerts": 0,
    "stored": true,
    "warnings": [
      "SIGNER_ORGANIZATION_IS_NOT_SCHEME_OPERATOR_NAME"
    ]
  }
}
```

## LIST_TRUST_LISTS method

The method returns the list of the accepted trusted lists: the last accepted version of every list (the ADD_TRUST_LIST method, the lists of the directory of trusted lists read at the initialization, the lists downloaded from the addresses of "trustListCache.trustListUrls" of the INIT method), and these addresses with the last request to each of them.

Input parameters: none.

### Structure of the result field in the response

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| trustLists     | Object[]<br>TRUST_LIST_INFO[] | The accepted trusted lists |
| updates        | Object[]<br>TRUST_LIST_UPDATE_INFO[] | The addresses of trusted lists and the last request to each of them<br>(the structure is in the description of the INIT method). Optional —<br>present if trustListCache.trustListUrls names addresses |

### Structure of the TRUST_LIST_INFO record

| **Field name** | **Type** | **Description** |
| -------------- | -------- | --------------- |
| listId            | String  | Identifier of the list |
| type              | String  | Type of the list |
| territory         | String  | Scheme territory |
| schemeName        | String  | Name of the scheme: in English if the list has it, else the first one. May be empty |
| schemeOperatorName | String | Name of the scheme operator: the same. May be empty |
| sequenceNumber    | Integer | Sequence number of the list |
| listIssueDateTime | String  | Issue time of the list. Optional |
| nextUpdate        | String  | Next update time. Optional |
| nextUpdatePassed  | Boolean | Flag: the next update time is passed |
| signerCertId      | Base64  | Identifier of the certificate that signs the list |
| countCerts        | Integer | Number of the certificates of the services of the list |
| countTrustedCerts | Integer | Number of the certificates trusted by the list when it was accepted |
| stored            | Boolean | Flag: the list is kept in the directory of trusted lists |

### Request example

```
{
  "method": "LIST_TRUST_LISTS"
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "LIST_TRUST_LISTS",
  "result": {
    "trustLists": [
      {
        "listId": "https://czo.gov.ua/download/tl/TL-UA-DSTU.xml",
        "type": "CClist",
        "territory": "UA",
        "sequenceNumber": 196,
        "listIssueDateTime": "2026-09-17 13:33:00",
        "nextUpdate": "2026-12-17 13:33:00",
        "nextUpdatePassed": false,
        "signerCertId": "rYYF03OTT9bY...wNqeSjN1cHA=",
        "countCerts": 416,
        "countTrustedCerts": 255,
        "stored": true
      }
    ],
    "updates": [
      {
        "url": "https://czo.gov.ua/download/tl/TL-UA-DSTU.xml",
        "checkTime": "2026-10-02 08:15:00",
        "state": "NOT_MODIFIED",
        "listId": "https://czo.gov.ua/download/tl/TL-UA-DSTU.xml"
      }
    ]
  }
}
```

## REMOVE_TRUST_LIST method

The method removes an accepted trusted list that is not used any more (its address in the settings is changed or removed). The certificates of the services stay in the cache without the information of this list: they are trusted only if another list or the "certCache.trustedCerts" parameter of the INIT method makes them so. The file of the list in the directory of trusted lists is deleted. The sequence number is remembered: ADD_TRUST_LIST does not accept an older version of this list later either.

For a session with a shared memory the list is removed from the shared memory, for all its sessions.

A list whose address is given in the "trustListCache.trustListUrls" field of the INIT method is downloaded again by the next request to the address. To stop using such a list, its address is taken away from the parameters of INIT, then the list is removed by this method.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description** |
| -------------- | ------- | -------- |
| listId         | String  | Identifier of the list (the listId field of the LIST_TRUST_LISTS method) |

The result field in the response has no fields. Errors of the method: TRUST_LIST_NOT_FOUND; FILE_DELETE_ERROR — the file of the list could not be deleted, the list stays accepted (Appendix A).

### Request example

```
{
  "method": "REMOVE_TRUST_LIST",
  "parameters": {
    "listId": "https://czo.gov.ua/download/tl/TL-UA-DSTU.xml"
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "REMOVE_TRUST_LIST",
  "result": {}
}
```

## ADD_CRL method

The method is intended for adding a CRL (certificate revocation list) to the CRL cache. It returns the CRL identifier in the CRL cache. CRLs may be added to the CRL cache permanently (with storage on disk) or temporarily (only for the duration of the current session until DEINIT is executed or the application is restarted, or until REMOVE_CRL without "crlId"). The CRLs of documents verified by the VERIFY method do not get into the cache: they act only for their document. If a CRL is in the cache as a temporary one, adding it again with "permanent" true stores it on disk. As soon as a newer CRL of the same issuer and segment is added, the older ones become obsolete: their files are deleted from disk at once, and from memory by the REMOVE_CRL method; an older CRL added after a newer one is not stored on disk. If the permanent CRL cache is not initialized (the path to the corresponding directory was not specified when initializing the library), only temporary addition of CRLs is possible.

The CRL must conform to the x.509 standard.

A CRL is added only if it is signed by its issuer: the certificate cache must hold a certificate with the key identifier of the CRL (authorityKeyIdentifier) and the name of the CRL issuer, with the cRLSign bit of keyUsage, and the signature of the CRL must be valid. Otherwise an error is returned (CERT_NOT_FOUND, VERIFY_FAILED, INVALID_KEY_USAGE or CRL_NOT_FOUND). The same checks apply to a CRL the library downloads itself. The CRL cache keeps the freshest CRL of every issuer, for segmented CRLs - of every segment.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                       |
| -------------- | ------- | ------------------------------ |
| bytes          | Base64  | Binary CRL data               |
| permanent      | Boolean | Flag to save the CRL in the CRL cache |

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                        |
| -------------- | ------- | ------------------------------- |
| crlId          | Base64  | CRL identifier               |
| isUnique       | Boolean | Certificate uniqueness flag |

### Request example

```
{
  "method": "ADD_CRL",
  "parameters": {
    "bytes": "MIIJajCCCRIC...15Wd5gBHHCg="
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "ADD_CRL",
  "result": {
    "crlId": "MIHtMIHlMQsw...0ZfQsgIDAULT",
    "isUnique": true
  }
}
```

## CRL_INFO method

The method is intended for obtaining the information stored in a CRL.

### Structure of the parameters field in the request

| **Field name**   | **Type** | **Description**                                                             |
| ---------------- | ------- | ---------------------------------------------------------------------------- |
| bytes            | Base64  | Binary CRL data. Mutually exclusive with the crlId field                              |
| crlId            | Base64  | CRL identifier. Mutually exclusive with the bytes field                             |
| showRevokedCerts | Boolean | Display the list of revoked certificates.<br>Default true |

### Structure of the result field in the response

| **Field name**    | **Type**                         | **Description**                                                                      |
| ----------------- | ------------------------------- | ----------------------------------------------------------------------------- |
| issuer            | Object                          | Issuer description                                                                  |
| thisUpdate        | Time                            | Creation time of the current CRL                                                   |
| nextUpdate        | Time                            | Creation time of the next CRL                                                  |
| countRevokedCerts | Integer                         | Number of revoked certificates                                            |
| authorityKeyId    | Hex                             | CA key identifier                                                        |
| crlNumber         | Hex                             | CRL issue sequence number                                                  |
| deltaCrlIndicator | Hex                             | Number of the full CRL issue. Optional                                       |
| distributionPoints | String[]                       | Array of full CRL storage URLs.<br>Optional                       |
| freshestCRL       | String[]                        | Array of delta CRL storage URLs.<br>Optional                    |
| revokedCerts      | Object[]<br>REVOKED_CERT_INFO[] | Array of revoked certificates<br>(REVOKED_CERT_INFO structure). Optional |

### Structure of the REVOKED_CERT_INFO field

| **Field name**  | **Type** | **Description**                                                                                                                                                                                                                                                                              |
| --------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| userCertificate | Hex     | Serial number of the revoked certificate                                                                                                                                                                                                                                                      |
| revocationDate  | Time    | Revocation time                                                                                                                                                                                                                                                                              |
| crlReason       | String  | Revocation reason. Optional. Possible<br>values:<br>"UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE",<br>"CA_COMPROMISE", "AFFILIATION_CHANGED",<br>"SUPERSEDED", "CESSATION_OF_OPERATION",<br>"CERTIFICATE_HOLD", "REMOVE_FROM_CRL",<br>"PRIVILEGE_WITHDRAWN", "AA_COMPROMISE" |
| invalidityDate  | Time    | Invalidity time                                                                                                                                                                                                                                                                              |

### Request example

```
{
  "method": "CRL_INFO",
  "parameters": {
    "bytes": "MIIJajCCCRIC...15Wd5gBHHCg="
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "CRL_INFO",
  "result": {
    "issuer": { "C": "UA", "SERIALNUMBER": "UA-12345678-0001", "CN": "Центр сертифікації ключів", "O": "Організація", "OU": "ЦСК", "L": "Київ" },
    "thisUpdate": "2021-07-31 06:00:00",
    "nextUpdate": "2021-08-07 06:00:00",
    "countRevokedCerts": 25,
    "authorityKeyId": "D0069AA0...9EA28CC7",
    "crlNumber": "0142D3",
    "revokedCerts": [
      { "userCertificate": "157791B95088...14000000", "revocationDate": "2019-04-17 15:16:22", "crlReason": "SUPERSEDED", "invalidityDate": "2019-04-17 15:16:22" },
      { "userCertificate": "157791B95088...35000000", "revocationDate": "2019-11-07 14:20:06", "crlReason": "CERTIFICATE_HOLD", "invalidityDate": "2019-11-07 14:20:06" },
      ...
    ]
  }
}
```

## LIST_CRLS method

The method is intended for obtaining a list of CRLs in the CRL cache.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                        |
| -------------- | ------- | ------------------------------------------------------------------------ |
| showCrlInfos   | Boolean | Output information for each CRL.<br>Optional, default false |
| offset         | Integer | Index of the first CRL.<br>Optional, default 0                    |
| pageSize       | Integer | Maximum number of CRLs. Optional                                  |

### Structure of the result field in the response

| **Field name** | **Type**              | **Description**                                                      |
| -------------- | -------------------- | ------------------------------------------------------------- |
| crlIds         | Base64[]             | Array of CRL identifiers                                     |
| crlInfos       | Object[]<br>CRL_INFO | Array of CRL information (CRL_INFO structure).<br>Optional |
| count          | Integer              | Number of CRLs                                                 |
| offset         | Integer              | Index of the first CRL                                            |
| pageSize       | Integer              | Maximum number of CRLs                                     |

### Structure of the CRL_INFO field

| **Field name**    | **Type** | **Description**                               |
| ----------------- | ------- | --------------------------------------- |
| crlId             | Base64  | CRL identifier                       |
| issuer            | Object  | Issuer description                            |
| thisUpdate        | Time    | Creation time of the current CRL             |
| nextUpdate        | Time    | Creation time of the next CRL            |
| countRevokedCerts | Integer | Number of revoked certificates      |
| authorityKeyId    | Hex     | CA key identifier                  |
| crlNumber         | Hex      | CRL issue sequence number                             |
| deltaCrlIndicator | Hex      | Number of the full CRL issue. Optional                  |
| distributionPoints | String[] | Array of full CRL storage URLs.<br>Optional |
| freshestCRL       | String[]  | Array of delta CRL storage URLs.<br>Optional |
| isObsolete        | Boolean  | Flag indicating that the CRL is obsolete                                  |

### Request example

```
{
  "method": "LIST_CRLS",
  "parameters": {
    "offset": 0,
    "showCrlInfos": true
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "LIST_CRLS",
  "result": {
    "crlIds": [ "MIHpMIHhMRYw...RltGE0ZbQutC", ... ],
    "crlInfos": [
      {
        "crlId": "MIHpMIHhMRYw...RltGE0ZbQutC",
        "issuer": { "C": "UA", "SERIALNUMBER": "UA-12345678-0001", "CN": "Центр сертифікації ключів", "O": "Організація", "OU": "ЦСК", "L": "Київ" },
        "thisUpdate": "2023-08-01 14:51:10",
        "nextUpdate": "2023-08-01 16:53:12",
        "countRevokedCerts": 118,
        "authorityKeyId": "D0069AA0...9EA28CC7",
        "crlNumber": "095178",
        "deltaCrlIndicator": "0947B1",
        "isObsolete": true
      },
      {
        "crlId": "MIHpMIHhMRYw...MDMzAgMJj9g=",
        "issuer": { "C": "UA", "SERIALNUMBER": "UA-12345678-0001", "CN": "Центр сертифікації ключів", "O": "Організація", "OU": "ЦСК", "L": "Київ" },
        "thisUpdate": "2023-08-01 16:53:12",
        "nextUpdate": "2023-08-01 18:53:12",
        "countRevokedCerts": 123,
        "authorityKeyId": "D0069AA0...9EA28CC7",
        "crlNumber": "095179",
        "deltaCrlIndicator": "0947B1"
      },
      ...
    ],
    "count": 4,
    "offset": 0,
    "pageSize": 4
  }
}
```

## REMOVE_CRL method

The method is intended for removing a specified CRL (optionally) and obsolete CRLs from the CRL cache. If a CRL identifier is specified in the request, the method first removes the specified CRL, and then all obsolete CRLs. Without a CRL identifier the method removes the obsolete and the temporary CRLs (added without "permanent" true). Response parameters: none.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                                                                        |
| -------------- | ------- | ------------------------------------------------------------------------------------------------ |
| crlId          | Base64  | CRL identifier in the CRL cache                                                                     |
| permanent      | Boolean | Flag to remove the CRL from the CRL storage location.<br>Optional, default false |

### Request example

```
{
  "method": "REMOVE_CRL",
  "parameters": {
    "crlId": "MIHtMIHlMQsw...0ZfQsgIDAULT",
    "permanent": true
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "REMOVE_CRL",
  "result": {}
}
```

## RANDOM_BYTES method

The method is intended for generating a cryptographically secure pseudorandom sequence.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                            |
| -------------- | -------- | ---------------------------------------------------------- |
| length         | Integer  | Length of the data in bytes: from 1 to 1048576 (1 MB),<br>else the error INVALID_PARAMETER is returned |

### Structure of the result field in the response

| **Field name** | **Type** | **Description**            |
| -------------- | -------- | -------------------------- |
| bytes          | Base64   | Generated random data      |

### Request example

```
{
  "method": "RANDOM_BYTES",
  "parameters": {
    "length": 32
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "RANDOM_BYTES",
  "result": {
    "bytes": "exW+I6VE8nAnKS7U+xtLxePF1V5dJXIIV2RevNW5LmM="
  }
}
```

## DIGEST method

The method is intended for hashing data. The hashAlgo or signAlgo parameter (only one of them at a time) is used to specify the hashing algorithm. The data to be hashed can be provided in one of three ways:

- directly as a base64-encoded string;

- as a full path to a file containing the data to be hashed (the file must be readable);

- as a pointer to and size of a memory region.

### Structure of the parameters field in the request

| **Field name** | **Type** | **Description**                                          |
| -------------- | -------- | -------------------------------------------------------- |
| hashAlgo       | String   | Hashing algorithm. Mutually exclusive with the<br>signAlgo field |
| signAlgo       | String   | Signature algorithm. Mutually exclusive with the hashAlgo field |
| bytes          | Base64   | Input data, if the data is given directly                |
| file           | String   | Input data stored in a file                              |
| ptr            | Hex      | Pointer to the data in memory                            |
| size           | Integer  | Length of the input data in memory                       |

SHAKE256 with the output of 512 bits has two identifiers: "2.16.840.1.101.3.4.2.12" (id-shake256) and "2.16.840.1.101.3.4.2.18" (id-shake256-len; RFC 8419, 2.3). The methods DIGEST, SIGN, BUILD_CMS_2PASS and VERIFY (a hash given with "isDigest") accept both and name the first one in their responses; the methods MODIFY_CMS and VERIFY name it for an Ed448 signature as well.

### Structure of the result field in the response

| **Field name** | **Type** | **Description**                            |
| -------------- | -------- | ------------------------------------------ |
| hashAlgo       | String   | Hashing algorithm that was used            |
| bytes          | Base64   | Hash function value of the data            |

### Request example, data given directly

```
{
  "method": "DIGEST",
  "parameters": {
    "hashAlgo": "2.16.840.1.101.3.4.2.1",
    "bytes": "VGhlIHF1aWNrIGJyb3duIGZve...IGRvZw=="
  }
}
```

### Request example, data stored in a file

```
{
  "method": "DIGEST",
  "parameters": {
    "hashAlgo": "2.16.840.1.101.3.4.2.1",
    "file": "~/docs/filename.doc"
  }
}
```

### Request example, data located in memory

```
{
  "method": "DIGEST",
  "parameters": {
    "hashAlgo": "2.16.840.1.101.3.4.2.1",
    "ptr": "000001940D2F8400",
    "size": 10000000
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "DIGEST",
  "result": {
    "hashAlgo": "2.16.840.1.101.3.4.2.1",
    "bytes": "16j7swfXgJRpypq8sAguT41...vzfJ5ZI="
  }
}
```

## ASN1_DECODE method

The method is intended for decoding DER-encoded ASN.1 data. The list of ASN.1 types that can be decoded is given in Appendix D.

### Structure of the parameters field in the request

| **Field name** | **Type**                   | **Description**                                  |
| -------------- | -------------------------- | ------------------------------------------------ |
| items          | Object[],<br>DECODE_ITEM[] | Array of structures containing the data to decode |

### Structure DECODE_ITEM

| **Field name** | **Type** | **Description**               |
| -------------- | -------- | ----------------------------- |
| bytes          | Base64   | Data to decode                |
| id             | String   | Data identifier. Optional     |

### Structure of the result field in the response

| **Field name** | **Type**                    | **Description**                              |
| -------------- | --------------------------- | -------------------------------------------- |
| decoded        | Object[],<br>DECODED_ITEM[] | Array of structures containing the decoded data |

### Structure DECODED_ITEM

| **Field name** | **Type**                    | **Description**                                                                                              |
| -------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------- |
| id             | String                      | Data identifier. Optional — present<br>if it was specified in the request                                    |
| tag            | String<br>or<br>Integer     | ASN.1 type identifier (tag):<br>String — for known tags (see Appendix D);<br>Integer — for unknown ones      |
| value          | Base64<br>Boolean<br>String | Decoded value according to the ASN.1 type                                                                    |
| integer        | Integer                     | Integer number. Optional                                                                                     |
| bytes          | Base64                      | Value without decoding. Optional                                                                             |
| error          | Boolean                     | Decoding error indicator. Optional —<br>present only in case of an error                                     |

### Request example

```
{
  "method": "ASN1_DECODE",
  "parameters": {
    "items": [
      { "id": "boolean-true", "bytes": "AQH/" },
      { "id": "integer-1", "bytes": "AgEB" },
      { "id": "integer-big", "bytes": "AhQ9tz578NV1sgEAAAABAAAAugAAAA==" },
      { "id": "octet-string", "bytes": "BAowMTIzNDU2Nzg5" },
      { "id": "null", "bytes": "BQA=" },
      { "id": "oid-12345", "bytes": "BgQqAwQF" },
      { "id": "printable-string", "bytes": "EytUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9n" },
      { "id": "utf8-string", "bytes": "DFzQodC/0YDQuNGC0L3QsCDQsdGD0YDQsCDQu9C40YHQuNGG0Y8g0YHRgtGA0LjQsdCw0ZQg0YfQtdGA0LXQtyDQu9C10LTQsNGH0L7Qs9C+INGB0L7QsdCw0LrRgw==" },
      { "id": "ia5-string", "bytes": "FitUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9n" },
      { "id": "utc-time", "bytes": "Fw0yMTA3MDgxMjM0NTZa" },
      { "id": "generalized-time", "bytes": "GA8yMDIxMDcwODEyMzQ1Nlo=" }
    ]
  }
}
```

### Response example
```
{
  "errorCode": 0,
  "method": "ASN1_DECODE",
  "result": {
    "decoded": [
      { "id": "boolean-true", "tag": "BOOLEAN", "value": true },
      { "id": "integer-1", "tag": "INTEGER", "value": "AQ==", "integer": 1 },
      { "id": "integer-big", "tag": "INTEGER", "value": "Pbc+e/DVdbIBAAAAAQAAALoAAAA=" },
      { "id": "octet-string", "tag": "OCTET_STRING", "value": "MDEyMzQ1Njc4OQ==" },
      { "id": "null", "tag": "NULL" },
      { "id": "oid-12345", "tag": "OID", "value": "1.2.3.4.5" },
      {
        "id": "printable-string",
        "tag": "PRINTABLE_STRING",
        "value": "The quick brown fox jumps over the lazy dog",
        "bytes": "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw=="
      },
      {
        "id": "utf8-string",
        "tag": "UTF8_STRING",
        "value": "Спритна бура лисиця стрибає через ледачого собаку",
        "bytes": "0KHQv9GA0LjRgtC90LAg0LHRg9GA0LAg0LvQuNGB0LjRhtGPINGB0YLRgNC40LHQsNGUINGH0LXRgNC10Lcg0LvQtdC00LDRh9C+0LPQviDRgdC+0LHQsNC60YM="
      },
      {
        "id": "ia5-string",
        "tag": "IA5_STRING",
        "value": "The quick brown fox jumps over the lazy dog",
        "bytes": "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw=="
      },
      {
        "id": "utc-time",
        "tag": "UTC_TIME",
        "value": "2021-07-08 12:34:56",
        "integer": 1625747696000
      },
      {
        "id": "generalized-time",
        "tag": "GENERALIZED_TIME",
        "value": "2021-07-08 12:34:56",
        "integer": 1625747696000
      }
    ]
  }
}
```

## ASN1_ENCODE method

The method is intended for encoding data according to ASN.1 DER encoding. The list of ASN.1 types that can be encoded is given in Appendix D.

### Structure of the parameters field in the request

| **Field name** | **Type**                   | **Description**                                  |
| -------------- | -------------------------- | ------------------------------------------------ |
| items          | Object[],<br>ENCODE_ITEM[] | Array of structures containing the data to encode |

### Structure ENCODE_ITEM

| **Field name** | **Type**                    | **Description**                                          |
| -------------- | --------------------------- | -------------------------------------------------------- |
| tag            | String                      | ASN.1 type identifier (tag)                              |
| value          | Base64<br>Boolean<br>String | Data to encode. Optional, depends on the<br>type         |
| integer        | Integer                     | Integer number. Optional, depends on the type            |
| id             | String                      | Data identifier. Optional                                |

### Structure of the result field in the response

| **Field name** | **Type**                     | **Description**                              |
| -------------- | ---------------------------- | -------------------------------------------- |
| encoded        | Object[],<br>ENCODED_ITEM[]  | Array of structures containing the encoded data |

### Structure ENCODED_ITEM

| **Field name** | **Type** | **Description**                                                           |
| -------------- | -------- | -------------------------------------------------------------------------- |
| bytes          | Base64   | Encoded data                                                              |
| id             | String   | Data identifier. Optional                                                 |
| error          | Boolean  | Encoding error indicator. Optional —<br>present only in case of an error  |

### Request example

```
{
  "method": "ASN1_ENCODE",
  "parameters": {
    "items": [
      {
        "id": "boolean-FALSE",
        "tag": "BOOLEAN",
        "value": false
      }, {
        "id": "boolean-TRUE",
        "tag": "BOOLEAN",
        "value": true
      }, {
        "id": "integer-1-as-integer",
        "tag": "INTEGER",
        "integer": 1
      }, {
        "id": "integer-2-as-value",
        "tag": "INTEGER",
        "value": "Ag=="
      }, {
        "id": "integer-big",
        "tag": "INTEGER",
        "value": "Pbc+e/DVdbIBAAAAAQAAALoAAAA="
      }, {
        "id": "octet-string",
        "tag": "OCTET_STRING",
        "value": "MDEyMzQ1Njc4OQ=="
      }, {
        "id": "null",
        "tag": "NULL"
      },
      {
        "id": "oid-12345",
        "tag": "OID",
        "value": "1.2.3.4.5"
      }, {
        "id": "printable-string",
        "tag": "PRINTABLE_STRING",
        "value": "The quick brown fox jumps over the lazy dog"
      }, {
        "id": "utf8-string",
        "tag": "UTF8_STRING",
        "value": "Спритна бура лисиця стрибає через ледачого собаку"
      }, {
        "id": "ia5-string",
        "tag": "IA5_STRING",
        "value": "The quick brown fox jumps over the lazy dog"
      }, {
        "id": "utc-time-as-unixtime",
        "tag": "UTC_TIME",
        "integer": 1625747696000
      }, {
        "id": "utc-time-as-text",
        "tag": "UTC_TIME",
        "value": "2021-07-08 12:34:56"
      }, {
        "id": "generalized-time-as-unixtime",
        "tag": "GENERALIZED_TIME",
        "integer": 1625747696000
      }, {
        "id": "generalized-time-as-text",
        "tag": "GENERALIZED_TIME",
        "value": "2021-07-08 12:34:56"
      }
    ]
  }
}
```

### Response example

```
{
  "errorCode": 0,
  "method": "ASN1_ENCODE",
  "result": {
    "encoded": [
      { "id": "boolean-FALSE", "bytes": "AQEA" },
      { "id": "boolean-TRUE", "bytes": "AQH/" },
      { "id": "integer-1-as-integer", "bytes": "AgEB" },
      { "id": "integer-2-as-value", "bytes": "AgEC" },
      { "id": "integer-big", "bytes": "AhQ9tz578NV1sgEAAAABAAAAugAAAA==" },
      { "id": "octet-string", "bytes": "BAowMTIzNDU2Nzg5" },
      { "id": "null", "bytes": "BQA=" },
      { "id": "oid-12345", "bytes": "BgQqAwQF" },
      { "id": "printable-string", "bytes": "EytUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9n" },
      { "id": "utf8-string", "bytes": "DFzQodC/0YDQuNGC0L3QsCDQsdGD0YDQsCDQu9C40YHQuNGG0Y8g0YHRgtGA0LjQsdCw0ZQg0YfQtdGA0LXQtyDQu9C10LTQsNGH0L7Qs9C+INGB0L7QsdCw0LrRgw==" },
      { "id": "ia5-string", "bytes": "FitUaGUgcXVpY2sgYnJvd24gZm94IGp1bXBzIG92ZXIgdGhlIGxhenkgZG9n" },
      { "id": "utc-time-as-unixtime", "bytes": "Fw0yMTA3MDgxMjM0NTZa" },
      { "id": "utc-time-as-text", "bytes": "Fw0yMTA3MDgxMjM0NTZa" },
      { "id": "generalized-time-as-unixtime", "bytes": "GA8yMDIxMDcwODEyMzQ1Nlo=" },
      { "id": "generalized-time-as-text", "bytes": "GA8yMDIxMDcwODEyMzQ1Nlo=" }
    ]
  }
}
```

# Appendix A. Error codes

Table A.1. Error codes

| **Code**                           | **Value**    | **Description**                                                                                                                                                                             |
| ---------------------------------- | ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RET_OK`                           | 0            | Operation completed successfully                                                                                                                                                          |
| `RET_UAPKI_GENERAL_ERROR`          | 0x1001       | Undefined error                                                                                                                                                                           |
| `RET_UAPKI_CONNECTION_ERROR`       | 0x1002       | Server connection error                                                                                                                                                                   |
| `RET_UAPKI_INVALID_JSON_FORMAT`    | 0x1003       | Invalid JSON request format                                                                                                                                                               |
| `RET_UAPKI_INVALID_METHOD`         | 0x1004       | Method does not exist                                                                                                                                                                     |
| `RET_UAPKI_INVALID_PARAMETER`      | 0x1005       | Invalid parameter                                                                                                                                                                         |
| `RET_UAPKI_UNKNOWN_PROVIDER`       | 0x1006       | Unknown provider                                                                                                                                                                          |
| `RET_UAPKI_FILENAME_REQUIRED`      | 0x1007       | A file name is required as the storage identifier                                                                                                                                         |
| `RET_UAPKI_LOGIN_REQUIRED`         | 0x1008       | A user name is required                                                                                                                                                                   |
| `RET_UAPKI_NOT_INITIALIZED`        | 0x1009       | Library not initialized                                                                                                                                                                   |
| `RET_UAPKI_ALREADY_INITIALIZED`    | 0x100A       | Library already initialized                                                                                                                                                               |
| `RET_UAPKI_NO_STORAGE`             | 0x100B       | Storage not opened                                                                                                                                                                        |
| `RET_UAPKI_KEY_NOT_SELECTED`       | 0x100C       | Key not selected                                                                                                                                                                          |
| `RET_UAPKI_INVALID_KEY_USAGE`      | 0x100D       | The key cannot be used for the operation according to<br>its intended purpose                                                                                                             |
| `RET_UAPKI_UNSUPPORTED_ALG`        | 0x100E       | Cryptographic primitive not supported                                                                                                                                                     |
| `RET_UAPKI_INVALID_HASH_SIZE`      | 0x100F       | Invalid hash value size                                                                                                                                                                   |
| `RET_UAPKI_INVALID_KEY_ID`         | 0x1010       | Invalid key identifier                                                                                                                                                                    |
| `RET_UAPKI_JSON_FAILURE`           | 0x1011       | JSON subsystem error                                                                                                                                                                      |
| `RET_UAPKI_INVALID_BIT_STRING`     | 0x1012       | ASN.1 error                                                                                                                                                                               |
| `RET_UAPKI_UNEXPECTED_BIT_STRING`  | 0x1013       | ASN.1 error                                                                                                                                                                               |
| `RET_UAPKI_TOO_LONG_BIT_STRING`    | 0x1014       | ASN.1 error                                                                                                                                                                               |
| `RET_UAPKI_TIME_ERROR`             | 0x1015       | Invalid time                                                                                                                                                                              |
| `RET_UAPKI_NOT_SUPPORTED`          | 0x1016       | Not supported                                                                                                                                                                             |
| `RET_UAPKI_NOT_ALLOWED`            | 0x1017       | Not allowed                                                                                                                                                                               |
| `RET_UAPKI_OFFLINE_MODE`           | 0x1018       | An attempt to perform an operation for which there is not<br>enough information (access to trust-service online resources<br>is required) while offline mode is enabled. For example,<br>current CRLs are missing |
| `RET_UAPKI_STORAGE_NOT_OPEN`       | 0x1019       | Storage not opened                                                                                                                                                                        |
| `RET_UAPKI_PROVIDER_NOT_LOADED`    | 0x101A       | Storage library not loaded                                                                                                                                                                |
| `RET_UAPKI_UNSUPPORTED_CMAPI`      | 0x101B       | The storage library does not support this operation                                                                                                                                      |
| `RET_UAPKI_STORAGE_ALREADY_OPENED` | 0x101C       | Storage already opened                                                                                                                                                                    |
| `RET_UAPKI_INVALID_SESSION`        | 0x101D       | Invalid session handle (uapki_session_process)                                                                                                                                           |
| `RET_UAPKI_INVALID_SHARED_MEMORY`  | 0x101E       | Invalid shared memory handle (uapki_session_process, uapki_session_shared_memory_process)                                                                                               |
| `RET_UAPKI_BUFFER_TOO_SMALL`       | 0x101F       | The memory for the result is too small (output of the ENCRYPT and DECRYPT methods); the size needed is in the size field of the response                                                |
| `RET_UAPKI_FILE_OPEN_ERROR`        | 0x1020       | File open error                                                                                                                                                                           |
| `RET_UAPKI_FILE_READ_ERROR`        | 0x1021       | File read error                                                                                                                                                                           |
| `RET_UAPKI_FILE_WRITE_ERROR`       | 0x1022       | File write error                                                                                                                                                                          |
| `RET_UAPKI_FILE_GET_SIZE_ERROR`    | 0x1023       | Error determining file size                                                                                                                                                               |
| `RET_UAPKI_FILE_DELETE_ERROR`      | 0x1024       | File delete error                                                                                                                                                                         |
| `RET_UAPKI_HTTP_STATUS_NOT_OK`     | 0x1025       | Server response not successful                                                                                                                                                            |
| `RET_UAPKI_INVALID_CONTENT_INFO`   | 0x1030       | Invalid signature or encrypted data structure                                                                                                                                             |
| `RET_UAPKI_INVALID_STRUCT`         | 0x1031       | Invalid (or unsupported) ASN.1 structure                                                                                                                                                  |
| `RET_UAPKI_INVALID_STRUCT_VERSION` | 0x1032       | Invalid (or unsupported) ASN.1 structure<br>version number                                                                                                                                |
| `RET_UAPKI_CONTENT_NOT_PRESENT`                  | 0x1033 | No data for signature verification                 |
| `RET_UAPKI_INVALID_ATTRIBUTE`                    | 0x1034 | Invalid signature attributes                       |
| `RET_UAPKI_ATTRIBUTE_NOT_PRESENT`                | 0x1035 | Signature attributes missing                       |
| `RET_UAPKI_EXTENSION_NOT_PRESENT`                | 0x1036 | Required extensions missing                        |
| `RET_UAPKI_EXTENSION_NOT_SET_CRITICAL`     | 0x1037 | Missing extensions not marked as critical          |
| `RET_UAPKI_INVALID_COUNT_ITEMS`                  | 0x1038 | Invalid number of items                            |
| `RET_UAPKI_INVALID_DIGEST`                       | 0x1039 | Invalid digest                                     |
| `RET_UAPKI_OTHER_RECIPIENT`                      | 0x103A | File encrypted for a different recipient           |
| `RET_UAPKI_INDEX_OUT_OF_RANGE`                   | 0x103B | Index out of range                                 |
| `RET_UAPKI_INVALID_CONTENT_TYPE`                 | 0x103C | Invalid content type                               |
| `RET_UAPKI_CERT_STORE_LOAD_ERROR`                | 0x1040 | Certificate cache load error                       |
| `RET_UAPKI_CERT_NOT_FOUND`                       | 0x1041 | Certificate not found                              |
| `RET_UAPKI_CERT_VALIDITY_NOT_BEFORE_ERROR` | 0x1042 | Certificate validity period has not started yet    |
| `RET_UAPKI_CERT_VALIDITY_NOT_AFTER_ERROR`  | 0x1043 | Certificate validity period has expired            |
| `RET_UAPKI_CERT_ISSUER_NOT_FOUND`                | 0x1044 | Issuer certificate not found                       |
| `RET_UAPKI_CERT_STATUS_REVOKED`                  | 0x1045 | Certificate revoked                                |
| `RET_UAPKI_CERT_STATUS_UNKNOWN`                  | 0x1046 | Certificate status undetermined                    |
| `RET_UAPKI_CERT_NOT_TRUSTED`                     | 0x1047 | Certificate is not trusted                         |
| `RET_UAPKI_CERT_CHAIN_NOT_FOUND`                 | 0x1048 | Certificate chain not built                        |
| `RET_UAPKI_CRL_STORE_LOAD_ERROR`                 | 0x1050 | CRL cache load error                               |
| `RET_UAPKI_CRL_URL_NOT_PRESENT`                  | 0x1051 | CRL distribution point missing                     |
| `RET_UAPKI_CRL_NOT_DOWNLOADED`                   | 0x1052 | CRL download error                                 |
| `RET_UAPKI_CRL_NOT_FOUND`                        | 0x1053 | CRL not found                                      |
| `RET_UAPKI_CRL_EXPIRED`                          | 0x1054 | CRL validity period has expired                    |
| `RET_UAPKI_OCSP_URL_NOT_PRESENT`                 | 0x1060 | OCSP access point missing                          |
| `RET_UAPKI_OCSP_NOT_RESPONDING`                  | 0x1061 | OCSP server not responding                         |
| `RET_UAPKI_OCSP_RESPONSE_NOT_SUCCESSFUL`   | 0x1062 | OCSP response not successful                       |
| `RET_UAPKI_OCSP_RESPONSE_VERIFY_FAILED`    | 0x1063 | Invalid OCSP response signature                    |
| `RET_UAPKI_OCSP_RESPONSE_VERIFY_ERROR`     | 0x1064 | Error while validating the OCSP response signature |
| `RET_UAPKI_OCSP_RESPONSE_INVALID_NONCE`    | 0x1065 | The nonce fields of the OCSP response and request do not match |
| `RET_UAPKI_OCSP_RESPONSE_INVALID`                | 0x1066 | OCSP response structure is invalid                 |
| `RET_UAPKI_TSP_URL_NOT_PRESENT`                  | 0x1070 | TSP server access point not specified              |
| `RET_UAPKI_TSP_NOT_RESPONDING`                   | 0x1071 | TSP server not responding                          |
| `RET_UAPKI_TSP_RESPONSE_NOT_GRANTED`       | 0x1072 | Timestamp not granted                              |
| `RET_UAPKI_TSP_RESPONSE_NOT_EQUAL_REQUEST` | 0x1073 | TSP response does not match the request            |
| `RET_UAPKI_TSP_RESPONSE_INVALID`                 | 0x1074 | TSP response structure is invalid                  |
| `RET_UAPKI_TRUST_LIST_INVALID`                   | 0x1078 | The trusted list does not conform to the format    |
| `RET_UAPKI_TRUST_LIST_VERIFY_FAILED`             | 0x1079 | Invalid signature of the trusted list              |
| `RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED`        | 0x107A | The certificate that signs the trusted list is not trusted for that |
| `RET_UAPKI_TRUST_LIST_OBSOLETE`                  | 0x107B | A trusted list with a greater sequence number is accepted |
| `RET_UAPKI_CERT_TRUSTED_NOT_REMOVABLE`          | 0x107C | A certificate trusted at the initialization is not removed |
| `RET_UAPKI_TRUST_LIST_NOT_FOUND`                | 0x107D | There is no such trusted list |

Table A.2. Storage error codes

| **Code**                                           | **Value**    | **Description**                                           |
| -------------------------------------------------- | ------------ | -------------------------------------------------------- |
| `RET_OK`                                           | 0            | Operation completed successfully                          |
| `RET_CM_GENERAL_ERROR`                             | 0x0401       | Undefined storage provider error                          |
| `RET_CM_INVALID_PARAMETER`                         | 0x0402       | Invalid parameter                                         |
| `RET_CM_LIBRARY_NOT_LOADED`                        | 0x0403       | Storage provider load error                               |
| `RET_CM_ALREADY_INITIALIZED`                       | 0x0404       | Storage provider already initialized                      |
| `RET_CM_NOT_INITIALIZED`                           | 0x0405       | Storage provider not initialized                          |
| `RET_CM_UNSUPPORTED_API`                           | 0x0406       | Function not supported by the storage provider            |
| `RET_CM_UNSUPPORTED_PARAMETER`                     | 0x0407       | Parameter not supported by the storage provider           |
| `RET_CM_NO_SESSION`                                | 0x0408       | Storage session not opened                                |
| `RET_CM_INVALID_MECHANISM`                         | 0x0409       | Invalid cryptographic primitive<br>identifier             |
| `RET_CM_UNSUPPORTED_MAC`                           | 0x040A       | Unsupported MAC calculation algorithm                     |
| `RET_CM_INVALID_MAC`                               | 0x040B       | Invalid MAC                                               |
| `RET_CM_WITHOUT_MAC`                               | 0x040C       | MAC missing                                               |
| `RET_CM_INVALID_CONTENT_INFO`                      | 0x040D       | Invalid signature or encrypted data structure             |
| `RET_CM_UNSUPPORTED_CONTENT_INFO`                  | 0x040E       | Invalid (or unsupported) ASN.1 structure                  |
| `RET_CM_INVALID_SAFE_BAG`                          | 0x040F       | Invalid structure of encrypted data or keys               |
| `RET_CM_NOT_AUTHORIZED`                            | 0x0410       | User not authorized                                       |
| `RET_CM_INVALID_PASSWORD`                          | 0x0411       | Invalid password                                          |
| `RET_CM_READONLY_SESSION`                          | 0x0412       | Storage opened read-only                                  |
| `RET_CM_BAG_NOT_FOUND`                             | 0x0413       | Invalid ASN.1 structure                                   |
| `RET_CM_KEY_NOT_FOUND`                             | 0x0414       | Key not found on the storage                              |
| `RET_CM_CERTIFICATE_NOT_FOUND`                     | 0x0415       | Certificate not found on the storage                      |
| `RET_CM_KEY_NOT_SELECTED`                          | 0x0416       | Current key not selected                                  |
| `RET_CM_UNSUPPORTED_ALG`                           | 0x0417       | Cryptographic primitive not supported                     |
| `RET_CM_UNSUPPORTED_CIPHER_ALG`                    | 0x0418       | Encryption algorithm not supported                        |
| `RET_CM_UNSUPPORTED_ELLIPTIC_CURVE`                | 0x0419       | Elliptic curve not supported                              |
| `RET_CM_UNSUPPORTED_RSA_LEN`                       | 0x041A       | RSA key length not supported                              |
| `RET_CM_UNSUPPORTED_KEY_DERIVATION_FUNC_ALG` | 0x041B       | Key derivation function not supported                     |
| `RET_CM_INVALID_HASH`                              | 0x041C       | Invalid hash value                                        |
| `RET_CM_INVALID_KEY`                               | 0x041D       | Invalid key                                               |
| `RET_CM_INVALID_ELLIPTIC_CURVE`                    | 0x041E       | Invalid elliptic curve                                    |
| `RET_CM_INVALID_UTF8_STR`                          | 0x041F       | Invalid UTF8 string                                       |
| `RET_CM_INVALID_JSON`                              | 0x0420       | Invalid JSON format                                       |
| `RET_CM_INVALID_PARAM_DH`                          | 0x0421       | Invalid key agreement protocol parameters                 |
| `RET_CM_UNSUPPORTED_KEY_CONTAINER`                 | 0x0422       | Unsupported key format                                    |
| `RET_CM_UNSUPPORTED_FORMAT`                        | 0x0423       | Unsupported format                                        |
| `RET_CM_CONNECTION_ERROR`                          | 0x0424       | Connection error                                          |
| `RET_CM_INVALID_RESPONSE`                          | 0x0425       | Invalid response                                          |
| `RET_CM_RESPONSE_ERROR`                            | 0x0426       | Invalid response                                          |
| `RET_CM_ACCESS_DENIED`                             | 0x0427       | Access denied                                             |
| `RET_CM_JSON_FAILURE`                              | 0x0428       | JSON subsystem error                                      |
| `RET_CM_STORAGE_NOT_OPEN`                          | 0x0429       | No storage is open                                        |
| `RET_CM_TOKEN_ERROR`                               | 0x042A       | Hardware storage error                                    |
| `RET_CM_TOKEN_NO_FREE_SESSIONS` | 0x042B | Hardware storage is busy                    |
| `RET_CM_TOKEN_NO_FREE_SPACE`    | 0x042C | No free space on the hardware storage       |
| `RET_CM_TOKEN_ALREADY_LOGGED`   | 0x042D | User already authenticated                  |
| `RET_CM_TOKEN_RESERVED`         | 0x042E | Hardware storage is reserved                |
| `RET_CM_STORAGE_NOT_FOUND`      | 0x042F | Storage not found                           |
| `RET_CM_FILE_OPEN_ERROR`        | 0x0430 | File open error                             |
| `RET_CM_FILE_READ_ERROR`        | 0x0431 | File read error                             |
| `RET_CM_FILE_WRITE_ERROR`       | 0x0432 | File write error                            |
| `RET_CM_FILE_DELETE_ERROR`      | 0x0433 | File delete error                           |
| `RET_CM_DECODE_ASN1_ERROR`      | 0x0434 | ASN.1 decoding error                        |
| `RET_CM_ENCODE_ASN1_ERROR`      | 0x0435 | ASN.1 DER-encoding error                    |
| `RET_CM_PASSWORD_NOT_SET`       | 0x0436 | Password not set                            |
| `RET_CM_INVALID_CERTIFICATE`    | 0x0437 | Invalid certificate                         |
| `RET_CM_INVALID_KEYID`          | 0x0438 | Invalid key identifier                      |
| `RET_CM_INVALID_WRAPPED_KEY`    | 0x0439 | Invalid or corrupted wrapped key            |

# Appendix B. Signature formats

Table B.1. Signature formats supported by the library

| **Format name**           | **Short description**                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RAW`                    | The raw output data sequence of the digital signature. Has a specific binary format for each<br>digital signature algorithm.                                                                                                                                                                                                                                                                                                                                                                |
| `CMS`                    | Basic signature format with signer identification by the public key<br>identifier.<br>Has two mandatory signed attributes:<br>1) contentType;<br>2) messageDigest.                                                                                                                                                                                                                                                                                                                          |
| `CAdES-BES`              | Basic signature format with signer identification by the identifier of the<br>signer's certificate.<br>Has three mandatory signed attributes:<br>1) contentType;<br>2) messageDigest;<br>3) signingCertificateV2.                                                                                                                                                                                                                                                                          |
| `CAdES-T`                | A signature format that is an extended variant of the CAdES-BES format with a<br>timestamp on the signature (timeStampToken).<br>Has three mandatory signed attributes:<br>1) contentType;<br>2) messageDigest;<br>3) signingCertificateV2.<br>The timestamp on the data (contentTimestamp) is an optional signed attribute added<br>by the includeContentTS parameter.<br>Has one mandatory unsigned attribute:<br>1) timeStampToken. |
| `CAdES-C`                | A signature format that is an extended variant of the CAdES-T format with two<br>additional unsigned attributes: certificateRefs and revocationRefs.<br>The signed attributes are those of CAdES-T.<br>Has three mandatory unsigned attributes:<br>1) timeStampToken;<br>2) certificateRefs;<br>3) revocationRefs.<br>Only CRLs are used to check certificate status; accordingly, the<br>revocationRefs attribute contains references to the CRLs used; if the status is<br>told by a delta CRL - to it and to the full CRL it completes<br>(ETSI EN 319 122-1, A.1.2.1). |
| `CAdES-XL`               | A signature format that is an extended variant of the CAdES-C format with two<br>additional unsigned attributes: certValues and revocationValues.<br>The signed attributes are those of CAdES-T.<br>Has 5 mandatory unsigned attributes:<br>1) timeStampToken;<br>2) certificateRefs;<br>3) revocationRefs;<br>4) certValues;<br>5) revocationValues.<br>The status of the certificates is told by OCSP only, the revocationValues attribute<br>holds OCSP responses; for a certificate without the address of an OCSP service the<br>error OCSP_URL_NOT_PRESENT is returned. |
| `CAdES-A`                | A signature format that is an extended variant of the CAdES-XL format with one<br>additional unsigned attribute — the archive timestamp<br>archiveTimestampV3 whose token has the ats-hash-index-v3 attribute<br>(ETSI EN 319 122-1, 5.5.2, 5.5.3; earlier versions of the library added<br>ats-hash-index or no index to the token).<br>The signed attributes are those of CAdES-T; the status of the certificates, as in CAdES-XL,<br>is told by OCSP only.<br>Has 6 mandatory unsigned attributes:<br>1) timeStampToken;<br>2) certificateRefs;<br>3) revocationRefs;<br>4) certValues;<br>5) revocationValues;<br>6) archiveTimestampV3.                                                            |
| `CAdES-B-LT`             | The baseline format of the B-LT level of ETSI EN 319 122-1: CAdES-T with the signingTime attribute,<br>all the certificates used for the validation (including the trusted root) are in<br>SignedData.certificates, and the CRLs and OCSP responses (RFC 5940) are in SignedData.crls.<br>There are no certificateRefs, revocationRefs, certValues and revocationValues attributes. |
| `CAdES-B-LTA`            | The baseline format of the B-LTA level of ETSI EN 319 122-1: CAdES-B-LT with an archive time-stamp<br>archive-time-stamp-v3 whose token has the ats-hash-index-v3 attribute (5.5.2, 5.5.3). |

The CMS/CAdES family of formats allows the use of optional attributes. For example, the signingTime attribute is used among the signed attributes. Depending on the task, non-standard attributes may be used (within the CMS/CAdES standard).

For compatibility the SIGN and BUILD_CMS_2PASS methods accept the names "CAdES-LT" and "CAdES-LTA" as synonyms of "CAdES-XL" and "CAdES-A" respectively. These are not the B-LT and B-LTA levels of the baseline signatures of ETSI EN 319 122-1: those keep the validation data in SignedData and have no reference and value attributes. If the signature format is not specified (empty string), "CAdES-BES" is used by default.

The signature formats of an XML document — "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT" and "XAdES-B-LTA" (ETSI EN 319 132-1) — are described in the section "XAdES formats" of the SIGN method, the names of the formats on validation — in the section "Signature of an XML document (XAdES)" of the VERIFY method.

# Appendix C. Certificate extensions

Table C.1. Certificate extensions that can be decoded in CERT_INFO

| **Extension name**            | **OID**              | **Short description**                                   |
| ---------------------------- | -------------------- | ------------------------------------------------------- |
| `authorityInfoAccess`        | `1.3.6.1.5.5.7.1.1`  | Information about issuer resources                      |
| `authorityKeyIdentifier`     | `2.5.29.35`          | Key identifier of the certificate<br>issuer             |
| `basicConstraints`           | `2.5.29.19`          | Basic constraints                                       |
| `cRLDistributionPoints`      | `2.5.29.31`          | References to the storage addresses<br>of full CRL files |
| `certificatePolicies`        | `2.5.29.32`          | Certificate policies                                    |
| `extKeyUsage`                | `2.5.29.37`          | Extended key usage                                      |
| `freshestCRL`                | `2.5.29.46`          | References to the storage addresses<br>of delta CRL files |
| `issuerAltName`              | `2.5.29.18`          | Issuer alternative name                                 |
| `keyUsage`                   | `2.5.29.15`          | Key usage                                               |
| `ocspNoCheck`                | `1.3.6.1.5.5.7.48.1.5` | ocsp-no-check indicator                               |
| `qcStatements`               | `1.3.6.1.5.5.7.1.3`  | Qualified certificate profiles                          |
| `subjectAltName`             | `2.5.29.17`          | Subject alternative name                                |
| `subjectDirectoryAttributes` | `2.5.29.9`           | Additional signer attributes                            |
| `subjectInfoAccess`          | `1.3.6.1.5.5.7.1.11` | Information about resources available<br>to the certificate holder |
| `subjectKeyIdentifier`       | `2.5.29.14`          | Key identifier of the certificate<br>holder             |

Table C.2. KEY_USAGE extension values

| **Field name**    | **Type** | **Description**                                              |
| ----------------- | ------- | ------------------------------------------------------------- |
| digitalSignature  | Boolean | Optional, default false                                       |
| contentCommitment | Boolean | Synonym of nonRepudiation.<br>Optional, default false         |
| keyEncipherment   | Boolean | Optional, default false                                       |
| dataEncipherment  | Boolean | Optional, default false                                       |
| keyAgreement      | Boolean | Optional, default false                                       |
| keyCertSign       | Boolean | Optional, default false                                       |
| crlSign           | Boolean | Optional, default false                                       |
| encipherOnly      | Boolean | Optional, default false                                       |
| decipherOnly      | Boolean | Optional, default false                                       |

# Appendix D. ASN1 types

Table D.1. ASN1 types supported by the ASN1_DECODE and ASN1_ENCODE methods

| **ASN1 type name**  | **Short description**                                               |
| ------------------- | ------------------------------------------------------------------- |
| `BOOLEAN`           | Boolean value                                                       |
| `INTEGER`           | Integer                                                             |
| `BIT_STRING`        | Bit sequence (ASN1_DECODE only)                                     |
| `OCTET_STRING`      | Arbitrary byte (octet) sequence                                     |
| `NULL`              | Absent value                                                        |
| `OID`               | Object identifier                                                   |
| `ENUMERATED`        | Enumerated type (ASN1_DECODE only)                                  |
| `PRINTABLE_STRING`  | Text encoded in the printable subset of ASCII                       |
| `UTF8_STRING`       | Text in UTF-8 encoding                                              |
| `IA5_STRING`        | Text in IA-5 encoding (first part of the ASCII table)               |
| `BMP_STRING`        | Text in UCS-2 encoding (ASN1_DECODE only)                           |
| `UTC_TIME`          | Coordinated Universal Time without century (year given as 2 digits) |
| `GENERALIZED_TIME`  | Coordinated Universal Time with century (year given as 4 digits)    |

Types marked "ASN1_DECODE only" are supported only during decoding; the ASN1_ENCODE method does not encode them.

# Appendix E. Certificate description elements

Table E.1. Certificate description elements in the RDNAME_INFO structure \*

| **Name**       | **OID**    | **Distinguished name** |
| -------------- | ---------- | ---------------------- |
| `C`            | `2.5.4.6`  | country                |
| `CN`           | `2.5.4.3`  | commonName             |
| `G`            | `2.5.4.42` | givenName              |
| `L`            | `2.5.4.7`  | locality               |
| `O`            | `2.5.4.10` | organization           |
| `OI`           | `2.5.4.97` | organizationIdentifier |
| `OU`           | `2.5.4.11` | organizationalUnit     |
| `S`            | `2.5.4.8`  | state                  |
| `SERIALNUMBER` | `2.5.4.5`  | serialNumber           |
| `SN`           | `2.5.4.4`  | surname                |
| `STREET`       | `2.5.4.9`  | streetAddress          |
| `TITLE`        | `2.5.4.12` | title                  |

- if a certificate description element is unknown (not present in the table), the OID value is used instead of the name.
