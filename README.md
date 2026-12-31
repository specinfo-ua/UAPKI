# UAPKI

The UAPKI is crypto library for using in PKI with support of Ukrainian and international cryptographic standards.
Fork of [Cryptonite](https://github.com/privat-it/cryptonite).

The Ukrainian state expertise in the field of cryptographic protection of information is in progress.

## Branches

+ main. Development of version 3.x (work in progress, API may change).
+ v2. Stable version 2.x, bug fixes only.

## Project structure

+ library. Directory contains c/cpp libraries of The UAPKI Project
  + uapki. Main library with JSON that implements interface for message signing and verification, private key and CSR generation, certificate verification and other. It is the one shared library to ship (uapki.dll, libuapki.so, libuapki.dylib): uapkic, uapkif and the providers cm-pkcs12 and cm-pkcs11 are built into it.
  + uapkic. Cryptoprimitives (symmetric and stream ciphers, hashes, MACs, signatures etc.). Also built as a separate library, for the tests of the algorithms and for the applications in apps.
  + uapkif. ASN.1 encoder/decoder, implements parsing and constructing most of ASN.1 encoded cryptographic data. Also built as a separate library, for the applications in apps.
  + cm-pkcs12, cm-pkcs11. Providers that work with secure storages of private keys (files and PKCS #11 devices). This is private key isolation level. PKCS #11 libraries and other providers (cm-*) are loaded at run time.
  + test. Application for testing library and use as examples of library calls.
+ apps. Directory contains applications built on the library (see [apps/README.md](apps/README.md)).
+ integration. Directory contains components for embedding library into applications developed with other programming languages.
+ doc. Directory contains manual for developers.

## Supported cryptographic algorithms

+ Digital signatures: DSTU 4145-2002, DSTU 9212:2023 (Vershyna), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), ECDSA, SM2, EdDSA (Ed25519, Ed448), RSA (PKCS #1 v1.5, PSS)
+ Hashes: DSTU 7564:2014 (Kupyna), GOST 34.311 (RFC 5831), SHA-1, SHA-2, SHA-3 and SHAKE, SM3
+ Message authentication codes: HMAC with all the hashes but SHAKE, Kupyna KMAC, Kalyna CMAC and GMAC, AES CMAC, CBC-MAC, DSTU 9311:2024 (GOST 28147-89)
+ Symmetric ciphers: DSTU 7624:2014 (Kalyna), DSTU 8845:2019 (Strumok), DSTU 9311:2024 (GOST 28147-89), AES, DES, TDES
+ Key wrap: Kalyna KW, AES KW and KWP, the national key wrap with DSTU 9311:2024 (GOST 28147-89) and Kalyna
+ Asymmetric encryption and key encapsulation: DSTU 8961:2019 (Skelya), DSTU 9041:2020, ML-KEM (FIPS 203), RSA (OAEP, PKCS #1 v1.5)
+ Key agreement: ECDH, X25519, X448
+ Key derivation: PBKDF2, HKDF, the KDF of ANSI X9.63, KDF2, the national KDF with Kupyna and with GOST 34.311 (RFC 5831)
+ Random numbers: HMAC_DRBG (SP 800-90A) seeded from the operating system and a jitter entropy source (in WebAssembly from the operating system only)

### National standards awaiting clarification

DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020 are checked against the examples printed in the standards. In some places the text and the examples of a standard disagree, or the text can be read in more than one way. [doc/DSTU-ambiguities.docx](doc/DSTU-ambiguities.docx) (in Ukrainian) lists these places, our questions and what the library does in each of them. The question about DSTU 8845:2019 (Strumok) there concerns only the text of the standard and does not affect the results.

We are waiting for the answers. The library will follow them, so keys, signatures and ciphertexts of DSTU 9212, DSTU 8961 and DSTU 9041 made now may not be accepted by its next versions.

## Supported platforms

+ Microsoft Windows x86 and x86-64 (Windows Vista / Server 2008 or later)
+ Linux x86-64, armv7 (32 bit), armv8 (64 bit) (kernel 3.17 or later)
+ FreeBSD x86-64, armv8 (FreeBSD 12 or later; built and tested on FreeBSD 14.5)
+ Apple macOS x86-64, armv8 (Apple M1) (macOS 10.12 or later)
+ Apple iOS, iPadOS armv8 (iOS 10 or later)
+ Google Android armv8, x86-64 (Android 9, API level 28 or later)
+ WebAssembly: browsers and Node.js with Web Crypto API (built with Emscripten 2.0.5 or later)

The minimum versions are determined by the operating system entropy source used by the library: BCryptGenRandom (Windows), getrandom (Linux, Android), getentropy (macOS, FreeBSD, WebAssembly), CCRandomGenerateBytes (iOS). There is no fallback to /dev/urandom.

## Telegram group for developers
https://t.me/joinchat/UTjOABGHYxEqUYDp

# License
See [LICENSE](LICENSE) file.

# Authors
See [AUTHORS](AUTHORS) file.
