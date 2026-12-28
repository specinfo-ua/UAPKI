The UAPKI is crypto library for using in PKI with support of Ukrainian and international cryptographic standards

## Platforms

The package contains the native library `uapki` for Windows (x64, x86, arm64), Linux with glibc and musl (x64, arm64, arm)
and macOS 11 or later (x64, arm64); nothing else has to be copied. The providers `cm-pkcs12` and `cm-pkcs11` are built in.

Linux: Alpine needs `libstdc++`: `apk add libstdc++`.

An application for .NET Framework 4.8 must have `<PlatformTarget>x64</PlatformTarget>` (or `x86`) in its project: built for
Any CPU, the default, it does not find the library or loads the one of another architecture. A project with `packages.config`
does not copy native libraries: put `runtimes/win-x64/native/uapki.dll` of the package next to the application.

## National standards awaiting clarification

There are open questions about the texts of DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020. Keys,
signatures and ciphertexts made now by these algorithms may not be accepted by the next versions of the library: do not use
them for data that has to be kept. Details: https://github.com/specinfo-ua/UAPKI#national-standards-awaiting-clarification

## Usage

Since 3.0 `Uapki` is an instance class: every instance is a separate library session with its own
state (initialization, opened key storage, selected key). Sessions can be used in parallel from
different threads.

```csharp
using var uapki = new Uapki();           // uapki_session_create, freed by Dispose
uapki.Init(config);
uapki.OpenKeyStorage("key.p12", password, Uapki.KeyStorageOpenMode.RO);
uapki.SelectKey(uapki.OpenedKeyStorage!.Storage.Keys![0]);
var signatures = uapki.Sign(datas, Uapki.SignAlgo.Dstu4145_Gost34311, Uapki.SignatureFormat.CAdES_BES, false);
```

Certificate and CRL caches can be shared by several sessions:

```csharp
using var shared = Uapki.CreateSharedMemory();   // only the cache methods are allowed
shared.Init(cachesConfig);
using var session = new Uapki(shared);
```

`Uapki.Global` is the global library instance (the `process` function), as in 2.x; it is never freed.

Sessions require the native uapki library 3.0 or later; with an older library `new Uapki()` throws
`UapkiException`, while `Uapki.Global` keeps working.

### Migration from 2.x

The static methods became instance methods: replace `Uapki.Method(...)` with
`Uapki.Global.Method(...)`, or create a session. The state properties (`UapkiInfo`, `OpenedKeyStorage`,
`SelectedKey`) belong to the instance and are not synchronized between threads.
