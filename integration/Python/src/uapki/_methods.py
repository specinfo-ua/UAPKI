"""The methods of the JSON API of the library"""

# Generated from integration/api/uapki-api.json by generate.py: do not edit
from __future__ import annotations

from datetime import datetime
from typing import Any

from . import types as t
from .types import Bytes


class MemoryMethods:
    """Methods that also work on the shared memory of sessions"""

    __slots__ = ()

    def _call(self, method: str, parameters: dict[str, tuple[Any, str]], result: str | None = None) -> Any:
        raise NotImplementedError

    def version(self) -> t.VersionInfo:
        """Version of the library (VERSION)"""
        return self._call("VERSION", {}, "VersionInfo")

    def self_test(self, *, run: bool | None = None) -> t.SelfTestResult:
        """Self-tests of the cryptographic algorithms (SELF_TEST)

        :param run: false - only return the state; true by default
        """
        return self._call("SELF_TEST", {"run": (run, "bool?")}, "SelfTestResult")

    def init(
        self,
        *,
        config_file: str | None = None,
        cm_providers: t.CmProvidersParams | None = None,
        cert_cache: t.CertCacheParams | None = None,
        crl_cache: t.CrlCacheParams | None = None,
        trust_list_cache: t.TrustListCacheParams | None = None,
        ocsp: t.OcspParams | None = None,
        tsp: t.TspParams | None = None,
        proxy: t.ProxyParams | None = None,
        offline: bool | None = None,
        validation_by_crl: bool | None = None,
        skip_self_test: bool | None = None,
        time_stamp_order_tolerance: int | None = None,
        trust_list_ocsp_responders: bool | None = None,
        validation_policy: t.ValidationPolicy | None = None,
    ) -> t.InitResponse:
        """Initializes the library: caches, services and storage providers. Without parameters - a cache in memory and
        no storage providers (INIT)

        :param config_file: File with all the other parameters
        :param cm_providers: Storage providers
        :param cert_cache: Certificate cache
        :param crl_cache: CRL cache
        :param trust_list_cache: Trusted lists
        :param ocsp: OCSP parameters
        :param tsp: TSP parameters
        :param proxy: Proxy server
        :param offline: Do not use the network; false by default
        :param validation_by_crl: VERIFY and AUGMENT_CMS use CRLs only; false by default
        :param skip_self_test: Do not run the self-tests: an algorithm is tested before its first use; false by default
        :param time_stamp_order_tolerance: Accuracy (seconds) of a time-stamp that does not give it; 0 by default
        :param trust_list_ocsp_responders: Accept an OCSP responder that a trusted list has for the CA
        :param validation_policy: FULL-ETSI: the policy of the validations that do not set one
        """
        return self._call("INIT", {
            "configFile": (config_file, "string?"),
            "cmProviders": (cm_providers, "CmProvidersParams?"),
            "certCache": (cert_cache, "CertCacheParams?"),
            "crlCache": (crl_cache, "CrlCacheParams?"),
            "trustListCache": (trust_list_cache, "TrustListCacheParams?"),
            "ocsp": (ocsp, "OcspParams?"),
            "tsp": (tsp, "TspParams?"),
            "proxy": (proxy, "ProxyParams?"),
            "offline": (offline, "bool?"),
            "validationByCrl": (validation_by_crl, "bool?"),
            "skipSelfTest": (skip_self_test, "bool?"),
            "timeStampOrderTolerance": (time_stamp_order_tolerance, "int?"),
            "trustListOcspResponders": (trust_list_ocsp_responders, "bool?"),
            "validationPolicy": (validation_policy, "ValidationPolicy?"),
        }, "InitResponse")

    def deinit(self) -> None:
        """Frees everything INIT has made (DEINIT)"""
        self._call("DEINIT", {})

    def add_cert(
        self,
        *,
        certificates: list[Bytes] | None = None,
        bundle: Bytes | None = None,
        permanent: bool | None = None,
        storage: bool | None = None,
    ) -> list[t.AddedCert]:
        """Adds certificates to the cache or to the storage (ADD_CERT)

        :param certificates: Certificates
        :param bundle: A bundle of certificates (CMS)
        :param permanent: Write to the directory of the cache; false by default
        :param storage: Add to the opened storage; false by default
        """
        return self._call("ADD_CERT", {
            "certificates": (certificates, "bytes[]?"),
            "bundle": (bundle, "bytes?"),
            "permanent": (permanent, "bool?"),
            "storage": (storage, "bool?"),
        }, "added: AddedCert[]")

    def search_certs(
        self,
        urls: list[str],
        key_ids: list[str],
        *,
        permanent: bool | None = None,
    ) -> t.SearchCertsResult:
        """Finds the certificates of a key on the CMP servers of CAs and adds them to the cache. All the servers are
        asked at once; if none of them answers, the error is CONNECTION_ERROR (SEARCH_CERTS)

        :param urls: Addresses of the CMP servers
        :param key_ids: Identifiers of one key, from 1 to 4 (id and keyId2 of a key)
        :param permanent: Write to the directory of the cache; false by default
        """
        return self._call("SEARCH_CERTS", {
            "urls": (urls, "string[]"),
            "keyIds": (key_ids, "hex[]"),
            "permanent": (permanent, "bool?"),
        }, "SearchCertsResult")

    def cert_info(self, *, bytes: Bytes | None = None, cert_id: str | None = None) -> t.Certificate:
        """Decodes a certificate (CERT_INFO)

        :param bytes: Certificate
        :param cert_id: Certificate in the cache
        """
        return self._call("CERT_INFO", {"bytes": (bytes, "bytes?"), "certId": (cert_id, "string?")}, "Certificate")

    def get_cert(self, cert_id: str) -> Bytes:
        """Certificate from the cache (GET_CERT)

        :param cert_id: Certificate in the cache
        """
        return self._call("GET_CERT", {"certId": (cert_id, "string")}, "bytes: bytes")

    def list_certs(
        self,
        *,
        show_cert_infos: bool | None = None,
        storage: bool | None = None,
        subject_key_identifiers: list[str] | None = None,
        public_key_bytes: Bytes | None = None,
        offset: int | None = None,
        page_size: int | None = None,
    ) -> t.CertsList:
        """Certificates of the cache or of the storage (LIST_CERTS)

        :param show_cert_infos: Return information about each certificate; false by default
        :param storage: Certificates of the opened storage; false by default
        :param subject_key_identifiers: Only certificates of these keys
        :param public_key_bytes: Only certificates of this public key
        :param offset: Index of the first certificate; 0 by default
        :param page_size: Greatest number of certificates; all by default
        """
        return self._call("LIST_CERTS", {
            "showCertInfos": (show_cert_infos, "bool?"),
            "storage": (storage, "bool?"),
            "subjectKeyIdentifiers": (subject_key_identifiers, "hex[]?"),
            "publicKeyBytes": (public_key_bytes, "bytes?"),
            "offset": (offset, "int?"),
            "pageSize": (page_size, "int?"),
        }, "CertsList")

    def remove_cert(
        self,
        *,
        bytes: Bytes | None = None,
        cert_id: str | None = None,
        permanent: bool | None = None,
        storage: bool | None = None,
    ) -> None:
        """Removes a certificate. Without bytes and certId - all the temporary certificates (REMOVE_CERT)

        :param bytes: Certificate
        :param cert_id: Certificate in the cache
        :param permanent: Also from the directory of the cache; false by default
        :param storage: From the opened storage; false by default
        """
        self._call("REMOVE_CERT", {
            "bytes": (bytes, "bytes?"),
            "certId": (cert_id, "string?"),
            "permanent": (permanent, "bool?"),
            "storage": (storage, "bool?"),
        })

    def add_trust_list(self, *, bytes: Bytes | None = None, text: str | None = None) -> t.TrustListInfo:
        """Accepts a trusted list (ETSI TS 119 612) (ADD_TRUST_LIST)

        :param bytes: The list
        :param text: The list as text
        """
        return self._call("ADD_TRUST_LIST", {"bytes": (bytes, "bytes?"), "text": (text, "string?")}, "TrustListInfo")

    def list_trust_lists(self) -> list[t.AcceptedTrustList]:
        """Accepted trusted lists (LIST_TRUST_LISTS)"""
        return self._call("LIST_TRUST_LISTS", {}, "trustLists: AcceptedTrustList[]")

    def list_trust_list_updates(self) -> list[t.TrustListUpdateInfo]:
        """The addresses of the trusted lists (INIT, trustListCache.trustListUrls) and the last request to each of them
        (LIST_TRUST_LISTS)"""
        return self._call("LIST_TRUST_LISTS/updates", {}, "updates: TrustListUpdateInfo[]")

    def remove_trust_list(self, list_id: str) -> None:
        """Removes an accepted trusted list: its certificates are not trusted by it any more, its file is deleted
        (REMOVE_TRUST_LIST)

        :param list_id: Identifier of the list (listId of LIST_TRUST_LISTS)
        """
        self._call("REMOVE_TRUST_LIST", {"listId": (list_id, "string")})

    def add_crl(self, bytes: Bytes, *, permanent: bool | None = None) -> t.AddedCrl:
        """Adds a CRL to the cache (ADD_CRL)

        :param bytes: CRL
        :param permanent: Write to the directory of the cache; false by default
        """
        return self._call("ADD_CRL", {"bytes": (bytes, "bytes"), "permanent": (permanent, "bool?")}, "AddedCrl")

    def crl_info(
        self,
        *,
        bytes: Bytes | None = None,
        crl_id: str | None = None,
        show_revoked_certs: bool | None = None,
    ) -> t.CrlInfo:
        """Decodes a CRL (CRL_INFO)

        :param bytes: CRL
        :param crl_id: CRL in the cache
        :param show_revoked_certs: Return the revoked certificates; true by default
        """
        return self._call("CRL_INFO", {
            "bytes": (bytes, "bytes?"),
            "crlId": (crl_id, "string?"),
            "showRevokedCerts": (show_revoked_certs, "bool?"),
        }, "CrlInfo")

    def list_crls(
        self,
        *,
        show_crl_infos: bool | None = None,
        offset: int | None = None,
        page_size: int | None = None,
    ) -> t.CrlsList:
        """CRLs of the cache (LIST_CRLS)

        :param show_crl_infos: Return information about each CRL; false by default
        :param offset: Index of the first CRL; 0 by default
        :param page_size: Greatest number of CRLs; all by default
        """
        return self._call("LIST_CRLS", {
            "showCrlInfos": (show_crl_infos, "bool?"),
            "offset": (offset, "int?"),
            "pageSize": (page_size, "int?"),
        }, "CrlsList")

    def remove_crl(self, *, crl_id: str | None = None, permanent: bool | None = None) -> None:
        """Removes a CRL. Without crlId - all the temporary CRLs (REMOVE_CRL)

        :param crl_id: CRL in the cache
        :param permanent: Also from the directory of the cache; false by default
        """
        self._call("REMOVE_CRL", {"crlId": (crl_id, "string?"), "permanent": (permanent, "bool?")})


class SessionMethods(MemoryMethods):
    """All the methods of the library"""

    __slots__ = ()

    def list_providers(self) -> list[t.CmProvider]:
        """Storage providers (PROVIDERS)"""
        return self._call("PROVIDERS", {}, "providers: CmProvider[]")

    def list_storages(self, provider: str) -> list[t.KeyStorage]:
        """Storages of a provider (STORAGES)

        :param provider: Identifier of the provider, e.g. "PKCS11"
        """
        return self._call("STORAGES", {"provider": (provider, "string")}, "storages: KeyStorage[]")

    def storage_info(self, provider: str, storage: str) -> t.KeyStorage:
        """Information about a storage (STORAGE_INFO)

        :param provider: Identifier of the provider
        :param storage: Identifier of the storage
        """
        return self._call("STORAGE_INFO", {
            "provider": (provider, "string"),
            "storage": (storage, "string"),
        }, "KeyStorage")

    def open_storage(
        self,
        provider: str,
        storage: str,
        *,
        password: str | None = None,
        mode: t.StorageMode | str | None = None,
        username: str | None = None,
        open_params: t.OpenParams | None = None,
    ) -> t.KeyStorageInfo:
        """Opens a key storage (OPEN)

        :param provider: "PKCS12" (files) or "PKCS11" (devices)
        :param storage: File name, "file://memory" or serial number of the device
        :param password: Password
        :param mode: RW by default
        :param username: User; depends on the provider
        :param open_params: Additional parameters
        """
        return self._call("OPEN", {
            "provider": (provider, "string"),
            "storage": (storage, "string"),
            "password": (password, "string?"),
            "mode": (mode, "StorageMode?"),
            "username": (username, "string?"),
            "openParams": (open_params, "OpenParams?"),
        }, "KeyStorageInfo")

    def close_storage(self) -> None:
        """Closes the storage (CLOSE)"""
        self._call("CLOSE", {})

    def list_keys(self, *, return_public_key: bool | None = None) -> list[t.Key]:
        """Keys of the storage (KEYS)

        :param return_public_key: Return the public keys; false by default
        """
        return self._call("KEYS", {"returnPublicKey": (return_public_key, "bool?")}, "keys: Key[]")

    def select_key(self, *, id: str | None = None, cert_id: str | None = None) -> t.Key:
        """Selects the key for the next operations: by its identifier or by its certificate (SELECT_KEY)

        :param id: Key identifier
        :param cert_id: Certificate in the cache
        """
        return self._call("SELECT_KEY", {"id": (id, "hex?"), "certId": (cert_id, "string?")}, "Key")

    def key_state(self) -> t.KeyState:
        """State of the selected key (KEY_STATE)"""
        return self._call("KEY_STATE", {}, "KeyState")

    def create_key(
        self,
        mechanism_id: t.KeyAlgo | str,
        *,
        parameter_id: t.KeyParameter | str | None = None,
        label: str | None = None,
        application: str | None = None,
        piv_slot: str | None = None,
        flags: t.KeyFlags | None = None,
    ) -> str:
        """Creates a key and selects it (CREATE_KEY)

        :param mechanism_id: Key algorithm
        :param parameter_id: Curve or length of an RSA key
        :param label: Label
        :param application: Label of the application
        :param piv_slot: PIV slot: "9A", "9C", "9D" or "9E"
        :param flags: Purpose of the key
        """
        return self._call("CREATE_KEY", {
            "mechanismId": (mechanism_id, "KeyAlgo"),
            "parameterId": (parameter_id, "KeyParameter?"),
            "label": (label, "string?"),
            "application": (application, "string?"),
            "pivSlot": (piv_slot, "string?"),
            "flags": (flags, "KeyFlags?"),
        }, "id: hex")

    def export_key(
        self,
        *,
        password: str | None = None,
        cipher: t.CipherAlgo | str | None = None,
        kdf: str | None = None,
        iterations: int | None = None,
    ) -> t.ExportedKey:
        """Selected key as PKCS #8; with a password it is encrypted (EXPORT_KEY)

        :param password: Password
        :param cipher: Encryption algorithm
        :param kdf: Function of PBKDF2 (OID)
        :param iterations: Number of iterations; 10000 by default, at least 1000
        """
        return self._call("EXPORT_KEY", {
            "password": (password, "string?"),
            "cipher": (cipher, "CipherAlgo?"),
            "kdf": (kdf, "string?"),
            "iterations": (iterations, "int?"),
        }, "ExportedKey")

    def import_key(
        self,
        bytes: Bytes,
        *,
        password: str | None = None,
        label: str | None = None,
        flags: t.KeyFlags | None = None,
    ) -> str:
        """Writes a key (PKCS #8) to the storage and selects it (IMPORT_KEY)

        :param bytes: PrivateKeyInfo or EncryptedPrivateKeyInfo
        :param password: Password of an encrypted key
        :param label: Label
        :param flags: Purpose of the key
        """
        return self._call("IMPORT_KEY", {
            "bytes": (bytes, "bytes"),
            "password": (password, "string?"),
            "label": (label, "string?"),
            "flags": (flags, "KeyFlags?"),
        }, "id: hex")

    def delete_key(self, id: str) -> None:
        """Deletes a key (DELETE_KEY)

        :param id: Key identifier
        """
        self._call("DELETE_KEY", {"id": (id, "hex")})

    def get_csr(
        self,
        *,
        sign_algo: t.SignAlgo | str | None = None,
        sign_algo_params: Bytes | None = None,
        subject: Bytes | None = None,
        attributes: Bytes | None = None,
        ignore_provider_get_csr: bool | None = None,
    ) -> Bytes:
        """Certificate request signed by the selected key (GET_CSR)

        :param sign_algo: Signature algorithm; by the key by default
        :param sign_algo_params: Its parameters (DER)
        :param subject: Subject (DER of Name)
        :param attributes: Requested extensions (DER of Extensions)
        :param ignore_provider_get_csr: Do not use the function of the storage provider
        """
        return self._call("GET_CSR", {
            "signAlgo": (sign_algo, "SignAlgo?"),
            "signAlgoParams": (sign_algo_params, "bytes?"),
            "subject": (subject, "bytes?"),
            "attributes": (attributes, "bytes?"),
            "ignoreProviderGetCsr": (ignore_provider_get_csr, "bool?"),
        }, "bytes: bytes")

    def build_csr_step1(
        self,
        subject_public_key_info: t.CsrPublicKey,
        *,
        subject: Bytes | None = None,
        extension_request: t.ExtensionRequest | None = None,
        digest_algo: t.HashAlgo | str | None = None,
    ) -> t.TwoPassTbs:
        """Certificate request for a key outside the library, first pass: what the key signs (BUILD_CSR_2PASS)

        :param subject: Subject (DER of Name)
        :param subject_public_key_info: Public key
        :param extension_request: Requested extensions
        :param digest_algo: Hash algorithm of digestBytes of the result
        """
        return self._call("BUILD_CSR_2PASS.step1", {
            "subject": (subject, "bytes?"),
            "subjectPublicKeyInfo": (subject_public_key_info, "CsrPublicKey"),
            "extensionRequest": (extension_request, "ExtensionRequest?"),
            "digestAlgo": (digest_algo, "HashAlgo?"),
        }, "TwoPassTbs")

    def build_csr_step2(
        self,
        bytes: Bytes,
        sign_algo: t.SignAlgo | str,
        sign_bytes: Bytes,
        *,
        sign_algo_params: Bytes | None = None,
    ) -> Bytes:
        """Certificate request for a key outside the library, second pass: the result with the signature
        (BUILD_CSR_2PASS)

        :param bytes: What was signed: bytes of the first pass
        :param sign_algo: Signature algorithm
        :param sign_algo_params: Its parameters (DER)
        :param sign_bytes: Signature
        """
        return self._call("BUILD_CSR_2PASS.step2", {
            "bytes": (bytes, "bytes"),
            "signAlgo": (sign_algo, "SignAlgo"),
            "signAlgoParams": (sign_algo_params, "bytes?"),
            "signBytes": (sign_bytes, "bytes"),
        }, "bytes: bytes")

    def verify_csr(self, bytes: Bytes) -> t.VerifyCsrInfo:
        """Verifies a certificate request (VERIFY_CSR)

        :param bytes: Certificate request
        """
        return self._call("VERIFY_CSR", {"bytes": (bytes, "bytes")}, "VerifyCsrInfo")

    def change_password(self, new_password: str) -> None:
        """Changes the password of the storage (CHANGE_PASSWORD)

        :param new_password: New password
        """
        self._call("CHANGE_PASSWORD", {"newPassword": (new_password, "string")})

    def init_key_usage(self, parameters: dict[str, Any] | None = None) -> None:
        """Prepares the selected key for use; most storages do not need it (INIT_KEY_USAGE)"""
        self._call("INIT_KEY_USAGE", {name: (value, "any") for name, value in (parameters or {}).items()})

    def sign(
        self,
        sign_params: t.SignParams,
        data_tbs: list[t.DataToSign],
        *,
        options: t.SignOptions | None = None,
    ) -> t.SignResult:
        """Signs with the selected key (SIGN)

        :param sign_params: Parameters of the signatures
        :param data_tbs: Data: a signature is made for each element
        :param options: Options
        """
        return self._call("SIGN", {
            "signParams": (sign_params, "SignParams"),
            "dataTbs": (data_tbs, "DataToSign[]"),
            "options": (options, "SignOptions?"),
        }, "SignResult")

    def build_cms_step1(
        self,
        message_digest: Bytes,
        *,
        digest_algo: t.HashAlgo | str | None = None,
        digest_algo_params: Bytes | None = None,
        content_type: str | None = None,
        include_time: bool | None = None,
        signing_time: datetime | None = None,
        cert_id: str | None = None,
        include_signing_cert: bool | None = None,
        include_content_ts: bool | None = None,
        signed_attributes: list[t.AttributeInfo] | None = None,
    ) -> t.TwoPassTbs:
        """CMS or CAdES signature by a key outside the library, first pass: what the key signs (BUILD_CMS_2PASS)

        :param digest_algo: Hash algorithm
        :param digest_algo_params: Its parameters (DER)
        :param content_type: Content type (OID); data by default
        :param message_digest: Hash of the content
        :param include_time: Add the time of the computer; false by default
        :param signing_time: Add this signing time
        :param cert_id: Certificate of the signer in the cache
        :param include_signing_cert: Add signing-certificate-v2, mandatory for CAdES; false by default
        :param include_content_ts: Add a content time-stamp; false by default
        :param signed_attributes: Other signed attributes
        """
        return self._call("BUILD_CMS_2PASS.step1", {
            "digestAlgo": (digest_algo, "HashAlgo?"),
            "digestAlgoParams": (digest_algo_params, "bytes?"),
            "contentType": (content_type, "string?"),
            "messageDigest": (message_digest, "bytes"),
            "includeTime": (include_time, "bool?"),
            "signingTime": (signing_time, "time?"),
            "certId": (cert_id, "string?"),
            "includeSigningCert": (include_signing_cert, "bool?"),
            "includeContentTS": (include_content_ts, "bool?"),
            "signedAttributes": (signed_attributes, "AttributeInfo[]?"),
        }, "TwoPassTbs")

    def build_cms_step2(
        self,
        bytes: Bytes,
        signature_format: t.SignatureFormat | str,
        sign_algo: t.SignAlgo | str,
        sign_bytes: Bytes,
        digest_algo: t.HashAlgo | str,
        *,
        sign_algo_params: Bytes | None = None,
        digest_algo_params: Bytes | None = None,
        cert_id: str | None = None,
        key_id: str | None = None,
        content_bytes: Bytes | None = None,
        include_cert: bool | None = None,
        unsigned_attributes: list[t.AttributeInfo] | None = None,
        options: t.SignOptions | None = None,
    ) -> t.SignedDocument:
        """CMS or CAdES signature by a key outside the library, second pass: the result with the signature
        (BUILD_CMS_2PASS)

        :param bytes: Signed attributes: bytes of the first pass
        :param signature_format: Format of the result
        :param sign_algo: Signature algorithm
        :param sign_algo_params: Its parameters (DER)
        :param sign_bytes: Signature
        :param digest_algo: Hash algorithm
        :param digest_algo_params: Its parameters (DER)
        :param cert_id: Certificate of the signer in the cache; mandatory for CAdES
        :param key_id: CMS: key identifier
        :param content_bytes: Content, if it goes into the signature
        :param include_cert: Add the certificate of the signer; false by default
        :param unsigned_attributes: Unsigned attributes
        :param options: Options
        """
        return self._call("BUILD_CMS_2PASS.step2", {
            "bytes": (bytes, "bytes"),
            "signatureFormat": (signature_format, "SignatureFormat"),
            "signAlgo": (sign_algo, "SignAlgo"),
            "signAlgoParams": (sign_algo_params, "bytes?"),
            "signBytes": (sign_bytes, "bytes"),
            "digestAlgo": (digest_algo, "HashAlgo"),
            "digestAlgoParams": (digest_algo_params, "bytes?"),
            "certId": (cert_id, "string?"),
            "keyId": (key_id, "hex?"),
            "contentBytes": (content_bytes, "bytes?"),
            "includeCert": (include_cert, "bool?"),
            "unsignedAttributes": (unsigned_attributes, "AttributeInfo[]?"),
            "options": (options, "SignOptions?"),
        }, "SignedDocument")

    def build_xades_step1(
        self,
        cert_id: str,
        sign_algo: t.SignAlgo | str,
        *,
        packaging: t.XadesPackaging | str | None = None,
        digest_algo: t.HashAlgo | str | None = None,
        signing_time: datetime | None = None,
        enveloped_signature_transform: bool | None = None,
        include_content_ts: bool | None = None,
        signature_policy: t.SignaturePolicyParams | None = None,
        bytes: Bytes | None = None,
        file: str | None = None,
        ptr: int | None = None,
        size: int | None = None,
        uri: str | None = None,
        mime_type: str | None = None,
        is_digest: bool | None = None,
        references: list[t.XadesData] | None = None,
    ) -> t.XadesTbs:
        """XAdES signature by a key outside the library, first pass: what the key signs (BUILD_XADES_2PASS)

        :param cert_id: Certificate of the signer in the cache
        :param sign_algo: Signature algorithm
        :param packaging: Place of the signature; ENVELOPED by default
        :param digest_algo: Hash algorithm of the references
        :param signing_time: Signing time; the time of the computer by default
        :param enveloped_signature_transform: ENVELOPED: exclude the signature by the enveloped-signature transform, not
            by XPath Filter 2.0; false by default
        :param include_content_ts: Add a content time-stamp; false by default
        :param signature_policy: Signature policy
        :param bytes: The data
        :param file: The data: a file
        :param ptr: The data: an address in the memory of the process, with size
        :param size: The data: number of bytes at ptr
        :param uri: URI of the data in the signature
        :param mime_type: MIME type of the data
        :param is_digest: bytes is the hash of the data; false by default
        :param references: Several documents under one signature, in place of the data above
        """
        return self._call("BUILD_XADES_2PASS.step1", {
            "certId": (cert_id, "string"),
            "signAlgo": (sign_algo, "SignAlgo"),
            "packaging": (packaging, "XadesPackaging?"),
            "digestAlgo": (digest_algo, "HashAlgo?"),
            "signingTime": (signing_time, "time?"),
            "envelopedSignatureTransform": (enveloped_signature_transform, "bool?"),
            "includeContentTS": (include_content_ts, "bool?"),
            "signaturePolicy": (signature_policy, "SignaturePolicyParams?"),
            "bytes": (bytes, "bytes?"),
            "file": (file, "string?"),
            "ptr": (ptr, "address?"),
            "size": (size, "int?"),
            "uri": (uri, "string?"),
            "mimeType": (mime_type, "string?"),
            "isDigest": (is_digest, "bool?"),
            "references": (references, "XadesData[]?"),
        }, "XadesTbs")

    def build_xades_step2(
        self,
        bytes: Bytes,
        signature_id: str,
        sign_bytes: Bytes,
        *,
        signature_format: t.SignatureFormat | str | None = None,
        content: Bytes | None = None,
        file: str | None = None,
        references: list[t.XadesData] | None = None,
        options: t.SignOptions | None = None,
    ) -> t.SignedDocument:
        """XAdES signature by a key outside the library, second pass: the result with the signature
        (BUILD_XADES_2PASS)

        :param signature_format: Format of the result; XAdES-B-B by default
        :param bytes: Document of the first pass
        :param signature_id: signatureId of the first pass
        :param sign_bytes: Signature
        :param content: DETACHED: the data
        :param file: DETACHED: the data, a file
        :param references: DETACHED: the documents
        :param options: Options
        """
        return self._call("BUILD_XADES_2PASS.step2", {
            "signatureFormat": (signature_format, "SignatureFormat?"),
            "bytes": (bytes, "bytes"),
            "signatureId": (signature_id, "string"),
            "signBytes": (sign_bytes, "bytes"),
            "content": (content, "bytes?"),
            "file": (file, "string?"),
            "references": (references, "XadesData[]?"),
            "options": (options, "SignOptions?"),
        }, "SignedDocument")

    def augment_cms(
        self,
        signature: t.SignedData,
        signature_format: t.SignatureFormat | str,
        *,
        signer_info_index: int | None = None,
        options: t.AugmentOptions | None = None,
    ) -> t.AugmentResult:
        """Adds time-stamps and validation data to a CAdES signature (AUGMENT_CMS)

        :param signature: The signature
        :param signature_format: CAdES-T, CAdES-B-LT, CAdES-B-LTA or CAdES-A
        :param signer_info_index: Augment only the signature with this index; all by default
        :param options: Options
        """
        return self._call("AUGMENT_CMS", {
            "signature": (signature, "SignedData"),
            "signatureFormat": (signature_format, "SignatureFormat"),
            "signerInfoIndex": (signer_info_index, "int?"),
            "options": (options, "AugmentOptions?"),
        }, "AugmentResult")

    def augment_xades(
        self,
        signature: t.SignedData,
        signature_format: t.SignatureFormat | str,
        *,
        signer_info_index: int | None = None,
        options: t.AugmentOptions | None = None,
    ) -> t.AugmentResult:
        """Adds time-stamps and validation data to an XAdES signature (AUGMENT_XADES)

        :param signature: The document with the signature
        :param signature_format: XAdES-B-T, XAdES-B-LT or XAdES-B-LTA
        :param signer_info_index: Augment only the signature with this index; all by default
        :param options: Options
        """
        return self._call("AUGMENT_XADES", {
            "signature": (signature, "SignedData"),
            "signatureFormat": (signature_format, "SignatureFormat"),
            "signerInfoIndex": (signer_info_index, "int?"),
            "options": (options, "AugmentOptions?"),
        }, "AugmentResult")

    def modify_cms(
        self,
        bytes: Bytes,
        *,
        add: t.ModifyCmsAdd | None = None,
        options: t.ModifyCmsOptions | None = None,
        remove: t.ModifyCmsRemove | None = None,
    ) -> t.ModifyCmsResult:
        """Adds to and removes from CMS signed data (MODIFY_CMS)

        :param bytes: CMS signed data
        :param add: What to add
        :param options: What to return
        :param remove: What to remove
        """
        return self._call("MODIFY_CMS", {
            "bytes": (bytes, "bytes"),
            "add": (add, "ModifyCmsAdd?"),
            "options": (options, "ModifyCmsOptions?"),
            "remove": (remove, "ModifyCmsRemove?"),
        }, "ModifyCmsResult")

    def verify(
        self,
        signature: t.SignedData,
        *,
        options: t.VerifyOptions | None = None,
        sign_params: t.RawSignParams | None = None,
        signer_pubkey: t.SignerPublicKey | None = None,
        return_content: bool | None = None,
    ) -> t.ValidationResult:
        """Validates a signature: CMS, CAdES, XAdES or, with signParams and signerPubkey, RAW (VERIFY)

        :param signature: The signature
        :param options: Options
        :param sign_params: A RAW signature: its algorithm
        :param signer_pubkey: A RAW signature: public key of the signer
        :param return_content: Return the content of the signature; true by default
        """
        return self._call("VERIFY", {
            "signature": (signature, "SignedData"),
            "options": (options, "VerifyOptions?"),
            "signParams": (sign_params, "RawSignParams?"),
            "signerPubkey": (signer_pubkey, "SignerPublicKey?"),
            "returnContent": (return_content, "bool?"),
        }, "ValidationResult")

    def encrypt(
        self,
        content: t.ContentToEncrypt,
        recipient_infos: list[t.EncryptRecipient],
        *,
        originator_cert_ids: list[str] | None = None,
        unprotected_attrs: list[t.AttributeInfo] | None = None,
        output: t.DataOutput | None = None,
    ) -> t.EncryptResult:
        """Encrypts data for the recipients (CMS EnvelopedData) (ENCRYPT)

        :param content: Data
        :param recipient_infos: Recipients
        :param originator_cert_ids: Certificates of the sender in the cache
        :param unprotected_attrs: Unprotected attributes
        :param output: Where to write the result; in bytes of the result by default
        """
        return self._call("ENCRYPT", {
            "content": (content, "ContentToEncrypt"),
            "recipientInfos": (recipient_infos, "EncryptRecipient[]"),
            "originatorCertIds": (originator_cert_ids, "string[]?"),
            "unprotectedAttrs": (unprotected_attrs, "AttributeInfo[]?"),
            "output": (output, "DataOutput?"),
        }, "EncryptResult")

    def decrypt(
        self,
        *,
        bytes: Bytes | None = None,
        file: str | None = None,
        ptr: int | None = None,
        size: int | None = None,
        output: t.DataOutput | None = None,
        options: t.DecryptOptions | None = None,
    ) -> t.DecryptedData:
        """Decrypts data with the selected key (DECRYPT)

        :param bytes: The data
        :param file: The data: a file
        :param ptr: The data: an address in the memory of the process, with size
        :param size: The data: number of bytes at ptr
        :param output: Where to write the data; in content of the result by default
        :param options: Options
        """
        return self._call("DECRYPT", {
            "bytes": (bytes, "bytes?"),
            "file": (file, "string?"),
            "ptr": (ptr, "address?"),
            "size": (size, "int?"),
            "output": (output, "DataOutput?"),
            "options": (options, "DecryptOptions?"),
        }, "DecryptedData")

    def verify_cert(
        self,
        *,
        bytes: Bytes | None = None,
        cert_id: str | None = None,
        validation_type: t.CertValidationType | str | None = None,
        validate_time: datetime | None = None,
        check_trusted_root: bool | None = None,
    ) -> t.CertValidation:
        """Validates a certificate (VERIFY_CERT)

        :param bytes: Certificate
        :param cert_id: Certificate in the cache
        :param validation_type: Check the revocation status by CRL or by OCSP; not checked by default
        :param validate_time: Time of the validation; now by default
        :param check_trusted_root: The chain has to end with a trusted certificate; false by default
        """
        return self._call("VERIFY_CERT", {
            "bytes": (bytes, "bytes?"),
            "certId": (cert_id, "string?"),
            "validationType": (validation_type, "CertValidationType?"),
            "validateTime": (validate_time, "time?"),
            "checkTrustedRoot": (check_trusted_root, "bool?"),
        }, "CertValidation")

    def generate_cert_bundle(
        self,
        *,
        certificates: list[Bytes] | None = None,
        crls: list[Bytes] | None = None,
    ) -> Bytes:
        """Bundle of certificates and CRLs (CMS) (GENERATE_CERTBUNDLE)

        :param certificates: Certificates
        :param crls: CRLs
        """
        return self._call("GENERATE_CERTBUNDLE", {
            "certificates": (certificates, "bytes[]?"),
            "crls": (crls, "bytes[]?"),
        }, "bytes: bytes")

    def cert_status_by_ocsp(
        self,
        serial_number: str,
        *,
        url: str | None = None,
        hash_algo: t.HashAlgo | str | None = None,
        issuer_cert_id: str | None = None,
        issuer_bytes: Bytes | None = None,
        issuer_name_hash: str | None = None,
        issuer_key_hash: str | None = None,
        nonce_len: int | None = None,
    ) -> t.ValidateByOcspInfo:
        """Asks an OCSP responder about a certificate (CERT_STATUS_BY_OCSP)

        :param url: Address of the responder; from the certificate of the issuer by default
        :param serial_number: Serial number of the certificate
        :param hash_algo: Hash algorithm of the request
        :param issuer_cert_id: Certificate of the issuer in the cache
        :param issuer_bytes: Name of the issuer (DER)
        :param issuer_name_hash: Hash of the name of the issuer
        :param issuer_key_hash: Hash of the public key of the issuer
        :param nonce_len: Length of the nonce; no nonce by default
        """
        return self._call("CERT_STATUS_BY_OCSP", {
            "url": (url, "string?"),
            "serialNumber": (serial_number, "hex"),
            "hashAlgo": (hash_algo, "HashAlgo?"),
            "issuerCertId": (issuer_cert_id, "string?"),
            "issuerBytes": (issuer_bytes, "bytes?"),
            "issuerNameHash": (issuer_name_hash, "hex?"),
            "issuerKeyHash": (issuer_key_hash, "hex?"),
            "nonceLen": (nonce_len, "int?"),
        }, "ValidateByOcspInfo")

    def random_bytes(self, length: int) -> Bytes:
        """Random bytes (RANDOM_BYTES)

        :param length: Number of bytes
        """
        return self._call("RANDOM_BYTES", {"length": (length, "int")}, "bytes: bytes")

    def digest(
        self,
        *,
        hash_algo: t.HashAlgo | str | None = None,
        sign_algo: t.SignAlgo | str | None = None,
        signer_pubkey: t.SignerPublicKey | None = None,
        bytes: Bytes | None = None,
        file: str | None = None,
        ptr: int | None = None,
        size: int | None = None,
    ) -> t.DigestInfo:
        """Hash of data. signAlgo in place of hashAlgo gives what a key of this algorithm signs (DIGEST)

        :param hash_algo: Hash algorithm
        :param sign_algo: Signature algorithm
        :param signer_pubkey: ML-DSA, DSTU 9212: public key of the signer, needed for the message representative
        :param bytes: The data
        :param file: The data: a file
        :param ptr: The data: an address in the memory of the process, with size
        :param size: The data: number of bytes at ptr
        """
        return self._call("DIGEST", {
            "hashAlgo": (hash_algo, "HashAlgo?"),
            "signAlgo": (sign_algo, "SignAlgo?"),
            "signerPubkey": (signer_pubkey, "SignerPublicKey?"),
            "bytes": (bytes, "bytes?"),
            "file": (file, "string?"),
            "ptr": (ptr, "address?"),
            "size": (size, "int?"),
        }, "DigestInfo")

    def asn1_decode(self, items: list[t.Asn1Data]) -> list[t.Asn1DecodedItem]:
        """Decodes DER values (ASN1_DECODE)

        :param items: Values
        """
        return self._call("ASN1_DECODE", {"items": (items, "Asn1Data[]")}, "decoded: Asn1DecodedItem[]")

    def asn1_encode(self, items: list[t.Asn1Item]) -> list[t.Asn1EncodedItem]:
        """Encodes values in DER (ASN1_ENCODE)

        :param items: Values
        """
        return self._call("ASN1_ENCODE", {"items": (items, "Asn1Item[]")}, "encoded: Asn1EncodedItem[]")
