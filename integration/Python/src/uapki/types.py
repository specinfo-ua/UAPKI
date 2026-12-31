"""The types of the JSON API of the library"""

# Generated from integration/api/uapki-api.json by generate.py: do not edit
from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime
from typing import Any, TypeAlias

#: bytes: the name is taken by fields
Bytes: TypeAlias = bytes


class KeyAlgo(enum.StrEnum):
    """Key algorithms (mechanismId of a key, keyAlgo of a certificate)"""

    DSTU4145 = "1.2.804.2.1.1.1.1.3.1"
    ECDSA = "1.2.840.10045.2.1"
    RSA = "1.2.840.113549.1.1.1"
    ML_DSA_44 = "2.16.840.1.101.3.4.3.17"
    ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
    ML_DSA_87 = "2.16.840.1.101.3.4.3.19"
    SLH_DSA_SHA2_128S = "2.16.840.1.101.3.4.3.20"
    SLH_DSA_SHA2_128F = "2.16.840.1.101.3.4.3.21"
    SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22"
    SLH_DSA_SHA2_192F = "2.16.840.1.101.3.4.3.23"
    SLH_DSA_SHA2_256S = "2.16.840.1.101.3.4.3.24"
    SLH_DSA_SHA2_256F = "2.16.840.1.101.3.4.3.25"
    SLH_DSA_SHAKE_128S = "2.16.840.1.101.3.4.3.26"
    SLH_DSA_SHAKE_128F = "2.16.840.1.101.3.4.3.27"
    SLH_DSA_SHAKE_192S = "2.16.840.1.101.3.4.3.28"
    SLH_DSA_SHAKE_192F = "2.16.840.1.101.3.4.3.29"
    SLH_DSA_SHAKE_256S = "2.16.840.1.101.3.4.3.30"
    SLH_DSA_SHAKE_256F = "2.16.840.1.101.3.4.3.31"
    SM2 = "1.0.14888.3.0.14"
    ED25519 = "1.3.101.112"
    ED448 = "1.3.101.113"
    X25519 = "1.3.101.110"
    X448 = "1.3.101.111"
    DSTU9212_128_64 = "1.2.804.2.1.1.1.1.3.9.1"
    DSTU9212_256_128 = "1.2.804.2.1.1.1.1.3.9.2"
    DSTU9212_384_192 = "1.2.804.2.1.1.1.1.3.9.3"
    DSTU9212_512_256 = "1.2.804.2.1.1.1.1.3.9.4"
    ML_KEM_512 = "2.16.840.1.101.3.4.4.1"
    ML_KEM_768 = "2.16.840.1.101.3.4.4.2"
    ML_KEM_1024 = "2.16.840.1.101.3.4.4.3"
    DSTU8961_256_128 = "1.2.804.2.1.1.1.1.3.10.1"
    DSTU8961_384_192 = "1.2.804.2.1.1.1.1.3.10.2"
    DSTU8961_512_256 = "1.2.804.2.1.1.1.1.3.10.3"


class KeyParameter(enum.StrEnum):
    """Key parameters (parameterId of a key): the curve or the length of an RSA key"""

    M233_PB = "1.2.804.2.1.1.1.1.3.1.1.2.5"
    M257_PB = "1.2.804.2.1.1.1.1.3.1.1.2.6"
    M307_PB = "1.2.804.2.1.1.1.1.3.1.1.2.7"
    M367_PB = "1.2.804.2.1.1.1.1.3.1.1.2.8"
    M431_PB = "1.2.804.2.1.1.1.1.3.1.1.2.9"
    P256 = "1.2.840.10045.3.1.7"
    P384 = "1.3.132.0.34"
    P521 = "1.3.132.0.35"
    RSA_1024 = "1024"
    RSA_1536 = "1536"
    RSA_2048 = "2048"
    RSA_3072 = "3072"
    RSA_4096 = "4096"
    SM2 = "1.2.156.10197.1.301"


class SignAlgo(enum.StrEnum):
    """Signature algorithms"""

    DSTU4145_GOST34311 = "1.2.804.2.1.1.1.1.3.1.1"
    DSTU4145_KUPYNA256 = "1.2.804.2.1.1.1.1.3.6.1.1"
    DSTU4145_KUPYNA384 = "1.2.804.2.1.1.1.1.3.6.2.1"
    DSTU4145_KUPYNA512 = "1.2.804.2.1.1.1.1.3.6.3.1"
    ECDSA_SHA = "1.2.840.10045.4.1"
    ECDSA_SHA224 = "1.2.840.10045.4.3.1"
    ECDSA_SHA256 = "1.2.840.10045.4.3.2"
    ECDSA_SHA384 = "1.2.840.10045.4.3.3"
    ECDSA_SHA512 = "1.2.840.10045.4.3.4"
    RSA_PKCS1_SHA = "1.2.840.113549.1.1.5"
    RSA_PKCS1_SHA224 = "1.2.840.113549.1.1.14"
    RSA_PKCS1_SHA256 = "1.2.840.113549.1.1.11"
    RSA_PKCS1_SHA384 = "1.2.840.113549.1.1.12"
    RSA_PKCS1_SHA512 = "1.2.840.113549.1.1.13"
    RSA_PSS = "1.2.840.113549.1.1.10"
    ML_DSA_44 = "2.16.840.1.101.3.4.3.17"
    ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
    ML_DSA_87 = "2.16.840.1.101.3.4.3.19"
    SLH_DSA_SHA2_128S = "2.16.840.1.101.3.4.3.20"
    SLH_DSA_SHA2_128F = "2.16.840.1.101.3.4.3.21"
    SLH_DSA_SHA2_192S = "2.16.840.1.101.3.4.3.22"
    SLH_DSA_SHA2_192F = "2.16.840.1.101.3.4.3.23"
    SLH_DSA_SHA2_256S = "2.16.840.1.101.3.4.3.24"
    SLH_DSA_SHA2_256F = "2.16.840.1.101.3.4.3.25"
    SLH_DSA_SHAKE_128S = "2.16.840.1.101.3.4.3.26"
    SLH_DSA_SHAKE_128F = "2.16.840.1.101.3.4.3.27"
    SLH_DSA_SHAKE_192S = "2.16.840.1.101.3.4.3.28"
    SLH_DSA_SHAKE_192F = "2.16.840.1.101.3.4.3.29"
    SLH_DSA_SHAKE_256S = "2.16.840.1.101.3.4.3.30"
    SLH_DSA_SHAKE_256F = "2.16.840.1.101.3.4.3.31"
    ECDSA_SHA3_224 = "2.16.840.1.101.3.4.3.9"
    ECDSA_SHA3_256 = "2.16.840.1.101.3.4.3.10"
    ECDSA_SHA3_384 = "2.16.840.1.101.3.4.3.11"
    ECDSA_SHA3_512 = "2.16.840.1.101.3.4.3.12"
    RSA_PKCS1_SHA512_224 = "1.2.840.113549.1.1.15"
    RSA_PKCS1_SHA512_256 = "1.2.840.113549.1.1.16"
    RSA_PKCS1_SHA3_224 = "2.16.840.1.101.3.4.3.13"
    RSA_PKCS1_SHA3_256 = "2.16.840.1.101.3.4.3.14"
    RSA_PKCS1_SHA3_384 = "2.16.840.1.101.3.4.3.15"
    RSA_PKCS1_SHA3_512 = "2.16.840.1.101.3.4.3.16"
    RSA_PKCS1_SM3 = "1.2.156.10197.1.504"
    SM2_SM3 = "1.2.156.10197.1.501"
    ED25519 = "1.3.101.112"
    ED448 = "1.3.101.113"
    DSTU9212_128_64 = "1.2.804.2.1.1.1.1.3.9.1"
    DSTU9212_256_128 = "1.2.804.2.1.1.1.1.3.9.2"
    DSTU9212_384_192 = "1.2.804.2.1.1.1.1.3.9.3"
    DSTU9212_512_256 = "1.2.804.2.1.1.1.1.3.9.4"


class HashAlgo(enum.StrEnum):
    """Hash algorithms"""

    GOST34311 = "1.2.804.2.1.1.1.1.2.1"
    KUPYNA256 = "1.2.804.2.1.1.1.1.2.2.1"
    KUPYNA384 = "1.2.804.2.1.1.1.1.2.2.2"
    KUPYNA512 = "1.2.804.2.1.1.1.1.2.2.3"
    SHA = "1.3.14.3.2.26"
    SHA224 = "2.16.840.1.101.3.4.2.4"
    SHA256 = "2.16.840.1.101.3.4.2.1"
    SHA384 = "2.16.840.1.101.3.4.2.2"
    SHA512 = "2.16.840.1.101.3.4.2.3"
    SHA3_224 = "2.16.840.1.101.3.4.2.7"
    SHA3_256 = "2.16.840.1.101.3.4.2.8"
    SHA3_384 = "2.16.840.1.101.3.4.2.9"
    SHA3_512 = "2.16.840.1.101.3.4.2.10"
    SHAKE128 = "2.16.840.1.101.3.4.2.11"
    SHAKE256 = "2.16.840.1.101.3.4.2.12"
    SHA512_224 = "2.16.840.1.101.3.4.2.5"
    SHA512_256 = "2.16.840.1.101.3.4.2.6"
    SM3 = "1.2.156.10197.1.401"


class CipherAlgo(enum.StrEnum):
    """Encryption algorithms: of data (ENCRYPT) and of an exported key (EXPORT_KEY)"""

    DSTU7624_CFB = "1.2.804.2.1.1.1.1.1.3.3.2"
    GOST28147_CFB = "1.2.804.2.1.1.1.1.1.1.3"
    AES128_CBC = "2.16.840.1.101.3.4.1.2"
    AES192_CBC = "2.16.840.1.101.3.4.1.22"
    AES256_CBC = "2.16.840.1.101.3.4.1.42"
    DSTU7624_CBC = "1.2.804.2.1.1.1.1.1.3.5.2"
    DSTU7624_128_KW = "1.2.804.2.1.1.1.1.1.3.10.1"
    DSTU7624_256_KW = "1.2.804.2.1.1.1.1.1.3.10.2"
    DSTU7624_512_KW = "1.2.804.2.1.1.1.1.1.3.10.3"
    AES128_KW = "2.16.840.1.101.3.4.1.5"
    AES192_KW = "2.16.840.1.101.3.4.1.25"
    AES256_KW = "2.16.840.1.101.3.4.1.45"
    AES128_KWP = "2.16.840.1.101.3.4.1.8"
    AES192_KWP = "2.16.840.1.101.3.4.1.28"
    AES256_KWP = "2.16.840.1.101.3.4.1.48"


class SignatureFormat(enum.StrEnum):
    """Signature formats"""

    RAW = "RAW"
    CMS = "CMS"
    CADES_BES = "CAdES-BES"
    CADES_T = "CAdES-T"
    CADES_C = "CAdES-C"
    CADES_XL = "CAdES-XL"
    CADES_A = "CAdES-A"
    CADES_B_LT = "CAdES-B-LT"
    CADES_B_LTA = "CAdES-B-LTA"
    XADES_B_B = "XAdES-B-B"
    XADES_B_T = "XAdES-B-T"
    XADES_B_LT = "XAdES-B-LT"
    XADES_B_LTA = "XAdES-B-LTA"
    XADES_BES = "XAdES-BES"
    XADES_T = "XAdES-T"
    XADES_LT = "XAdES-LT"
    XADES_A = "XAdES-A"
    XMLDSIG = "XMLDSig"


class XadesPackaging(enum.StrEnum):
    """Place of an XAdES signature"""

    ENVELOPED = "ENVELOPED"
    ENVELOPING = "ENVELOPING"
    DETACHED = "DETACHED"


class StorageMode(enum.StrEnum):
    """Access to a key storage"""

    RW = "RW"
    RO = "RO"
    CREATE = "CREATE"


class ValidationType(enum.StrEnum):
    """What VERIFY checks: the structure and the signature, also the chain, also the revocation status; FULL-ETSI is a
    report by ETSI EN 319 102-1"""

    STRUCT = "STRUCT"
    CHAIN = "CHAIN"
    FULL = "FULL"
    FULL_ETSI = "FULL-ETSI"


class CertValidationType(enum.StrEnum):
    """How VERIFY_CERT gets the revocation status"""

    CRL = "CRL"
    OCSP = "OCSP"


class ValidationPolicyName(enum.StrEnum):
    """Policies of the library for FULL-ETSI"""

    UKRAINE_DEFAULT = "UkraineDefault"
    ETSI_STRICT = "EtsiStrict"


class SignatureStatus(enum.StrEnum):
    """Status of signed data (validation types STRUCT, CHAIN, FULL)"""

    UNDEFINED = "UNDEFINED"
    INDETERMINATE = "INDETERMINATE"
    TOTAL_FAILED = "TOTAL-FAILED"
    TOTAL_VALID = "TOTAL-VALID"


class VerifyStatus(enum.StrEnum):
    """Status of one signature or digest"""

    UNDEFINED = "UNDEFINED"
    NOT_PRESENT = "NOT PRESENT"
    INDETERMINATE = "INDETERMINATE"
    FAILED = "FAILED"
    INVALID = "INVALID"
    VALID_WITHOUT_KEYUSAGE = "VALID WITHOUT KEYUSAGE"
    VALID = "VALID"


class CertStatus(enum.StrEnum):
    """Revocation status of a certificate"""

    UNDEFINED = "UNDEFINED"
    GOOD = "GOOD"
    REVOKED = "REVOKED"
    UNKNOWN = "UNKNOWN"


class KeyPresence(enum.StrEnum):
    """Confirmation a key needs before each operation"""

    NONE = "NONE"
    BUTTON = "BUTTON"
    BUTTON_EACH = "BUTTON_EACH"
    CONFIRM = "CONFIRM"


@dataclass(kw_only=True, slots=True)
class Certificate:
    """A certificate with its decoded fields"""

    #: The certificate (DER)
    bytes: Bytes | None = None
    #: Certificate version
    version: int
    #: Unique number of the certificate in the CA
    serial_number: str
    #: Description of the certificate issuer
    issuer: dict[str, str]
    #: Certificate validity period
    validity: Validity
    #: Description of the certificate subject
    subject: dict[str, str]
    #: Public key of the certificate subject
    subject_public_key_info: SubjectPublicKeyInfo
    #: Electronic signature of the certificate
    signature_info: SignatureInfo
    #: The certificate is self-signed
    self_signed: bool
    #: Trusted: given at initialization or a certificate of a provided service of a trusted list
    trusted: bool
    #: The certificate verifies the signature of trusted lists (INIT, trustListCache.trustListSignerCerts)
    trust_list_signer: bool
    #: The services of trusted lists this certificate is the certificate of
    trust_services: list[TrustService] | None = None
    #: A certificate of a CA
    is_ca: bool
    #: A certificate of a TSP-service
    is_tsp: bool
    #: A certificate of an OCSP-service
    is_ocsp: bool
    #: A certificate of a CMP-service
    is_cmp: bool
    #: Extensions
    extensions: list[Extension]


@dataclass(kw_only=True, slots=True)
class CertStatusInfo:
    """What the library knows about the revocation status of a certificate"""

    #: "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
    status: CertStatus | str
    #: Time at which the status is valid
    valid_time: datetime


@dataclass(kw_only=True, slots=True)
class CertificateShortInfo:
    """A certificate of the cache or of a storage, in short"""

    #: Certificate identifier
    cert_id: str
    #: Unique certificate number in the CA
    serial_number: str
    #: Description of the certificate issuer
    issuer: dict[str, str]
    #: Description of the certificate owner
    subject: dict[str, str]
    #: Certificate validity period
    validity: Validity
    #: Key identifier of the certificate owner
    subject_key_identifier: str
    #: Key identifier of the certificate issuer
    authority_key_identifier: str
    #: Key usage
    key_usage: KeyUsage
    #: Extended key usage identifiers
    extended_key_usage: list[str]
    #: A certificate of a CA
    is_ca: bool | None = None
    #: A certificate of a TSP-service
    is_tsp: bool | None = None
    #: A certificate of an OCSP-service
    is_ocsp: bool | None = None
    #: A certificate of a CMP-service
    is_cmp: bool | None = None
    #: The same as extendedKeyUsage: the old name
    ext_key_usage: list[str] | None = None
    #: Known certificate status by CRL
    status_by_crl: CertStatusInfo | None = None
    #: Known certificate status by OCSP
    status_by_ocsp: CertStatusInfo | None = None
    #: Key algorithm identifier
    key_algo: KeyAlgo | str


@dataclass(kw_only=True, slots=True)
class CertsList:
    """A part of the list of the certificates"""

    #: Certificate identifiers
    cert_ids: list[str]
    #: Information about the certificates, if it is asked for
    cert_infos: list[CertificateShortInfo] | None = None
    #: How many certificates match the request
    count: int
    #: Index of the first certificate
    offset: int
    #: Maximum number of certificates
    page_size: int


@dataclass(kw_only=True, slots=True)
class AddedCert:
    """Result of adding one certificate"""

    #: 0 - added; otherwise the certificate is not added and there is no certId
    error_code: int
    #: Identifier in the certificate cache
    cert_id: str | None = None
    #: The certificate was not there before
    is_unique: bool


@dataclass(kw_only=True, slots=True)
class SearchCertsResult:
    """Result of the search of the certificates of a key"""

    #: The certificates of the answer, they are in the certificate cache; empty - not found
    added: list[AddedCert]
    #: The server that has the certificate
    url: str | None = None
    #: Not found: the servers that did not answer or whose answer cannot be used
    not_answered: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class CrlShortInfo:
    """A CRL used for the status of a certificate"""

    #: CRL storage URL
    url: str | None = None
    #: CRL identifier in the CRL cache
    crl_id: str
    #: Status of the CRL's electronic signature: "VALID", "INVALID", "FAILED"
    status_signature: VerifyStatus | str


@dataclass(kw_only=True, slots=True)
class ValidateByCrlInfo:
    """Revocation status by CRL"""

    #: Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
    status: CertStatus | str
    #: Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
    #: "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
    #: "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
    revocation_reason: str | None = None
    #: Revocation time
    revocation_time: datetime | None = None
    #: Information about the full CRL
    full: CrlShortInfo
    #: Information about the delta CRL
    delta: CrlShortInfo | None = None


@dataclass(kw_only=True, slots=True)
class ValidateByOcspInfo:
    """The answer of an OCSP responder about a certificate"""

    #: OCSP request (CERT_STATUS_BY_OCSP only)
    request_bytes: Bytes | None = None
    #: OCSP response (CERT_STATUS_BY_OCSP only)
    bytes: Bytes | None = None
    #: The certificate is of an OCSP responder with the extension ocsp-no-check: its status is not asked for
    ocsp_no_check: bool
    #: Why the status is not asked for: "ocspNoCheck" or "noRevocationAvailable"; absent if it is asked for
    revocation_not_checked: str | None = None
    #: Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
    status: CertStatus | str | None = None
    #: Revocation reason
    revocation_reason: str | None = None
    #: Revocation time
    revocation_time: datetime | None = None
    #: OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
    #: "SIG_REQUIRED", "UNAUTHORIZED"
    response_status: str | None = None
    #: Responder: the SHA-1 hash of its key or its name
    responder_id: str | dict[str, str] | None = None
    #: Status of the OCSP response's electronic signature: "VALID", "INVALID", "FAILED"; "INDETERMINATE" - not verified:
    #: the certificate of the responder is not found
    status_signature: VerifyStatus | str | None = None
    #: OCSP response creation time
    produced_at: datetime | None = None
    #: Creation time of the current OCSP record
    this_update: datetime | None = None
    #: Creation time of the next OCSP record
    next_update: datetime | None = None
    #: Certificates of the response
    cert_ids: list[str] | None = None
    #: Certificate the response is signed with
    cert_id: str | None = None
    #: The certificate tells its status itself: the response is signed with its key (CERT_STATUS_BY_OCSP only)
    signed_by_subject: bool | None = None
    #: Certificates of the response (CERT_STATUS_BY_OCSP only)
    certificates: list[Bytes] | None = None
    #: The right of the responder to answer for the issuer (RFC 6960, 4.2.2.2): "AUTHORIZED", "NOT_AUTHORIZED";
    #: "NOT_CHECKED" - the issuer or the certificate of the responder is not known (CERT_STATUS_BY_OCSP only)
    responder_authorization: str | None = None
    #: The right of the responder is given by a trusted list (CERT_STATUS_BY_OCSP only)
    responder_by_trust_list: bool | None = None
    #: The nonce of the response is the one of the request; absent - the request has no nonce (CERT_STATUS_BY_OCSP only)
    nonce_matches: bool | None = None


@dataclass(kw_only=True, slots=True)
class CertValidation:
    """Result of the validation of a certificate"""

    #: Validation check time value
    validate_time: datetime
    #: User certificate identifier
    subject_cert_id: str
    #: User certificate validity period
    validity: Validity
    #: The certificate has expired
    expired: bool
    #: The certificate is self-signed
    self_signed: bool
    #: The certificate is trusted
    trusted: bool
    #: Status of the certificate's electronic signature: "VALID", "INVALID", "FAILED"
    status_signature: VerifyStatus | str
    #: Issuer certificate identifier
    issuer_cert_id: str | None = None
    #: Result of checking the user certificate using CRL
    validate_by_crl: ValidateByCrlInfo | None = None
    #: Result of checking the user certificate using OCSP
    validate_by_ocsp: ValidateByOcspInfo | None = None


@dataclass(kw_only=True, slots=True)
class QcStatements:
    """A statement of the extension qcStatements"""

    #: Identifier of the statement (OID)
    statement_id: str
    #: Value of the statement, in text
    statement_info: str | None = None


@dataclass(kw_only=True, slots=True)
class OtherName:
    """otherName of GeneralName"""

    #: Type of the name (OID)
    type_id: str
    #: The value (DER)
    value: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class GeneralNames:
    """An element of GeneralNames: one of the fields"""

    #: dNSName
    dns: str | None = None
    #: rfc822Name
    email: str | None = None
    #: uniformResourceIdentifier
    uri: str | None = None
    #: otherName
    other_name: OtherName | None = None
    #: A name of another kind (DER)
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class PolicyQualifier:
    """A qualifier of a certificate policy"""

    #: Identifier of the qualifier (OID)
    policy_qualifier_id: str
    #: The value (DER)
    qualifier: Bytes | None = None
    #: The address of the certification practice statement
    cps: str | None = None


@dataclass(kw_only=True, slots=True)
class CertificatePolicy:
    """A certificate policy"""

    #: Identifier of the policy (OID)
    policy_identifier: str
    #: Qualifiers of the policy
    policy_qualifiers: list[PolicyQualifier] | None = None


@dataclass(kw_only=True, slots=True)
class Attribute:
    """An attribute of the extension subjectDirectoryAttributes"""

    #: Attribute type (OID)
    type: str
    #: Value, if it is a string; otherwise it is in bytes
    value: str | None = None
    #: The value (DER)
    bytes: Bytes | None = None
    #: "DRFO", "EDRPOU", "EDDR"
    friendly_name: str | None = None


@dataclass(kw_only=True, slots=True)
class AttributeInfo:
    """An attribute"""

    #: Attribute type (OID)
    type: str
    #: Attribute value (DER)
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class CaInfoAccessDescriptor:
    """An element of authorityInfoAccess or subjectInfoAccess: one of the fields"""

    #: Address of the OCSP responder
    ocsp: str | None = None
    #: Address of the certificates of the issuer
    ca_issuers: str | None = None
    #: Address of the time-stamping service
    time_stamping: str | None = None
    #: An access of another kind: its method (OID) and location (DER)
    access_method: str | None = None
    #: Location that is not a URI (DER of GeneralName)
    access_location: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class DecodedExtensionValue:
    """Decoded value of an extension: the fields of the extension"""

    #: keyUsage: the bit digitalSignature
    digital_signature: bool | None = None
    #: keyUsage: the bit nonRepudiation (contentCommitment)
    content_commitment: bool | None = None
    #: keyUsage: the bit keyEncipherment
    key_encipherment: bool | None = None
    #: keyUsage: the bit dataEncipherment
    data_encipherment: bool | None = None
    #: keyUsage: the bit keyAgreement
    key_agreement: bool | None = None
    #: keyUsage: the bit keyCertSign
    key_cert_sign: bool | None = None
    #: keyUsage: the bit cRLSign
    crl_sign: bool | None = None
    #: keyUsage: the bit encipherOnly
    encipher_only: bool | None = None
    #: keyUsage: the bit decipherOnly
    decipher_only: bool | None = None
    #: Key identifier (subjectKeyIdentifier, authorityKeyIdentifier)
    key_identifier: str | None = None
    #: Serial number of the certificate of the issuer (authorityKeyIdentifier)
    authority_cert_serial_number: str | None = None
    #: A CA certificate (basicConstraints)
    ca: bool | None = None
    #: Longest chain below the CA (basicConstraints)
    path_len_constraint: int | None = None
    #: Key purposes, OIDs (extendedKeyUsage)
    key_purpose_id: list[str] | None = None
    #: Statements of a qualified certificate
    qc_statements: list[QcStatements] | None = None
    #: Alternative names (subjectAltName, issuerAltName)
    general_names: list[GeneralNames] | None = None
    #: Certificate policies
    certificate_policies: list[CertificatePolicy] | None = None
    #: Addresses of CRLs (cRLDistributionPoints, freshestCRL)
    distribution_points: list[str] | None = None
    #: Addresses of services (authorityInfoAccess, subjectInfoAccess)
    access_descriptions: list[CaInfoAccessDescriptor] | None = None
    #: Attributes (subjectDirectoryAttributes)
    attributes: list[Attribute] | None = None
    #: Taxpayer number of the person (subjectDirectoryAttributes)
    drfo: str | None = None
    #: Code of the organization (subjectDirectoryAttributes)
    edrpou: str | None = None
    #: Number in the demographic register (subjectDirectoryAttributes)
    eddr: str | None = None


@dataclass(kw_only=True, slots=True)
class DecodedExtension:
    """A decoded extension"""

    #: Extension name
    id: str
    #: Extension value
    value: DecodedExtensionValue | None = None


@dataclass(kw_only=True, slots=True)
class Extension:
    """An extension of a certificate"""

    #: Extension identifier
    extn_id: str
    #: The extension is critical
    critical: bool | None = None
    #: Encoded extension value
    extn_value: Bytes
    #: Decoded extension value
    decoded: DecodedExtension | None = None


@dataclass(kw_only=True, slots=True)
class KeyUsage:
    """Key usage: the bits that are set"""

    #: The bit digitalSignature
    digital_signature: bool | None = None
    #: The bit nonRepudiation (contentCommitment)
    content_commitment: bool | None = None
    #: The bit keyEncipherment
    key_encipherment: bool | None = None
    #: The bit dataEncipherment
    data_encipherment: bool | None = None
    #: The bit keyAgreement
    key_agreement: bool | None = None
    #: The bit keyCertSign
    key_cert_sign: bool | None = None
    #: The bit cRLSign
    crl_sign: bool | None = None
    #: The bit encipherOnly
    encipher_only: bool | None = None
    #: The bit decipherOnly
    decipher_only: bool | None = None


@dataclass(kw_only=True, slots=True)
class CmProviderModule:
    """A PKCS #11 module of the provider PKCS11"""

    #: Name of the module from the configuration
    name: str
    #: The module is loaded
    loaded: bool
    #: Short description of the provider
    description: str | None = None
    #: Name of the provider manufacturer
    manufacturer: str | None = None
    #: Provider library version in the major.minor.build format
    lib_version: str | None = None
    #: Version of PKCS #11 of the module
    cryptoki_version: str | None = None


@dataclass(kw_only=True, slots=True)
class CmProvider:
    """A storage provider"""

    #: Provider identifier. A unique value, for example: "PKCS12", "TOKEN"
    id: str
    #: Provider API version in the major.minor.build format
    api_version: str
    #: Provider library version in the major.minor.build format
    lib_version: str
    #: Short description of the provider
    description: str
    #: Name of the provider manufacturer
    manufacturer: str
    #: Support of the "STORAGES" method
    support_list_storages: bool
    #: Provider capability flags
    flags: int | None = None
    #: The libraries the provider works through
    modules: list[CmProviderModule] | None = None


@dataclass(kw_only=True, slots=True)
class RevokedCertInfo:
    """A certificate of a CRL"""

    #: Serial number of the revoked certificate
    user_certificate: str
    #: Revocation time
    revocation_date: datetime
    #: Revocation reason Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
    #: "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
    #: "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
    crl_reason: str | None = None
    #: Invalidity time
    invalidity_date: datetime | None = None


@dataclass(kw_only=True, slots=True)
class CrlInfo:
    """A certificate revocation list"""

    #: CRL identifier, if it is asked by it or is in the cache
    crl_id: str | None = None
    #: Issuer description
    issuer: dict[str, str]
    #: Creation time of the current CRL
    this_update: datetime
    #: Creation time of the next CRL
    next_update: datetime
    #: Number of revoked certificates
    count_revoked_certs: int
    #: CA key identifier
    authority_key_id: str
    #: CRL issue sequence number
    crl_number: str | None = None
    #: Number of the full CRL issue
    delta_crl_indicator: str | None = None
    #: Revoked certificates
    revoked_certs: list[RevokedCertInfo] | None = None
    #: The addresses of the full CRL
    distribution_points: list[str] | None = None
    #: Delta CRL storage URLs
    freshest_crl: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class AddedCrl:
    """Result of adding a CRL"""

    #: CRL identifier
    crl_id: str
    #: The CRL was not in the cache
    is_unique: bool


@dataclass(kw_only=True, slots=True)
class CrlsList:
    """A part of the list of the CRLs of the cache"""

    #: CRL identifiers
    crl_ids: list[str]
    #: Information about the CRLs, if it is asked for
    crl_infos: list[CrlInfo] | None = None
    #: How many CRLs the cache has
    count: int
    #: Index of the first CRL
    offset: int
    #: Maximum number of CRLs
    page_size: int


@dataclass(kw_only=True, slots=True)
class MechanismInfo:
    """A mechanism of a storage: the key algorithm with its parameters and signature algorithms"""

    #: The key algorithm or, in a key wrap mechanism, the wrap algorithm (OID)
    id: KeyAlgo | str
    #: Name of the mechanism
    name: str
    #: The curves or the lengths of RSA keys
    key_param: list[KeyParameter | str] | None = None
    #: Signature algorithms of such a key
    sign_algo: list[SignAlgo | str] | None = None
    #: A key wrap mechanism: the algorithms of the keys it is used with
    key_algo: list[KeyAlgo | str] | None = None
    #: A key wrap mechanism: the key derivation functions it is used with (OID)
    dh_kdf: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class ExtensionRequest:
    """Extensions requested for a certificate"""

    #: Key purposes (OID)
    extended_key_usage: list[str] | None = None
    #: Key identifier
    subject_key_identifier: str | None = None
    #: The attestation of the key (DER)
    pka_bytes: Bytes | None = None
    #: Extensions
    extensions: list[Extension] | None = None


@dataclass(kw_only=True, slots=True)
class VerifyCsrInfo:
    """A certificate request and the result of its verification"""

    #: Certificate request version
    version: int
    #: Description of the key owner
    subject: dict[str, str] | None = None
    #: Attributes of the request
    attributes: list[AttributeInfo] | None = None
    #: Key identifier, calculated on the public key value with the corresponding digest algorithm
    key_id: str | None = None
    #: Key identifier keyId2 (based on Kupyna-256)
    key_id2: str | None = None
    #: Electronic signature status: "VALID", "INVALID", "FAILED"
    status_signature: VerifyStatus | str | None = None
    #: Signature of the request
    signature_info: SignatureInfo | None = None
    #: Public key parameters
    subject_public_key_info: SubjectPublicKeyInfo | None = None
    #: Certificate request extensions
    extension_request: ExtensionRequest | None = None


@dataclass(kw_only=True, slots=True)
class DigestInfo:
    """Result of hashing"""

    #: Hashing algorithm that was used
    hash_algo: HashAlgo | str
    #: Signature algorithm from the request, if it signs a message representative
    sign_algo: SignAlgo | str | None = None
    #: The hash or the message representative
    bytes: Bytes
    #: bytes is the message representative, not a hash
    message_representative: bool


@dataclass(kw_only=True, slots=True)
class EncryptResult:
    """Encrypted data"""

    #: The encrypted data (CMS EnvelopedData), if they are not written to the output
    bytes: Bytes | None = None
    #: How many octets are written to the output
    size: int | None = None


@dataclass(kw_only=True, slots=True)
class DecryptedContent:
    """Decrypted data"""

    #: The data, if they are decrypted and not written to the output
    bytes: Bytes | None = None
    #: How many octets are written to the output
    size: int | None = None
    #: Data type identifier
    type: str


@dataclass(kw_only=True, slots=True)
class EncryptedContent:
    """The encrypted data, their algorithm (OID) and its parameters"""

    #: Encrypted data, with returnEncryptedContent
    bytes: Bytes | None = None
    #: Encryption algorithm identifier
    algorithm: str | None = None
    #: Encryption parameters
    parameters: Bytes | None = None
    #: Encryption key, with returnEncryptionKey
    data_encryption_key: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class RecipientKey:
    """The key of a recipient: by the issuer and the serial number of the certificate or by the key identifier"""

    #: Description of the certificate issuer
    issuer: dict[str, str] | None = None
    #: The name of the issuer (DER)
    issuer_bytes: Bytes | None = None
    #: Serial number of the recipient certificate
    serial_number: str | None = None
    #: Recipient key identifier
    key_id: str | None = None
    #: The certificate of the recipient, if it is in the cache
    cert_id: str | None = None


@dataclass(kw_only=True, slots=True)
class DecryptedData:
    """Result of the decryption"""

    #: Decrypted data
    content: DecryptedContent
    #: Encryption parameters and encrypted data
    encrypted_content: EncryptedContent | None = None
    #: Recipients
    recipient_keys: list[RecipientKey] | None = None
    #: The key the data are decrypted by
    recipient_key_id: str | None = None
    #: The certificates of the originator in the encrypted data
    originator_cert_ids: list[str] | None = None
    #: Certificate of the originator
    originator_cert_id: str | None = None
    #: Unprotected attributes
    unprotected_attrs: list[AttributeInfo] | None = None
    #: The certificates that are missing
    expected_certs: list[ExpectedCertInfo] | None = None


@dataclass(kw_only=True, slots=True)
class CertCacheInfo:
    """State of the certificate cache"""

    #: Number of trusted certificates in the certificate cache
    count_trusted_certs: int
    #: Total number of certificates in the certificate cache
    count_certs: int


@dataclass(kw_only=True, slots=True)
class CrlCacheInfo:
    """State of the CRL cache"""

    #: Number of CRLs in the CRL cache
    count_crls: int
    #: Delta CRL is used
    use_delta_crl: bool


@dataclass(kw_only=True, slots=True)
class TrustListUpdateInfo:
    """An address of a trusted list and the last request to it (INIT, LIST_TRUST_LISTS)"""

    #: Address of the trusted list
    url: str
    #: Time of the last request to the address (UTC); absent until the address is asked
    check_time: datetime | None = None
    #: The last request: "UPDATED" - the list is downloaded and accepted, "NOT_MODIFIED" - the server has the list that
    #: is accepted, "FAILED" - no answer or the list of the answer is not accepted; absent until the address is asked
    state: str | None = None
    #: Error code of "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK or the error of ADD_TRUST_LIST
    error_code: int | None = None
    #: Error name of "FAILED"
    error: str | None = None
    #: Identifier of the trusted list accepted from this address; absent until a list is accepted
    list_id: str | None = None


@dataclass(kw_only=True, slots=True)
class TrustListCacheInfo:
    """State of the trusted lists"""

    #: Number of trusted lists applied from the directory; absent without the directory
    count_lists: int | None = None
    #: Number of trusted lists of the directory that are not accepted; absent without the directory
    count_refused_lists: int | None = None
    #: The accepted lists whose next update time is passed; absent without the directory
    count_lists_next_update_passed: int | None = None
    #: The addresses of the trusted lists (trustListCache.trustListUrls) and the last request to each of them; absent
    #: without the addresses
    updates: list[TrustListUpdateInfo] | None = None


@dataclass(kw_only=True, slots=True)
class FailedCmProvider:
    """A provider that is not loaded"""

    #: Provider library name
    lib: str
    #: Load error code
    error_code: int
    #: Error name
    error: str


@dataclass(kw_only=True, slots=True)
class CmProvidersInfo:
    """Storage providers of the initialization"""

    #: How many providers INIT asks for
    requested: int
    #: Number of successfully loaded providers
    loaded: int
    #: Providers that are not loaded: it is not an error of INIT
    failed: list[FailedCmProvider]


@dataclass(kw_only=True, slots=True)
class InitResponse:
    """The result of INIT: the parameters the library works with"""

    #: Number of loaded storage providers
    count_cm_providers: int | None = None
    #: Storage providers; absent for the shared memory
    cm_providers: CmProvidersInfo | None = None
    #: Information about the certificate cache state
    cert_cache: CertCacheInfo
    #: Information about the CRL cache state
    crl_cache: CrlCacheInfo
    #: Trusted lists; present with their directory or their addresses
    trust_list_cache: TrustListCacheInfo | None = None
    #: OCSP parameters
    ocsp: OcspParams | None = None
    #: TSP parameters
    tsp: TspParams | None = None
    #: Proxy server
    proxy: ProxyParams | None = None
    #: The network is not used
    offline: bool
    #: VERIFY and AUGMENT_CMS use CRLs only
    validation_by_crl: bool
    #: The accuracy (seconds) of a time-stamp token without the accuracy field
    time_stamp_order_tolerance: int
    #: An OCSP responder of a trusted list is accepted for the CA
    trust_list_ocsp_responders: bool
    #: FULL-ETSI: the name of the policy of the validations that do not set one; "custom" - given by values
    validation_policy: str


@dataclass(kw_only=True, slots=True)
class Key:
    """A key of a storage"""

    #: Key identifier
    id: str
    #: Key identifier keyId2 (based on Kupyna-256)
    key_id2: str | None = None
    #: Key algorithm (OID)
    mechanism_id: KeyAlgo | str
    #: Curve (OID) or length of an RSA key in bits
    parameter_id: KeyParameter | str
    #: Text label of the key
    label: str | None = None
    #: Text label of the application
    application: str | None = None
    #: Certificate identifier in the certificate cache
    cert_id: str | None = None
    #: The confirmation the key needs before each operation: "BUTTON" - the button of the storage has to be held;
    #: "BUTTON_EACH" - a new press of the button for every operation; "CONFIRM" - a confirmation is needed, the storage
    #: does not tell how
    presence: KeyPresence | str | None = None
    #: The PIV slot the key is in: "9A", "9C", "9D" or "9E"
    piv_slot: str | None = None
    #: The algorithms the key signs with (OID)
    sign_algo: list[SignAlgo | str] | None = None
    #: Public key; only when it is asked for
    public_key: Bytes | None = None
    #: Certificate of the key, if it is in the cache (SELECT_KEY)
    certificate: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class KeyState:
    """State of the selected key"""

    #: Confirmation the key needs
    presence: KeyPresence | str | None = None
    #: The button of the storage is pressed
    button_pressed: bool | None = None
    #: The key will perform the operation now: for "BUTTON" - the button is pressed; for "BUTTON_EACH" - the button is
    #: pressed and this press is not yet used by an operation
    ready: bool


@dataclass(kw_only=True, slots=True)
class ExportedKey:
    """An exported key: PKCS #8 EncryptedPrivateKeyInfo and the algorithms (OID) it is encrypted with"""

    #: PrivateKeyInfo or, with a password, EncryptedPrivateKeyInfo
    bytes: Bytes
    #: Encryption algorithm, with a password
    cipher: CipherAlgo | str | None = None
    #: Function of PBKDF2 (OID), with a password
    kdf: str | None = None
    #: Number of iterations, with a password
    iterations: int | None = None


@dataclass(kw_only=True, slots=True)
class KeyStorage:
    """A key storage: a file or a device"""

    #: Storage identifier
    id: str
    #: Storage manufacturer
    manufacturer: str
    #: Storage model
    model: str
    #: Storage description
    description: str
    #: Storage serial number
    serial: str
    #: Storage text label
    label: str
    #: The previous password entry attempt was incorrect, the number of password entry attempts has been reduced
    password_count_low: bool
    #: Last password entry attempt
    password_final_try: bool
    #: Password is locked
    password_locked: bool
    #: The password must be changed
    password_to_be_changed: bool
    #: Number of attempts remaining before the password is locked. 255 - not limited or not known
    password_attempts_left: int
    #: Minimum password length
    password_min_len: int
    #: Maximum password length
    password_max_len: int
    #: The PKCS #11 module of the token
    module: str | None = None
    #: The flags of the token (CK_TOKEN_INFO), hexadecimal
    flags: str | None = None
    #: Maximum number of sessions. Depends on the provider
    max_session_count: int | None = None
    #: Current number of sessions. Depends on the provider
    session_count: int | None = None
    #: Maximum number of read-write sessions. Depends on the provider
    max_rw_session_count: int | None = None
    #: Current number of read-write sessions. Depends on the provider
    rw_session_count: int | None = None
    #: Total amount of public memory. Depends on the provider
    total_public_memory: int | None = None
    #: Free amount of public memory. Depends on the provider
    free_public_memory: int | None = None
    #: Total amount of private memory. Depends on the provider
    total_private_memory: int | None = None
    #: Free amount of private memory. Depends on the provider
    free_private_memory: int | None = None
    #: Hardware version. Depends on the provider
    hardware_version: str | None = None
    #: Firmware version. Depends on the provider
    firmware_version: str | None = None
    #: Clock of the device as it gives it (YYYYMMDDhhmmss00); empty - no clock
    utc_time: str | None = None


@dataclass(kw_only=True, slots=True)
class KeyStorageInfo:
    """The result of OPEN"""

    #: Storage identifier
    id: str
    #: Storage description
    description: str
    #: Storage manufacturer
    manufacturer: str
    #: Storage model
    model: str
    #: Storage serial number
    serial: str
    #: User-defined text description of the storage
    label: str
    #: The PKCS #11 module of the token
    module: str | None = None
    #: The mechanisms available for use
    mechanisms: list[MechanismInfo] | None = None
    #: Number of certificates of the storage that are not read
    certs_not_read: int | None = None
    #: The storage has PIV slots
    piv: bool


@dataclass(kw_only=True, slots=True)
class ModifyCmsResult:
    """Result of the change of signed data"""

    #: SignedData version
    version: int
    #: Hash algorithm identifiers
    digest_algorithms: list[str]
    #: Content, with returnContent
    content: SignContent | None = None
    #: Basic information for each signature
    signature_infos: list[SignatureInfoEx]
    #: Certificates, with returnCerts
    certificates: list[Bytes] | None = None
    #: CRLs, with returnCrls
    crls: list[Bytes] | None = None
    #: Changed signed data
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class SignContent:
    """Content of signed data"""

    #: Content type (OID)
    type: str | None = None
    #: Content
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class SignatureInfoEx:
    """A signature of signed data"""

    #: SignerInfo version
    version: int
    #: Serial number of the certificate of the signer
    serial_number: str | None = None
    #: Issuer of the certificate of the signer (DER)
    issuer_bytes: Bytes | None = None
    #: Issuer of the certificate of the signer
    issuer: dict[str, str] | None = None
    #: Key identifier of the signer
    key_id: str | None = None
    #: Signature algorithm identifier
    sign_algo: SignAlgo | str | None = None
    #: Hash algorithm identifier
    digest_algo: HashAlgo | str | None = None
    #: Content type identifier
    content_type: str | None = None
    #: Message (content) digest value
    message_digest: Bytes | None = None
    #: DER-encoded SignerInfo structure
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class ErrorDetails:
    """What the library tells of an error besides its code"""

    #: The certificates that are missing
    expected_certs: list[ExpectedCertInfo] | None = None
    #: The CRLs that are missing
    expected_crls: list[ExpectedCrlInfo] | None = None
    #: ADD_TRUST_LIST: why the list is not accepted
    detail: str | None = None
    #: ADD_TRUST_LIST: the error of parsing the XML
    xml_error: str | None = None
    #: ADD_TRUST_LIST: at what octet it is found
    xml_error_offset: int | None = None


@dataclass(kw_only=True, slots=True)
class SelfTestAlgorithm:
    """State of the self-test of an algorithm"""

    #: Name of the algorithm
    name: str
    #: "PASSED", "FAILED" or "NOT_RUN"
    state: str


@dataclass(kw_only=True, slots=True)
class SelfTestResult:
    """State of the self-tests"""

    #: Self-tests
    algorithms: list[SelfTestAlgorithm]
    #: The self-tests of all the algorithms are run and passed
    passed: bool


@dataclass(kw_only=True, slots=True)
class SignedDocument:
    """A signature"""

    #: SIGN: the identifier of the data in the request
    id: str | None = None
    #: Signature data
    bytes: Bytes
    #: Content type identifier
    content_type: str | None = None
    #: Message digest value
    message_digest: Bytes | None = None
    #: Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
    warnings: list[str] | None = None
    #: Host time (untrusted)
    signing_time: datetime | None = None
    #: Content timestamp value
    content_time_stamp: datetime | None = None
    #: Signature timestamp value
    signature_time_stamp: datetime | None = None
    #: Archive timestamp value
    archive_time_stamp: datetime | None = None
    #: XAdES: value of the attribute Id of the signature
    signature_id: str | None = None


@dataclass(kw_only=True, slots=True)
class SignResult:
    """Result of signing"""

    #: Identifier of the digest algorithm that was used
    digest_algo: HashAlgo | str
    #: Certificate of the signer; absent - signed without a certificate
    signer_cert_id: str | None = None
    #: In the order of the data
    signatures: list[SignedDocument]


@dataclass(kw_only=True, slots=True)
class TrustServiceStatus:
    """A status of a trust service in time"""

    #: The last part of the status identifier: "granted", "withdrawn", "recognisedatnationallevel"
    status: str
    #: Time the status started (UTC)
    from_: datetime | None = None
    #: Absent for the current status
    to: datetime | None = None


@dataclass(kw_only=True, slots=True)
class TrustService:
    """A service of a trusted list a certificate is the certificate of"""

    #: Identifier of the trusted list
    list_id: str
    #: The part of the type identifier after "/Svctype/": "CA/QC", "TSA/QTST", "Certstatus/OCSP/QC"
    type: str
    #: Name of the trust service provider
    tsp_name: str | None = None
    #: The registration identifier of the provider from TSPTradeName (ETSI TS 119 612, 5.4.2): "NTRUA-36865753"
    tsp_id: str | None = None
    #: Name of the service
    service_name: str | None = None
    #: The service is for electronic signatures
    for_e_signatures: bool
    #: The service is for electronic seals
    for_e_seals: bool
    #: The first is the current status, then the previous ones
    statuses: list[TrustServiceStatus] | None = None


@dataclass(kw_only=True, slots=True)
class TrustListInfo:
    """The result of ADD_TRUST_LIST"""

    #: Identifier of the trusted list: its first distribution point (DistributionPoints), or the territory and the type
    #: of the list if there is none
    list_id: str
    #: Type of the trusted list: the last part of the TSLType identifier
    type: str | None = None
    #: Scheme territory (SchemeTerritory)
    territory: str | None = None
    #: The name of the scheme: in English if the list has it, else the first one
    scheme_name: str | None = None
    #: Name of the scheme operator
    scheme_operator_name: str | None = None
    #: Sequence number of the trusted list (TSLSequenceNumber)
    sequence_number: int
    #: Issue time of the trusted list (UTC)
    list_issue_date_time: datetime | None = None
    #: Time of the next update (UTC)
    next_update: datetime | None = None
    #: Identifier of the certificate the trusted list is signed with
    signer_cert_id: str | None = None
    #: Number of trust service providers
    count_providers: int
    #: Number of services
    count_services: int
    #: Number of certificates of the services
    count_certs: int
    #: Number of certificates that were not in the certificate cache
    count_added_certs: int
    #: Number of certificates of the trusted list that are trusted at this time
    count_trusted_certs: int
    #: Number of certificates the library did not parse (for example, x.509 version 1); their services are not taken
    #: into account
    count_skipped_certs: int
    #: The list is saved in the directory of trusted lists
    stored: bool
    #: Remarks on the certificate that signs the list (ETSI TS 119 612, 5.7.1) and on the list itself
    warnings: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class AcceptedTrustList:
    """An accepted trusted list (LIST_TRUST_LISTS)"""

    #: Identifier of the list
    list_id: str
    #: Type of the list
    type: str | None = None
    #: Scheme territory
    territory: str | None = None
    #: The name of the scheme: in English if the list has it, else the first one
    scheme_name: str | None = None
    #: Name of the scheme operator
    scheme_operator_name: str | None = None
    #: Sequence number of the list
    sequence_number: int
    #: Issue time of the list
    list_issue_date_time: datetime | None = None
    #: Next update time
    next_update: datetime | None = None
    #: The next update time of the list is passed: the list is to be obtained again
    next_update_passed: bool
    #: Identifier of the certificate that signs the list
    signer_cert_id: str | None = None
    #: Number of the certificates of the services of the list
    count_certs: int
    #: Number of the certificates trusted by the list when it was accepted
    count_trusted_certs: int
    #: The list is kept in the directory of trusted lists
    stored: bool


@dataclass(kw_only=True, slots=True)
class SignaturePolicy:
    """Signature policy"""

    #: Signature policy identifier
    sig_policy_id: str


@dataclass(kw_only=True, slots=True)
class TimeStampInfo:
    """A time-stamp"""

    #: Timestamp value
    gen_time: datetime
    #: TSP policy identifier
    policy_id: str
    #: Hash algorithm identifier
    hash_algo: HashAlgo | str
    #: Hash from the time-stamp
    hashed_message: Bytes
    #: Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
    status_digest: VerifyStatus | str
    #: Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
    #: "VALID"
    status_signature: VerifyStatus | str
    #: Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
    #: "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
    #: itself
    status_certificate: VerifyStatus | str | None = None
    #: Identifier of the timestamp signer's certificate
    signer_cert_id: str


@dataclass(kw_only=True, slots=True)
class HashInfo:
    """A hash value with its algorithm"""

    #: Hash algorithm identifier
    hash_algo: HashAlgo | str | None = None
    #: Parameters of the hash algorithm (DER)
    hash_algo_params: Bytes | None = None
    #: Hash value
    hash_value: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class CertRefInfo:
    """A reference to a certificate"""

    #: Information about the certificate hash
    cert_hash: HashInfo | None = None
    #: Issuer of the certificate
    issuer: dict[str, str] | None = None
    #: Certificate serial number
    serial_number: str | None = None
    #: Status of the match between the certificate hash and the certificate
    status: VerifyStatus | str | None = None


@dataclass(kw_only=True, slots=True)
class CrlIdentifier:
    """Identifier of a CRL"""

    #: Issuer of the CRL
    crl_issuer: dict[str, str] | None = None
    #: CRL issue time
    crl_issued_time: datetime
    #: CRL number
    crl_number: str | None = None


@dataclass(kw_only=True, slots=True)
class CrlId:
    """A reference to a CRL"""

    #: Information about the CRL hash
    crl_hash: HashInfo | None = None
    #: CRL identifier
    crl_identifier: CrlIdentifier | None = None


@dataclass(kw_only=True, slots=True)
class OcspIdentifier:
    """Identifier of an OCSP response"""

    #: Responder: the SHA-1 hash of its key or its name
    responder_id: str | dict[str, str]
    #: OCSP response creation time
    produced_at: datetime


@dataclass(kw_only=True, slots=True)
class OcspId:
    """A reference to an OCSP response"""

    #: OCSP response identifier
    ocsp_identifier: OcspIdentifier
    #: Information about the OCSP response hash
    ocsp_hash: HashInfo | None = None


@dataclass(kw_only=True, slots=True)
class RevocationRefInfo:
    """References to revocation data"""

    #: CRL references
    crl_ids: list[CrlId] | None = None
    #: References to OCSP responses
    ocsp_ids: list[OcspId] | None = None
    #: References of another kind
    other_rev: AttributeInfo | None = None


@dataclass(kw_only=True, slots=True)
class ChainCrlInfo:
    """The CRL that tells the status of a certificate of the chain"""

    #: CRL identifier in the CRL cache
    crl_id: str
    #: The name of the issuer of the CRL
    cn: str
    #: Identifier of the issuer certificate
    issuer_cert_id: str | None = None
    #: CRL electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE",
    #: "VALID"
    status_signature: VerifyStatus | str
    #: "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
    status: CertStatus | str
    #: Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
    #: "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
    #: "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
    revocation_reason: str | None = None
    #: Creation time of the current CRL
    this_update: datetime
    #: Creation time of the next CRL
    next_update: datetime
    #: Revocation time
    revocation_time: datetime | None = None
    #: Sequence number of the CRL issue
    crl_number: str | None = None
    #: Number of the full CRL issue
    delta_crl_indicator: str | None = None


@dataclass(kw_only=True, slots=True)
class ChainOcspInfo:
    """The OCSP response that tells the status of a certificate of the chain"""

    #: Where the response is from: "SIGNATURE", "CACHE"
    source: str
    #: OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
    #: "SIG_REQUIRED", "UNAUTHORIZED"
    response_status: str
    #: OCSP response electronic signature status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
    #: "VALID"
    status_signature: VerifyStatus | str
    #: The certificate that signs the response
    signer_cert_id: str | None = None
    #: The responder is recognized by a trusted list, not by the key of the CA
    responder_by_trust_list: bool
    #: The responder is not authorized for the CA of the certificate
    responder_not_authorized: bool
    #: "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
    status: CertStatus | str
    #: Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
    #: "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
    #: "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
    revocation_reason: str | None = None
    #: OCSP response creation time
    produced_at: datetime
    #: Creation time of the current OCSP record
    this_update: datetime
    #: Creation time of the next OCSP record
    next_update: datetime | None = None
    #: Revocation time
    revocation_time: datetime | None = None


@dataclass(kw_only=True, slots=True)
class CertChainInfo:
    """A certificate of the chain and the result of its validation"""

    #: Certificate identifier
    subject_cert_id: str
    #: Name of the certificate owner (commonName)
    cn: str
    #: Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
    entity: str
    #: Source: "UNDEFINED", "SIGNATURE", "STORE"
    source: str
    #: Certificate validity period
    validity: Validity
    #: The certificate has expired
    expired: bool
    #: The certificate is self-signed
    self_signed: bool
    #: The certificate is trusted
    trusted: bool
    #: Identifier of the issuer certificate
    issuer_cert_id: str
    #: Certificate electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT
    #: KEYUSAGE", "VALID"
    status_signature: VerifyStatus | str
    #: Certificate validation status: "UNDEFINED", "NONE", "VALID", "INVALID", "EXPIRED"
    status_validation: str
    #: Status by CRL, if it was used
    validate_by_crl: ChainCrlInfo | None = None
    #: Status by OCSP, if it was used
    validate_by_ocsp: ChainOcspInfo | None = None


@dataclass(kw_only=True, slots=True)
class ExpectedCertInfo:
    """A certificate that is needed and is not in the cache"""

    #: Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
    entity: str
    #: Issuer of the certificate
    issuer: dict[str, str] | None = None
    #: Certificate serial number
    serial_number: str | None = None
    #: The name of the issuer (DER)
    issuer_bytes: Bytes | None = None
    #: Key identifier
    key_id: str | None = None
    #: The certificate of an OCSP responder: the name or the key identifier of the responder
    responder_id: str | dict[str, str] | None = None


@dataclass(kw_only=True, slots=True)
class CrlFullInfo:
    """The full CRL a delta CRL is needed for"""

    #: Sequence number of the CRL issue
    crl_number: str
    #: Creation time of the current CRL
    this_update: datetime
    #: Creation time of the next CRL
    next_update: datetime


@dataclass(kw_only=True, slots=True)
class ExpectedCrlInfo:
    """A CRL that is needed and is not in the cache"""

    #: Issuer key identifier
    authority_key_id: str
    #: Issuer of the CRL
    issuer: dict[str, str] | None = None
    #: CRL storage URL
    url: str | None = None
    #: Information about the full CRL
    full: CrlFullInfo | None = None


@dataclass(kw_only=True, slots=True)
class SignatureData:
    """A signature and the result of its validation"""

    #: Identifier of the signer's certificate
    signer_cert_id: str
    #: Signature format
    signature_format: SignatureFormat | str
    #: Signed data status: "UNDEFINED", "INDETERMINATE", "TOTAL-FAILED", "TOTAL-VALID"
    status: SignatureStatus | str
    #: All cryptographic signatures related to the signature format structure are valid
    valid_signatures: bool
    #: All hashes related to the signature format structure are valid
    valid_digests: bool
    #: Best signature time
    best_signature_time: datetime
    #: Signature algorithm identifier
    sign_algo: SignAlgo | str
    #: Data hash algorithm identifier
    digest_algo: HashAlgo | str
    #: Electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
    status_signature: VerifyStatus | str
    #: Data digest status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID"
    status_message_digest: VerifyStatus | str
    #: Local signing time
    signing_time: datetime | None = None
    #: Signature policy
    signature_policy: SignaturePolicy | None = None
    #: Status of the signer certificate identification (optional): "UNDEFINED", "NOT PRESENT", "INDETERMINATE",
    #: "FAILED", "INVALID", "VALID"
    status_ess_cert: VerifyStatus | str
    #: Content timestamp (of several valid ones - the latest)
    content_ts: TimeStampInfo | None = None
    #: All the content time-stamps, if there is more than one
    content_time_stamps: list[TimeStampInfo] | None = None
    #: Signature timestamp (of several valid ones - the earliest)
    signature_ts: TimeStampInfo | None = None
    #: All the signature time-stamps, if there is more than one
    signature_time_stamps: list[TimeStampInfo] | None = None
    #: Archive timestamp (the first)
    archive_ts: TimeStampInfo | None = None
    #: All the archive time-stamps, if there is more than one; archiveTS is the first
    archive_time_stamps: list[TimeStampInfo] | None = None
    #: Status of the references to all certificates in the certificateRefs attribute (present in the signature formats
    #: "CAdES-C", "CAdES-XL" and "CAdES-A"): "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
    status_certificate_refs: VerifyStatus | str | None = None
    #: References to all certificates in the certificateRefs attribute
    certificate_refs: list[CertRefInfo] | None = None
    #: Identifiers of certificates present in the certValues attribute (present in the signature formats "CAdES-XL" and
    #: "CAdES-A")
    cert_values: list[str] | None = None
    #: References to all revocation elements in the revocationRefs attribute (present in the signature formats
    #: "CAdES-C", "CAdES-XL" and "CAdES-A")
    revocation_refs: list[RevocationRefInfo] | None = None
    #: Attributes stored in the signedAttributes field
    signed_attributes: list[AttributeInfo] | None = None
    #: Attributes stored in the unsignedAttributes field
    unsigned_attributes: list[AttributeInfo] | None = None
    #: XAdES: what is signed
    references: list[XadesReference] | None = None
    #: Certificate chain validation results
    certificate_chain: list[CertChainInfo] | None = None
    #: Information about a certificate required for signature validation
    expected_certs: list[ExpectedCertInfo] | None = None
    #: Information about a CRL file required for signature validation
    expected_crls: list[ExpectedCrlInfo] | None = None
    #: Warnings about the verification result
    warnings: list[str] | None = None
    #: The report on this signature is not complete: the error
    report_error: str | None = None


@dataclass(kw_only=True, slots=True)
class XadesReference:
    """What an XAdES signature signs (VERIFY): the document, an element of it or external data"""

    #: URI of the reference
    uri: str | None = None
    #: What the reference names: "DOCUMENT", "ELEMENT" or "EXTERNAL"; "NONE" - the transforms leave nothing of the
    #: document, it is not signed
    scope: str
    #: The name of the signed element (ELEMENT)
    element: str | None = None
    #: Type of the reference (URI)
    type: str | None = None
    #: MIME type (DataObjectFormat)
    mime_type: str | None = None
    #: Description (DataObjectFormat)
    description: str | None = None
    #: Hash algorithm
    digest_algo: HashAlgo | str
    #: Hash from the signature
    digest_value: Bytes | None = None
    #: Status of the hash of the data
    status: VerifyStatus | str
    #: The data are named by a signed ds:Manifest, not by the signature itself
    in_manifest: bool | None = None
    #: The signed octets, after the transforms (not for external data)
    bytes: Bytes | None = None
    #: Instead of bytes: the index of the item of references (the first one is 0) that has the same data
    same_data_as: int | None = None


@dataclass(kw_only=True, slots=True)
class ContentInfo:
    """Signed content"""

    #: Content type (OID)
    type: str
    #: Content; absent if the signature has none or it is not asked for
    bytes: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class ValidationResult:
    """Result of the validation. STRUCT, CHAIN and FULL: signatureInfos; FULL-ETSI: signatureValidationReports and
    signatureValidationObjects; a RAW signature: statusSignature"""

    #: Signed content, if it is in the signature
    content: ContentInfo | None = None
    #: Identifiers of certificates present in the signed data
    cert_ids: list[str] | None = None
    #: Information for each signature
    signature_infos: list[SignatureData] | None = None
    #: FULL-ETSI: a report on each signature
    signature_validation_reports: list[SignatureValidationReport] | None = None
    #: FULL-ETSI: certificates, revocation data and time-stamps the reports refer to
    signature_validation_objects: list[ValidationObject] | None = None
    #: A RAW signature: its status
    status_signature: VerifyStatus | str | None = None


@dataclass(kw_only=True, slots=True)
class DigestAlgAndValue:
    """A digest"""

    #: Hash algorithm identifier
    digest_method: str
    #: Hash value
    digest_value: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class SignatureIdentifier:
    """Identifier of a signature (ETSI TS 119 102-2)"""

    #: The hash of the signed attributes
    digest_alg_and_value: DigestAlgAndValue | None = None
    #: The signature value
    signature_value: Bytes | None = None
    #: Only the hash of the data to be signed was processed (always false)
    hash_only: bool
    #: The hash of the signed data was given instead of the data
    doc_hash_only: bool


@dataclass(kw_only=True, slots=True)
class CertificateChainRefs:
    """Certificate chain: identifiers of the validation objects"""

    #: The certificate of the signer
    signing_certificate: str
    #: The certificates of the CAs
    intermediate_certificates: list[str] | None = None
    #: The trust anchor
    trust_anchor: str | None = None


@dataclass(kw_only=True, slots=True)
class RevocationStatusInformation:
    """Revocation of a certificate"""

    #: The revoked certificate
    validation_object_id: str
    #: Revocation time
    revocation_time: datetime
    #: Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
    #: "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
    #: "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
    revocation_reason: str | None = None


@dataclass(kw_only=True, slots=True)
class CryptoInformation:
    """A cryptographic algorithm that is not reliable any more (ETSI TS 119 102-2, 4.3.12.7)"""

    #: The certificate the algorithm is of; absent - the signature itself
    validation_object_id: str | None = None
    #: URI of the algorithm (ETSI TS 119 312)
    algorithm: str
    #: Size of the key, bits
    key_size: int | None = None
    #: The algorithm is reliable: false
    secure_algorithm: bool
    #: The algorithm was considered reliable up to this time
    not_after: datetime


@dataclass(kw_only=True, slots=True)
class TypedData:
    """A value with its type"""

    #: Type
    type: str
    #: Value
    value: str


@dataclass(kw_only=True, slots=True)
class AdditionalValidationReportData:
    """Additional data of the report"""

    #: The values
    report_data: list[TypedData] | None = None


@dataclass(kw_only=True, slots=True)
class ValidationReportData:
    """Either the certificate chain (TrustAnchor, CertificateChain) or the data of one reason of the status"""

    #: Identifier of the trusted root certificate
    trust_anchor: str | None = None
    #: Chain of the signing certificate
    certificate_chain: CertificateChainRefs | None = None
    #: Identifier of the certificate the reason is about
    related_validation_object: str | None = None
    #: The revocation that is the reason
    revocation_status_information: RevocationStatusInformation | None = None
    #: The algorithm that is the reason
    crypto_information: CryptoInformation | None = None
    #: Other values: "mainIndication", "subIndication", "info"
    additional_validation_report_data: AdditionalValidationReportData | None = None


@dataclass(kw_only=True, slots=True)
class ValidationStatus:
    """Indication and sub-indications (ETSI EN 319 102-1, 5.1.3)"""

    #: A signature: "TOTAL-PASSED", "TOTAL-FAILED", "INDETERMINATE"; a constraint or a validation object: "PASSED",
    #: "FAILED", "INDETERMINATE"
    main_indication: str
    #: The reasons of a status that is not a success (ETSI EN 319 102-1, table 6): "FORMAT_FAILURE", "HASH_FAILURE",
    #: "SIG_CRYPTO_FAILURE", "REVOKED", "EXPIRED", "NOT_YET_VALID", "CHAIN_CONSTRAINTS_FAILURE",
    #: "CERTIFICATE_CHAIN_GENERAL_FAILURE", "NO_SIGNING_CERTIFICATE_FOUND", "NO_CERTIFICATE_CHAIN_FOUND",
    #: "NO_CERTIFICATE_CHAIN_FOUND_NO_POE", "REVOKED_NO_POE", "REVOKED_CA_NO_POE", "OUT_OF_BOUNDS_NO_POE",
    #: "REVOCATION_OUT_OF_BOUNDS_NO_POE", "TRY_LATER", "TIMESTAMP_ORDER_FAILURE", "SIG_CONSTRAINTS_FAILURE",
    #: "CRYPTO_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE_NO_POE", "SIGNED_DATA_NOT_FOUND", "CUSTOM"
    sub_indications: list[str] | None = None
    #: The data of the status
    associated_validation_report_data: list[ValidationReportData] | None = None


@dataclass(kw_only=True, slots=True)
class SignatureValidationProcess:
    """The validation process"""

    #: "Basic", "LTVM" or "LTA" (ETSI EN 319 102-1, 5.3, 5.5, 5.6)
    signature_validation_process_id: str


@dataclass(kw_only=True, slots=True)
class ProofOfExistence:
    """A proof of existence"""

    #: The object existed at this time
    poe_time: datetime
    #: How it is proven (URI of ETSI TS 119 102-2)
    type_of_proof: str | None = None
    #: The identifier of the time-stamp that proves the time
    poe_object: str | None = None


@dataclass(kw_only=True, slots=True)
class ValidationTimeInfo:
    """Validation time and best signature time"""

    #: The validation time
    validation_time: datetime
    #: Best signature time
    best_signature_time: ProofOfExistence | None = None


@dataclass(kw_only=True, slots=True)
class SignersDocument:
    """The signed document"""

    #: Hash of the signed attributes
    digest_alg_and_value: DigestAlgAndValue | None = None


@dataclass(kw_only=True, slots=True)
class SignerInformation:
    """The signer"""

    #: The certificate of the signer
    signer_certificate: str
    #: Name of the signer
    signer: str | None = None
    #: true: the subject name of the certificate has the pseudonym attribute
    pseudonym: bool | None = None


@dataclass(kw_only=True, slots=True)
class SignatureQuality:
    """The quality of a signature that passed, by a trusted list; without a list (Basis "certificate") the statements of
    the signing certificate are not confirmed"""

    #: "QESig", "AdESig-QC", "AdESig-QC-old", "AdESig" or the same with "Seal"
    signature_quality_information: list[str] | None = None
    #: "trustedList" or "certificate"
    basis: str | None = None
    #: For the basis "trustedList": the list confirms what the certificate states
    confirmed_by_trusted_list: bool | None = None
    #: Why the list does not confirm it: "NO_QUALIFIED_SERVICE", "SERVICE_WITHDRAWN", "LIST_OF_ANOTHER_COUNTRY",
    #: "ANOTHER_PROVIDER", "SEVERAL_PROVIDERS", "LEGISLATION_OF_ANOTHER_COUNTRY", "SERVICE_NOT_UNDERSTOOD",
    #: "CERTIFICATE_NOT_QUALIFIED", "QUALIFICATION_NOT_DETERMINED"
    not_confirmed_reason: str | None = None
    #: The time the reason is about: the best signature time or the time the certificate was issued at
    not_confirmed_time: datetime | None = None
    #: Remarks on the trusted lists of the CAs of the chain: "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN"
    warnings: list[str] | None = None
    #: The service of the trusted list (listId, type, tspName, serviceName)
    trust_service: TrustService | None = None
    #: What the trusted list says about this certificate (ETSI TS 119 612, 5.5.9.2.3): "NotQualified", "QCWithQSCD",
    #: "QCNoQSCD"...
    qualifiers: list[str] | None = None
    #: Identifiers of the statements of the qcStatements extension of the signing certificate
    qc_statements: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class SignatureValidationPolicy:
    """The policy the signature is validated by"""

    #: Name of the policy
    policy_name: str
    #: The policy of the library it is based on
    based_on: str | None = None


@dataclass(kw_only=True, slots=True)
class ConstraintStatus:
    """Whether a constraint is applied"""

    #: "applied" or "disabled"
    status: str


@dataclass(kw_only=True, slots=True)
class ValidationConstraint:
    """A constraint of the policy and the result of its check"""

    #: Identifier of the constraint (see the table below)
    validation_constraint_identifier: str
    #: The value the policy gives to the constraint: "type" ("value"), "value" (String)
    validation_constraint_parameter: TypedData | None = None
    #: The "status" field: "applied" or "disabled" (not applied)
    constraint_status: ConstraintStatus | None = None
    #: "fail" - the result defines the status of the signature; "warning" - the result is a remark
    level: str | None = None
    #: The result of the constraint
    validation_status: ValidationStatus | None = None


@dataclass(kw_only=True, slots=True)
class ValidationConstraintsEvaluationReport:
    """The policy and its constraints"""

    #: The validation policy: "policyName" (String) - "UkraineDefault", "EtsiStrict" or "custom"; "basedOn" (String) -
    #: for "custom"
    signature_validation_policy: SignatureValidationPolicy | None = None
    #: The result of every constraint
    validation_constraints: list[ValidationConstraint] | None = None


@dataclass(kw_only=True, slots=True)
class PastValidationItem:
    """The past validation of a signature or a time-stamp (ETSI EN 319 102-1, 5.6.2.4)"""

    #: Identifier of the time-stamp; absent for the signature
    id: str | None = None
    #: "PASSED" or "NO_POE"
    status: str
    #: Why it did not pass
    reason: str | None = None
    #: Why the control time is not the current time
    control_time_reason: str | None = None
    #: Control time
    control_time: datetime | None = None
    #: Proof of existence of the object
    poe: ProofOfExistence | None = None


@dataclass(kw_only=True, slots=True)
class PastValidation:
    """Past validation (ETSI EN 319 102-1, 5.6)"""

    #: The signature
    signature: PastValidationItem
    #: Time-stamps
    time_stamps: list[PastValidationItem] | None = None


@dataclass(kw_only=True, slots=True)
class SignatureValidationReport:
    """Report on one signature (ETSI TS 119 102-2)"""

    #: Index of the signer (the first one is 0)
    signer_info_index: int
    #: The report on this signature is not complete: the error
    report_error: str | None = None
    #: Identification of the signature
    signature_identifier: SignatureIdentifier | None = None
    #: Indication for the signature
    signature_validation_status: ValidationStatus
    #: Validation process
    signature_validation_process: SignatureValidationProcess | None = None
    #: The validation time and the best signature time
    validation_time_info: ValidationTimeInfo | None = None
    #: Past validation, if it was needed
    past_validation: PastValidation | None = None
    #: Hash of the signed document
    signers_document: SignersDocument | None = None
    #: The signer
    signer_information: SignerInformation | None = None
    #: Quality of the signature
    signature_quality: SignatureQuality | None = None
    #: The validation policy and the result of every constraint
    validation_constraints_evaluation_report: ValidationConstraintsEvaluationReport | None = None
    #: Signature format
    signature_format: SignatureFormat | str
    #: Signature algorithm identifier
    sign_algo: SignAlgo | str
    #: Local signing time
    signing_time: datetime | None = None
    #: Time-stamps of the signature: identifiers in signatureValidationObjects
    time_stamps: list[str] | None = None
    #: The certificates used, with the data on their status
    certificates: list[CertChainInfo] | None = None
    #: The certificates missing for the validation
    expected_certs: list[ExpectedCertInfo] | None = None
    #: The CRLs missing for the validation
    expected_crls: list[ExpectedCrlInfo] | None = None
    #: XAdES: what is signed
    references: list[XadesReference] | None = None
    #: Warnings about the verification result, the same as of the other validation types
    warnings: list[str] | None = None
    #: Signed attributes
    signed_attributes: list[AttributeInfo] | None = None
    #: Unsigned attributes
    unsigned_attributes: list[AttributeInfo] | None = None


@dataclass(kw_only=True, slots=True)
class ValidationObject:
    """An object used in the validation: a certificate or a time-stamp (with the report of its own validation)"""

    #: Identifier of the object in the report: for a certificate - its identifier in the cache (Base64), for a
    #: time-stamp - "TS-&lt;signer index&gt;-&lt;type&gt;[-&lt;number&gt;]"
    id: str
    #: "certificate" or "timestamp"
    object_type: str
    #: Name of the certificate owner (commonName)
    cn: str | None = None
    #: Certificate validity period
    validity: Validity | None = None
    #: The certificate is self-signed
    self_signed: bool | None = None
    #: The certificate is trusted
    trusted: bool | None = None
    #: Identifier of the issuer certificate
    issuer_cert_id: str | None = None
    #: Why the status of the signer of revocation data was not looked for: "ocspNoCheck", "noRevocationAvailable" or
    #: "trustedList"; null - it was
    revocation_not_checked: str | None = None
    #: "CONTENT", "SIGNATURE", "ARCHIVE" or "ARCHIVE-V2"
    time_stamp_type: str | None = None
    #: For a time-stamp whose service a trusted list names by the certificate of the service or of a CA of its chain:
    #: "QTSA" or "TSA"
    time_stamp_qualification: str | None = None
    #: For a time-stamp: "poeTime" (Time) - the time of the time-stamp
    poe_provisioning: ProofOfExistence | None = None
    #: A time-stamp: its indication
    validation_report: ValidationObjectReport | None = None
    #: Timestamp value
    gen_time: datetime | None = None
    #: TSP policy identifier
    policy_id: str | None = None
    #: Hash algorithm identifier
    hash_algo: HashAlgo | str | None = None
    #: The hash of the data that is time-stamped
    hashed_message: Bytes | None = None
    #: Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
    status_digest: VerifyStatus | str | None = None
    #: Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
    #: "VALID"
    status_signature: VerifyStatus | str | None = None
    #: Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
    #: "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
    #: itself
    status_certificate: VerifyStatus | str | None = None
    #: Identifier of the timestamp signer's certificate
    signer_cert_id: str | None = None


@dataclass(kw_only=True, slots=True)
class ValidationObjectReport:
    """Report on a validation object"""

    #: Indication for the object
    signature_validation_status: ValidationStatus | None = None


@dataclass(kw_only=True, slots=True)
class VersionInfo:
    """Version of the library"""

    #: Library name
    name: str
    #: Library version number
    version: str
    #: The version of the cryptographic part of the library
    uapkic_version: str
    #: Version number of the uapkif part
    uapkif_version: str


@dataclass(kw_only=True, slots=True)
class Validity:
    """Validity period of a certificate"""

    #: Date from which the certificate becomes valid
    not_before: datetime
    #: Date from which the certificate ceases to be valid
    not_after: datetime


@dataclass(kw_only=True, slots=True)
class SubjectPublicKeyInfo:
    """Public key"""

    #: DER-encoded subjectPublicKeyInfo field
    bytes: Bytes
    #: Public key algorithm identifier
    algorithm: str
    #: Public key algorithm parameters
    parameters: Bytes | None = None
    #: Public key value
    public_key: Bytes


@dataclass(kw_only=True, slots=True)
class SignatureInfo:
    """A signature with its algorithm"""

    #: Signature algorithm identifier
    algorithm: str
    #: Signature algorithm parameters
    parameters: Bytes | None = None
    #: Signature value
    signature: Bytes


@dataclass(kw_only=True, slots=True)
class AugmentResult:
    """The result of AUGMENT_CMS and AUGMENT_XADES: the augmented signature (null if not augmented) and the result of
    the validation of the augmented signatures (for the formats B-LT and B-LTA)"""

    #: The augmented signature
    bytes: Bytes | None = None
    #: Validation of the augmented signatures
    signature_infos: list[SignatureData] | None = None
    #: Signature timestamp value
    signature_time_stamp: datetime | None = None
    #: Archive timestamp value
    archive_time_stamp: datetime | None = None
    #: Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
    warnings: list[str] | None = None
    #: 0, or the error when the signature is not augmented and signatureInfos tell why
    error_code: int | None = None


@dataclass(kw_only=True, slots=True)
class OcspParams:
    """OCSP parameters"""

    #: Length of the nonce: 0 (no nonce) or 8..64
    nonce_len: int | None = None
    #: Seconds a response without nextUpdate is taken from the cache (default 1800)
    cache_time: int | None = None
    #: Maximum freshness (seconds) of a response without nextUpdate for VERIFY (default 7200)
    max_freshness: int | None = None
    #: The largest CRL (bytes) of an OCSP responder embedded into CAdES-B-LT/B-LTA (default 10240)
    responder_crl_embed_max_size: int | None = None


@dataclass(kw_only=True, slots=True)
class TspParams:
    """TSP parameters"""

    #: Addresses of the time-stamping services
    url: list[str] | None = None
    #: Ask for the certificate of the service in the time-stamp; false by default
    cert_req: bool | None = None
    #: Use these addresses, not the address from the certificate of the signer
    forced: bool | None = None
    #: Length of the nonce: 0 (no nonce) or 4..32
    nonce_len: int | None = None
    #: Policy of the time-stamping service (OID)
    policy_id: str | None = None


@dataclass(kw_only=True, slots=True)
class ProxyParams:
    """Proxy server"""

    #: URL of the PROXY service. If the value is absent or is an empty string, the PROXY service is not used
    url: str | None = None
    #: Authentication parameters for the PROXY service
    credentials: str | None = None


@dataclass(kw_only=True, slots=True)
class CertCacheParams:
    """Certificate cache"""

    #: Directory of the cache; without it the cache is only in memory
    path: str | None = None
    #: Trusted certificates
    trusted_certs: list[Bytes] | None = None


@dataclass(kw_only=True, slots=True)
class CrlCacheParams:
    """CRL cache"""

    #: Directory of the cache; without it the cache is only in memory
    path: str | None = None
    #: Use delta CRLs; true by default
    use_delta_crl: bool | None = None


@dataclass(kw_only=True, slots=True)
class TrustListCacheParams:
    """Trusted lists"""

    #: Directory of the accepted trusted lists
    path: str | None = None
    #: Certificates that sign trusted lists: a list is accepted only if it is signed by one of them
    trust_list_signer_certs: list[Bytes] | None = None
    #: Addresses (http:// or https://) the library itself downloads trusted lists from and keeps them up to date; they
    #: need trustListSignerCerts
    trust_list_urls: list[str] | None = None


@dataclass(kw_only=True, slots=True)
class PfxParams:
    """How a new PKCS #12 file is encrypted: all the fields or none"""

    #: Encryption of the keys; AES256_CBC by default
    bag_cipher: CipherAlgo | str
    #: Function of PBKDF2 (OID); HMAC-SHA-512 by default
    bag_kdf: str
    #: Hash of the MAC; SHA512 by default
    mac_algo: HashAlgo | str
    #: Number of iterations; 10000 by default
    iterations: int


@dataclass(kw_only=True, slots=True)
class Pkcs11Module:
    """A PKCS #11 library"""

    #: File name of the library or the full path
    name: str
    #: Certificate requests have the key purpose of a key in a device
    eku_device: bool | None = None
    #: Certificate requests have the attestation of the key
    pka: bool | None = None


@dataclass(kw_only=True, slots=True)
class CmProviderConfig:
    """Parameters of a storage provider"""

    #: PKCS12: how new files are encrypted
    create_pfx: PfxParams | None = None
    #: PKCS11: the libraries
    modules: list[Pkcs11Module] | None = None
    #: PKCS11: add the extension subjectKeyIdentifier to the certificate requests of a token
    subject_key_id: bool | None = None


@dataclass(kw_only=True, slots=True)
class CmProviderParams:
    """A storage provider"""

    #: "cm-pkcs12" (files) or "cm-pkcs11" (devices), both built in, or the name of a library of a provider
    lib: str
    #: Parameters of the provider
    config: CmProviderConfig | None = None


@dataclass(kw_only=True, slots=True)
class CmProvidersParams:
    """Storage providers"""

    #: Directory of the libraries of providers that are not built in
    dir: str | None = None
    #: The providers
    allowed_providers: list[CmProviderParams] | None = None


@dataclass(kw_only=True, slots=True)
class OpenParams:
    """Additional parameters of a storage"""

    #: PKCS12, mode CREATE: how the file is encrypted
    create_pfx: PfxParams | None = None
    #: PKCS12: content of the file for the storage "file://memory" (mode RO)
    bytes: Bytes | None = None
    #: Type of the device; depends on the provider
    device_type: str | None = None


@dataclass(kw_only=True, slots=True)
class KeyFlags:
    """Purpose of a key"""

    #: The key is for key agreement and decryption; false by default
    key_agreement: bool | None = None


@dataclass(kw_only=True, slots=True)
class CsrPublicKey:
    """Public key: bytes or algorithm, parameters and publicKey"""

    #: SubjectPublicKeyInfo (DER)
    bytes: Bytes | None = None
    #: Algorithm (OID)
    algorithm: str | None = None
    #: Parameters (DER)
    parameters: Bytes | None = None
    #: The key
    public_key: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class TwoPassTbs:
    """What a key signs"""

    #: Data to be signed: signed attributes or CertificationRequestInfo
    bytes: Bytes
    #: Their hash
    digest_bytes: Bytes | None = None
    #: CMS: content type (OID)
    content_type: str | None = None
    #: CMS: signing time
    signing_time: datetime | None = None


@dataclass(kw_only=True, slots=True)
class XadesTbs:
    """What a key signs in XAdES"""

    #: The document with the signature that has no value yet
    bytes: Bytes
    #: Value of the attribute Id of the signature
    signature_id: str
    #: Data to be signed: canonical ds:SignedInfo
    signed_info: Bytes
    #: Their hash
    digest_bytes: Bytes
    #: Algorithm of this hash
    digest_algo: HashAlgo | str
    #: Signing time
    signing_time: datetime
    #: Content time-stamp
    content_time_stamp: datetime | None = None


@dataclass(kw_only=True, slots=True)
class XadesData:
    """A document of an XAdES signature"""

    #: The data
    bytes: Bytes | None = None
    #: The data: a file
    file: str | None = None
    #: The data: an address in the memory of the process, with size
    ptr: int | None = None
    #: The data: number of bytes at ptr
    size: int | None = None
    #: URI of the document in the signature
    uri: str | None = None
    #: MIME type
    mime_type: str | None = None
    #: bytes is the hash of the document; false by default
    is_digest: bool | None = None
    #: Verification: hash algorithm of bytes with isDigest; by default it is told by the length of the hash
    digest_algo: HashAlgo | str | None = None


@dataclass(kw_only=True, slots=True)
class SignaturePolicyParams:
    """Signature policy"""

    #: Identifier of the policy (OID)
    sig_policy_id: str
    #: XAdES: hash algorithm of the policy document
    digest_algo: HashAlgo | str | None = None
    #: XAdES: hash of the policy document
    digest_value: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class SignParams:
    """Parameters of signing"""

    #: Format
    signature_format: SignatureFormat | str
    #: Signature algorithm; by the key by default
    sign_algo: SignAlgo | str | None = None
    #: Hash algorithm of the content; by the signature algorithm by default
    digest_algo: HashAlgo | str | None = None
    #: CMS, CAdES: the content is not in the signature; true by default
    detached_data: bool | None = None
    #: CMS, CAdES: add the certificate of the signer; false by default
    include_cert: bool | None = None
    #: CMS, CAdES: add the time of the computer; false by default
    include_time: bool | None = None
    #: Add a content time-stamp; false by default
    include_content_ts: bool | None = None
    #: Signature policy
    signature_policy: SignaturePolicyParams | None = None
    #: XAdES: place of the signature; ENVELOPED by default
    packaging: XadesPackaging | str | None = None
    #: XAdES, ENVELOPED: exclude the signature by the enveloped-signature transform, not by XPath Filter 2.0; false by
    #: default
    enveloped_signature_transform: bool | None = None


@dataclass(kw_only=True, slots=True)
class DataToSign:
    """Data to be signed"""

    #: Identifier of the data, returned with the signature
    id: str | None = None
    #: The data
    bytes: Bytes | None = None
    #: The data: a file
    file: str | None = None
    #: The data: an address in the memory of the process, with size
    ptr: int | None = None
    #: The data: number of bytes at ptr
    size: int | None = None
    #: CMS, CAdES: content type (OID); data by default
    type: str | None = None
    #: bytes is the hash of the data; false by default
    is_digest: bool | None = None
    #: CMS, CAdES: signed attributes
    signed_attributes: list[AttributeInfo] | None = None
    #: CMS, CAdES: unsigned attributes
    unsigned_attributes: list[AttributeInfo] | None = None
    #: XAdES: URI of the data in the signature
    uri: str | None = None
    #: XAdES: MIME type of the data
    mime_type: str | None = None
    #: XAdES: several documents under one signature, in place of the data above
    references: list[XadesData] | None = None


@dataclass(kw_only=True, slots=True)
class SignOptions:
    """Options of signing"""

    #: Do not check the certificate of the signer; false by default
    ignore_cert_status: bool | None = None
    #: The chain of the signer has to end with a trusted certificate; false by default
    check_trusted_root: bool | None = None
    #: Freshness of the data on the status of the certificates for the time of the signature time-stamp obtained in the
    #: call, seconds, 0-86400 (SIGN and the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS); not checked by
    #: default
    revocation_freshness: int | None = None


@dataclass(kw_only=True, slots=True)
class ModifyCmsAdd:
    """What is added"""

    #: CMS signature or SignerInfo
    bytes: Bytes | None = None
    #: Bytes is SignerInfo
    is_signer_info: bool | None = None
    #: Place of the signature
    sign_index: int | None = None
    #: Content
    content: Bytes | None = None
    #: Certificates
    certificates: list[Bytes] | None = None
    #: CRLs
    crls: list[Bytes] | None = None


@dataclass(kw_only=True, slots=True)
class ModifyCmsRemove:
    """What is removed"""

    #: Content
    content: bool | None = None
    #: Signature with this index
    sign_index: int | None = None
    #: All certificates
    certificates: bool | None = None
    #: All CRLs
    crls: bool | None = None


@dataclass(kw_only=True, slots=True)
class ModifyCmsOptions:
    """What is returned"""

    #: Content
    return_content: bool | None = None
    #: Certificates
    return_certs: bool | None = None
    #: CRLs
    return_crls: bool | None = None
    #: SignerInfo of each signature
    return_encoded_signer_info: bool | None = None


@dataclass(kw_only=True, slots=True)
class SignedData:
    """A signature and, if it is detached, the data"""

    #: The signature: CMS, an XML document or a RAW signature
    bytes: Bytes
    #: The data
    content: Bytes | None = None
    #: The data: a file
    file: str | None = None
    #: The data: an address in the memory of the process, with size
    ptr: int | None = None
    #: The data: number of bytes at ptr
    size: int | None = None
    #: content is the hash of the data; false by default
    is_digest: bool | None = None
    #: Hash algorithm of the content with isDigest; by default it is told by the length of the hash
    digest_algo: HashAlgo | str | None = None
    #: XAdES: the documents
    references: list[XadesData] | None = None


@dataclass(kw_only=True, slots=True)
class RawSignParams:
    """A RAW signature"""

    #: RAW
    signature_format: SignatureFormat | str | None = None
    #: Signature algorithm
    sign_algo: SignAlgo | str
    #: RSASSA-PSS: hash algorithm
    digest_algo: HashAlgo | str | None = None


@dataclass(kw_only=True, slots=True)
class SignerPublicKey:
    """Public key of the signer: one of the fields"""

    #: Certificate
    certificate: Bytes | None = None
    #: Certificate in the cache
    cert_id: str | None = None
    #: SubjectPublicKeyInfo (DER)
    spki: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class VerifyOptions:
    """Options of the validation"""

    #: STRUCT by default
    validation_type: ValidationType | str | None = None
    #: FULL-ETSI: the policy
    validation_policy: ValidationPolicy | None = None
    #: Validate only the signature with this index; all by default
    verify_signer_info_index: int | None = None
    #: FULL-ETSI: the application attests that the signature with all its objects existed at this time
    proof_of_existence_time: datetime | None = None
    #: Use only CRLs
    only_crl: bool | None = None
    #: A certificate with an unknown critical extension is unusable; false by default
    check_critical_extensions: bool | None = None
    #: The CAs remove expired certificates from the revocation data; false by default
    ca_removes_expired_certs: bool | None = None


@dataclass(kw_only=True, slots=True)
class ValidationPolicy:
    """Validation policy of FULL-ETSI: a policy of the library with changes"""

    #: "UkraineDefault" (default) or "EtsiStrict"
    based_on: ValidationPolicyName | str | None = None
    #: Freshness of the data on the status of a certificate, seconds, 0-86400
    revocation_freshness: int | None = None
    #: "allowAdditional" or "strict": key purposes of a time-stamping certificate besides id-kp-timeStamping
    tsa_extended_key_usage: str | None = None
    #: "timeStampTime" (RFC 3161, section 4) or "proofOfExistence" (ETSI EN 319 102-1): the time a TSA must be trusted
    #: at
    tsa_trust: str | None = None
    #: "bestSignatureTime" or "proofOfExistence": the past validation of ETSI EN 319 102-1, 5.6
    past_validation: str | None = None
    #: "shell" or "chain": the model of the certification path in the past validation
    certificate_path_model: str | None = None
    #: Time-stamp delay, minutes: the claimed signing time plus the delay must be after the time of the signature
    #: time-stamp; 0 - not specified
    time_stamp_delay: int | None = None
    #: "off", "warning" or "fail": the constraints on cryptographic algorithms
    cryptographic_constraints: str | None = None
    #: Changes to the constraints of the library
    cryptographic_algorithms: list[CryptoAlgorithm] | None = None
    #: "digitalSignatureOrNonRepudiation" or "nonRepudiation"
    signer_key_usage: str | None = None
    #: The CAs remove the expired certificates from the revocation data
    ca_removes_expired_certs: bool | None = None
    #: A certificate with an unknown critical extension is unusable; false - a remark
    check_critical_extensions: bool | None = None


@dataclass(kw_only=True, slots=True)
class CryptoAlgorithm:
    """A cryptographic constraint"""

    #: Name of a hash or key algorithm, e.g. "SHA1", "RSA"
    algorithm: str
    #: The constraint is for shorter keys (bits); absent for a key algorithm - for all its keys
    key_size_below: int | None = None
    #: Date YYYY-MM-DD; an empty string - no limit
    reliable_until: str


@dataclass(kw_only=True, slots=True)
class AugmentOptions:
    """Options of the augmentation"""

    #: Freshness of the revocation data, seconds, 0-86400; by default the data of the caches is used as it is
    revocation_freshness: int | None = None
    #: Use only CRLs
    only_crl: bool | None = None
    #: As in VERIFY
    check_critical_extensions: bool | None = None
    #: As in VERIFY
    ca_removes_expired_certs: bool | None = None


@dataclass(kw_only=True, slots=True)
class ContentToEncrypt:
    """Data to be encrypted"""

    #: The data
    bytes: Bytes | None = None
    #: The data: a file
    file: str | None = None
    #: The data: an address in the memory of the process, with size
    ptr: int | None = None
    #: The data: number of bytes at ptr
    size: int | None = None
    #: Content type (OID); data by default
    type: str | None = None
    #: Encryption algorithm; by the key of the first recipient by default
    encryption_algo: CipherAlgo | str | None = None
    #: Its parameters (DER); random by default
    encryption_algo_params: Bytes | None = None
    #: Encryption key; random by default
    data_encryption_key: Bytes | None = None


@dataclass(kw_only=True, slots=True)
class EncryptRecipient:
    """A recipient"""

    #: Certificate of the recipient in the cache
    cert_id: str
    #: Key derivation function (OID)
    kdf_algo: str | None = None
    #: Key wrap algorithm (OID)
    key_wrap_algo: str | None = None
    #: RSA: "1.2.840.113549.1.1.7" (OAEP, by default) or "1.2.840.113549.1.1.1" (PKCS #1 v1.5)
    key_encryption_algo: str | None = None
    #: RSA OAEP: hash algorithm; SHA256 by default
    digest_algo: HashAlgo | str | None = None


@dataclass(kw_only=True, slots=True)
class DataOutput:
    """Where the result is written: a file or memory"""

    #: File; an existing one is replaced
    file: str | None = None
    #: Address in the memory of the process
    ptr: int | None = None
    #: Size of this memory
    size: int | None = None


@dataclass(kw_only=True, slots=True)
class DecryptOptions:
    """Options of the decryption"""

    #: Only the information about the recipients
    no_decrypt: bool | None = None
    #: Return the encrypted data
    return_encrypted_content: bool | None = None
    #: Return the encryption key
    return_encryption_key: bool | None = None


@dataclass(kw_only=True, slots=True)
class Asn1Item:
    """A value for ASN1_ENCODE: tag and value or integer"""

    #: Identifier of the value, returned with the result
    id: str | None = None
    #: Type: "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED", "UTF8_STRING",
    #: "PRINTABLE_STRING", "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE", "SET"
    tag: str
    #: Value: a string, a boolean
    value: Any | None = None
    #: Value of a small integer
    integer: int | None = None


@dataclass(kw_only=True, slots=True)
class Asn1Data:
    """DER for ASN1_DECODE"""

    #: Identifier, returned with the result
    id: str | None = None
    #: DER
    bytes: Bytes


@dataclass(kw_only=True, slots=True)
class Asn1DecodedItem:
    """A decoded value"""

    #: Identifier from the request
    id: str | None = None
    #: Type: a name or, for a type without a name, a number
    tag: Any | None = None
    #: Value: a string, a boolean; Base64 for binary data
    value: Any | None = None
    #: Value of a small integer
    integer: int | None = None
    #: Value of a binary type
    bytes: Bytes | None = None
    #: The data are not decoded
    error: bool | None = None


@dataclass(kw_only=True, slots=True)
class Asn1EncodedItem:
    """An encoded value"""

    #: Identifier from the request
    id: str | None = None
    #: DER
    bytes: Bytes | None = None
    #: The value is not encoded
    error: bool | None = None


#: The fields of the types: the name here, the name in JSON, the type
FIELDS: dict[type, tuple[tuple[str, str, str], ...]] = {
    Certificate: (
        ("bytes", "bytes", "bytes?"),
        ("version", "version", "int"),
        ("serial_number", "serialNumber", "hex"),
        ("issuer", "issuer", "string{}"),
        ("validity", "validity", "Validity"),
        ("subject", "subject", "string{}"),
        ("subject_public_key_info", "subjectPublicKeyInfo", "SubjectPublicKeyInfo"),
        ("signature_info", "signatureInfo", "SignatureInfo"),
        ("self_signed", "selfSigned", "bool"),
        ("trusted", "trusted", "bool"),
        ("trust_list_signer", "trustListSigner", "bool"),
        ("trust_services", "trustServices", "TrustService[]?"),
        ("is_ca", "isCa", "bool"),
        ("is_tsp", "isTsp", "bool"),
        ("is_ocsp", "isOcsp", "bool"),
        ("is_cmp", "isCmp", "bool"),
        ("extensions", "extensions", "Extension[]"),
    ),
    CertStatusInfo: (
        ("status", "status", "CertStatus"),
        ("valid_time", "validTime", "time"),
    ),
    CertificateShortInfo: (
        ("cert_id", "certId", "string"),
        ("serial_number", "serialNumber", "hex"),
        ("issuer", "issuer", "string{}"),
        ("subject", "subject", "string{}"),
        ("validity", "validity", "Validity"),
        ("subject_key_identifier", "subjectKeyIdentifier", "hex"),
        ("authority_key_identifier", "authorityKeyIdentifier", "hex"),
        ("key_usage", "keyUsage", "KeyUsage"),
        ("extended_key_usage", "extendedKeyUsage", "string[]"),
        ("is_ca", "isCa", "bool?"),
        ("is_tsp", "isTsp", "bool?"),
        ("is_ocsp", "isOcsp", "bool?"),
        ("is_cmp", "isCmp", "bool?"),
        ("ext_key_usage", "extKeyUsage", "string[]?"),
        ("status_by_crl", "statusByCRL", "CertStatusInfo?"),
        ("status_by_ocsp", "statusByOCSP", "CertStatusInfo?"),
        ("key_algo", "keyAlgo", "KeyAlgo"),
    ),
    CertsList: (
        ("cert_ids", "certIds", "string[]"),
        ("cert_infos", "certInfos", "CertificateShortInfo[]?"),
        ("count", "count", "int"),
        ("offset", "offset", "int"),
        ("page_size", "pageSize", "int"),
    ),
    AddedCert: (
        ("error_code", "errorCode", "int"),
        ("cert_id", "certId", "string?"),
        ("is_unique", "isUnique", "bool"),
    ),
    SearchCertsResult: (
        ("added", "added", "AddedCert[]"),
        ("url", "url", "string?"),
        ("not_answered", "notAnswered", "string[]?"),
    ),
    CrlShortInfo: (
        ("url", "url", "string?"),
        ("crl_id", "crlId", "string"),
        ("status_signature", "statusSignature", "VerifyStatus"),
    ),
    ValidateByCrlInfo: (
        ("status", "status", "CertStatus"),
        ("revocation_reason", "revocationReason", "string?"),
        ("revocation_time", "revocationTime", "time?"),
        ("full", "full", "CrlShortInfo"),
        ("delta", "delta", "CrlShortInfo?"),
    ),
    ValidateByOcspInfo: (
        ("request_bytes", "requestBytes", "bytes?"),
        ("bytes", "bytes", "bytes?"),
        ("ocsp_no_check", "ocspNoCheck", "bool"),
        ("revocation_not_checked", "revocationNotChecked", "string?"),
        ("status", "status", "CertStatus?"),
        ("revocation_reason", "revocationReason", "string?"),
        ("revocation_time", "revocationTime", "time?"),
        ("response_status", "responseStatus", "string?"),
        ("responder_id", "responderId", "hex|string{}?"),
        ("status_signature", "statusSignature", "VerifyStatus?"),
        ("produced_at", "producedAt", "time?"),
        ("this_update", "thisUpdate", "time?"),
        ("next_update", "nextUpdate", "time?"),
        ("cert_ids", "certIds", "string[]?"),
        ("cert_id", "certId", "string?"),
        ("signed_by_subject", "signedBySubject", "bool?"),
        ("certificates", "certificates", "bytes[]?"),
        ("responder_authorization", "responderAuthorization", "string?"),
        ("responder_by_trust_list", "responderByTrustList", "bool?"),
        ("nonce_matches", "nonceMatches", "bool?"),
    ),
    CertValidation: (
        ("validate_time", "validateTime", "time"),
        ("subject_cert_id", "subjectCertId", "string"),
        ("validity", "validity", "Validity"),
        ("expired", "expired", "bool"),
        ("self_signed", "selfSigned", "bool"),
        ("trusted", "trusted", "bool"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("issuer_cert_id", "issuerCertId", "string?"),
        ("validate_by_crl", "validateByCRL", "ValidateByCrlInfo?"),
        ("validate_by_ocsp", "validateByOCSP", "ValidateByOcspInfo?"),
    ),
    QcStatements: (
        ("statement_id", "statementId", "string"),
        ("statement_info", "statementInfo", "string?"),
    ),
    OtherName: (
        ("type_id", "typeId", "string"),
        ("value", "value", "bytes?"),
    ),
    GeneralNames: (
        ("dns", "dns", "string?"),
        ("email", "email", "string?"),
        ("uri", "uri", "string?"),
        ("other_name", "otherName", "OtherName?"),
        ("bytes", "bytes", "bytes?"),
    ),
    PolicyQualifier: (
        ("policy_qualifier_id", "policyQualifierId", "string"),
        ("qualifier", "qualifier", "bytes?"),
        ("cps", "cps", "string?"),
    ),
    CertificatePolicy: (
        ("policy_identifier", "policyIdentifier", "string"),
        ("policy_qualifiers", "policyQualifiers", "PolicyQualifier[]?"),
    ),
    Attribute: (
        ("type", "type", "string"),
        ("value", "value", "string?"),
        ("bytes", "bytes", "bytes?"),
        ("friendly_name", "friendlyName", "string?"),
    ),
    AttributeInfo: (
        ("type", "type", "string"),
        ("bytes", "bytes", "bytes?"),
    ),
    CaInfoAccessDescriptor: (
        ("ocsp", "ocsp", "string?"),
        ("ca_issuers", "caIssuers", "string?"),
        ("time_stamping", "timeStamping", "string?"),
        ("access_method", "accessMethod", "string?"),
        ("access_location", "accessLocation", "bytes?"),
    ),
    DecodedExtensionValue: (
        ("digital_signature", "digitalSignature", "bool?"),
        ("content_commitment", "contentCommitment", "bool?"),
        ("key_encipherment", "keyEncipherment", "bool?"),
        ("data_encipherment", "dataEncipherment", "bool?"),
        ("key_agreement", "keyAgreement", "bool?"),
        ("key_cert_sign", "keyCertSign", "bool?"),
        ("crl_sign", "crlSign", "bool?"),
        ("encipher_only", "encipherOnly", "bool?"),
        ("decipher_only", "decipherOnly", "bool?"),
        ("key_identifier", "keyIdentifier", "hex?"),
        ("authority_cert_serial_number", "authorityCertSerialNumber", "hex?"),
        ("ca", "cA", "bool?"),
        ("path_len_constraint", "pathLenConstraint", "int?"),
        ("key_purpose_id", "keyPurposeId", "string[]?"),
        ("qc_statements", "qcStatements", "QcStatements[]?"),
        ("general_names", "generalNames", "GeneralNames[]?"),
        ("certificate_policies", "certificatePolicies", "CertificatePolicy[]?"),
        ("distribution_points", "distributionPoints", "string[]?"),
        ("access_descriptions", "accessDescriptions", "CaInfoAccessDescriptor[]?"),
        ("attributes", "attributes", "Attribute[]?"),
        ("drfo", "DRFO", "string?"),
        ("edrpou", "EDRPOU", "string?"),
        ("eddr", "EDDR", "string?"),
    ),
    DecodedExtension: (
        ("id", "id", "string"),
        ("value", "value", "DecodedExtensionValue?"),
    ),
    Extension: (
        ("extn_id", "extnId", "string"),
        ("critical", "critical", "bool?"),
        ("extn_value", "extnValue", "bytes"),
        ("decoded", "decoded", "DecodedExtension?"),
    ),
    KeyUsage: (
        ("digital_signature", "digitalSignature", "bool?"),
        ("content_commitment", "contentCommitment", "bool?"),
        ("key_encipherment", "keyEncipherment", "bool?"),
        ("data_encipherment", "dataEncipherment", "bool?"),
        ("key_agreement", "keyAgreement", "bool?"),
        ("key_cert_sign", "keyCertSign", "bool?"),
        ("crl_sign", "crlSign", "bool?"),
        ("encipher_only", "encipherOnly", "bool?"),
        ("decipher_only", "decipherOnly", "bool?"),
    ),
    CmProviderModule: (
        ("name", "name", "string"),
        ("loaded", "loaded", "bool"),
        ("description", "description", "string?"),
        ("manufacturer", "manufacturer", "string?"),
        ("lib_version", "libVersion", "string?"),
        ("cryptoki_version", "cryptokiVersion", "string?"),
    ),
    CmProvider: (
        ("id", "id", "string"),
        ("api_version", "apiVersion", "string"),
        ("lib_version", "libVersion", "string"),
        ("description", "description", "string"),
        ("manufacturer", "manufacturer", "string"),
        ("support_list_storages", "supportListStorages", "bool"),
        ("flags", "flags", "int?"),
        ("modules", "modules", "CmProviderModule[]?"),
    ),
    RevokedCertInfo: (
        ("user_certificate", "userCertificate", "hex"),
        ("revocation_date", "revocationDate", "time"),
        ("crl_reason", "crlReason", "string?"),
        ("invalidity_date", "invalidityDate", "time?"),
    ),
    CrlInfo: (
        ("crl_id", "crlId", "string?"),
        ("issuer", "issuer", "string{}"),
        ("this_update", "thisUpdate", "time"),
        ("next_update", "nextUpdate", "time"),
        ("count_revoked_certs", "countRevokedCerts", "int"),
        ("authority_key_id", "authorityKeyId", "hex"),
        ("crl_number", "crlNumber", "hex?"),
        ("delta_crl_indicator", "deltaCrlIndicator", "hex?"),
        ("revoked_certs", "revokedCerts", "RevokedCertInfo[]?"),
        ("distribution_points", "distributionPoints", "string[]?"),
        ("freshest_crl", "freshestCRL", "string[]?"),
    ),
    AddedCrl: (
        ("crl_id", "crlId", "string"),
        ("is_unique", "isUnique", "bool"),
    ),
    CrlsList: (
        ("crl_ids", "crlIds", "string[]"),
        ("crl_infos", "crlInfos", "CrlInfo[]?"),
        ("count", "count", "int"),
        ("offset", "offset", "int"),
        ("page_size", "pageSize", "int"),
    ),
    MechanismInfo: (
        ("id", "id", "KeyAlgo"),
        ("name", "name", "string"),
        ("key_param", "keyParam", "KeyParameter[]?"),
        ("sign_algo", "signAlgo", "SignAlgo[]?"),
        ("key_algo", "keyAlgo", "KeyAlgo[]?"),
        ("dh_kdf", "dhKdf", "string[]?"),
    ),
    ExtensionRequest: (
        ("extended_key_usage", "extendedKeyUsage", "string[]?"),
        ("subject_key_identifier", "subjectKeyIdentifier", "hex?"),
        ("pka_bytes", "pkaBytes", "bytes?"),
        ("extensions", "extensions", "Extension[]?"),
    ),
    VerifyCsrInfo: (
        ("version", "version", "int"),
        ("subject", "subject", "string{}?"),
        ("attributes", "attributes", "AttributeInfo[]?"),
        ("key_id", "keyId", "hex?"),
        ("key_id2", "keyId2", "hex?"),
        ("status_signature", "statusSignature", "VerifyStatus?"),
        ("signature_info", "signatureInfo", "SignatureInfo?"),
        ("subject_public_key_info", "subjectPublicKeyInfo", "SubjectPublicKeyInfo?"),
        ("extension_request", "extensionRequest", "ExtensionRequest?"),
    ),
    DigestInfo: (
        ("hash_algo", "hashAlgo", "HashAlgo"),
        ("sign_algo", "signAlgo", "SignAlgo?"),
        ("bytes", "bytes", "bytes"),
        ("message_representative", "messageRepresentative", "bool"),
    ),
    EncryptResult: (
        ("bytes", "bytes", "bytes?"),
        ("size", "size", "int?"),
    ),
    DecryptedContent: (
        ("bytes", "bytes", "bytes?"),
        ("size", "size", "int?"),
        ("type", "type", "string"),
    ),
    EncryptedContent: (
        ("bytes", "bytes", "bytes?"),
        ("algorithm", "algorithm", "string?"),
        ("parameters", "parameters", "bytes?"),
        ("data_encryption_key", "dataEncryptionKey", "bytes?"),
    ),
    RecipientKey: (
        ("issuer", "issuer", "string{}?"),
        ("issuer_bytes", "issuerBytes", "bytes?"),
        ("serial_number", "serialNumber", "hex?"),
        ("key_id", "keyId", "hex?"),
        ("cert_id", "certId", "string?"),
    ),
    DecryptedData: (
        ("content", "content", "DecryptedContent"),
        ("encrypted_content", "encryptedContent", "EncryptedContent?"),
        ("recipient_keys", "recipientKeys", "RecipientKey[]?"),
        ("recipient_key_id", "recipientKeyId", "hex?"),
        ("originator_cert_ids", "originatorCertIds", "string[]?"),
        ("originator_cert_id", "originatorCertId", "string?"),
        ("unprotected_attrs", "unprotectedAttrs", "AttributeInfo[]?"),
        ("expected_certs", "expectedCerts", "ExpectedCertInfo[]?"),
    ),
    CertCacheInfo: (
        ("count_trusted_certs", "countTrustedCerts", "int"),
        ("count_certs", "countCerts", "int"),
    ),
    CrlCacheInfo: (
        ("count_crls", "countCrls", "int"),
        ("use_delta_crl", "useDeltaCrl", "bool"),
    ),
    TrustListUpdateInfo: (
        ("url", "url", "string"),
        ("check_time", "checkTime", "time?"),
        ("state", "state", "string?"),
        ("error_code", "errorCode", "int?"),
        ("error", "error", "string?"),
        ("list_id", "listId", "string?"),
    ),
    TrustListCacheInfo: (
        ("count_lists", "countLists", "int?"),
        ("count_refused_lists", "countRefusedLists", "int?"),
        ("count_lists_next_update_passed", "countListsNextUpdatePassed", "int?"),
        ("updates", "updates", "TrustListUpdateInfo[]?"),
    ),
    FailedCmProvider: (
        ("lib", "lib", "string"),
        ("error_code", "errorCode", "int"),
        ("error", "error", "string"),
    ),
    CmProvidersInfo: (
        ("requested", "requested", "int"),
        ("loaded", "loaded", "int"),
        ("failed", "failed", "FailedCmProvider[]"),
    ),
    InitResponse: (
        ("count_cm_providers", "countCmProviders", "int?"),
        ("cm_providers", "cmProviders", "CmProvidersInfo?"),
        ("cert_cache", "certCache", "CertCacheInfo"),
        ("crl_cache", "crlCache", "CrlCacheInfo"),
        ("trust_list_cache", "trustListCache", "TrustListCacheInfo?"),
        ("ocsp", "ocsp", "OcspParams?"),
        ("tsp", "tsp", "TspParams?"),
        ("proxy", "proxy", "ProxyParams?"),
        ("offline", "offline", "bool"),
        ("validation_by_crl", "validationByCrl", "bool"),
        ("time_stamp_order_tolerance", "timeStampOrderTolerance", "int"),
        ("trust_list_ocsp_responders", "trustListOcspResponders", "bool"),
        ("validation_policy", "validationPolicy", "string"),
    ),
    Key: (
        ("id", "id", "string"),
        ("key_id2", "keyId2", "hex?"),
        ("mechanism_id", "mechanismId", "KeyAlgo"),
        ("parameter_id", "parameterId", "KeyParameter"),
        ("label", "label", "string?"),
        ("application", "application", "string?"),
        ("cert_id", "certId", "string?"),
        ("presence", "presence", "KeyPresence?"),
        ("piv_slot", "pivSlot", "string?"),
        ("sign_algo", "signAlgo", "SignAlgo[]?"),
        ("public_key", "publicKey", "bytes?"),
        ("certificate", "certificate", "bytes?"),
    ),
    KeyState: (
        ("presence", "presence", "KeyPresence?"),
        ("button_pressed", "buttonPressed", "bool?"),
        ("ready", "ready", "bool"),
    ),
    ExportedKey: (
        ("bytes", "bytes", "bytes"),
        ("cipher", "cipher", "CipherAlgo?"),
        ("kdf", "kdf", "string?"),
        ("iterations", "iterations", "int?"),
    ),
    KeyStorage: (
        ("id", "id", "string"),
        ("manufacturer", "manufacturer", "string"),
        ("model", "model", "string"),
        ("description", "description", "string"),
        ("serial", "serial", "string"),
        ("label", "label", "string"),
        ("password_count_low", "passwordCountLow", "bool"),
        ("password_final_try", "passwordFinalTry", "bool"),
        ("password_locked", "passwordLocked", "bool"),
        ("password_to_be_changed", "passwordToBeChanged", "bool"),
        ("password_attempts_left", "passwordAttemptsLeft", "int"),
        ("password_min_len", "passwordMinLen", "int"),
        ("password_max_len", "passwordMaxLen", "int"),
        ("module", "module", "string?"),
        ("flags", "flags", "string?"),
        ("max_session_count", "maxSessionCount", "int?"),
        ("session_count", "sessionCount", "int?"),
        ("max_rw_session_count", "maxRwSessionCount", "int?"),
        ("rw_session_count", "rwSessionCount", "int?"),
        ("total_public_memory", "totalPublicMemory", "int?"),
        ("free_public_memory", "freePublicMemory", "int?"),
        ("total_private_memory", "totalPrivateMemory", "int?"),
        ("free_private_memory", "freePrivateMemory", "int?"),
        ("hardware_version", "hardwareVersion", "string?"),
        ("firmware_version", "firmwareVersion", "string?"),
        ("utc_time", "utcTime", "string?"),
    ),
    KeyStorageInfo: (
        ("id", "id", "string"),
        ("description", "description", "string"),
        ("manufacturer", "manufacturer", "string"),
        ("model", "model", "string"),
        ("serial", "serial", "string"),
        ("label", "label", "string"),
        ("module", "module", "string?"),
        ("mechanisms", "mechanisms", "MechanismInfo[]?"),
        ("certs_not_read", "certsNotRead", "int?"),
        ("piv", "piv", "bool"),
    ),
    ModifyCmsResult: (
        ("version", "version", "int"),
        ("digest_algorithms", "digestAlgorithms", "string[]"),
        ("content", "content", "SignContent?"),
        ("signature_infos", "signatureInfos", "SignatureInfoEx[]"),
        ("certificates", "certificates", "bytes[]?"),
        ("crls", "crls", "bytes[]?"),
        ("bytes", "bytes", "bytes?"),
    ),
    SignContent: (
        ("type", "type", "string?"),
        ("bytes", "bytes", "bytes?"),
    ),
    SignatureInfoEx: (
        ("version", "version", "int"),
        ("serial_number", "serialNumber", "hex?"),
        ("issuer_bytes", "issuerBytes", "bytes?"),
        ("issuer", "issuer", "string{}?"),
        ("key_id", "keyId", "hex?"),
        ("sign_algo", "signAlgo", "SignAlgo?"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
        ("content_type", "contentType", "string?"),
        ("message_digest", "messageDigest", "bytes?"),
        ("bytes", "bytes", "bytes?"),
    ),
    ErrorDetails: (
        ("expected_certs", "expectedCerts", "ExpectedCertInfo[]?"),
        ("expected_crls", "expectedCrls", "ExpectedCrlInfo[]?"),
        ("detail", "detail", "string?"),
        ("xml_error", "xmlError", "string?"),
        ("xml_error_offset", "xmlErrorOffset", "int?"),
    ),
    SelfTestAlgorithm: (
        ("name", "name", "string"),
        ("state", "state", "string"),
    ),
    SelfTestResult: (
        ("algorithms", "algorithms", "SelfTestAlgorithm[]"),
        ("passed", "passed", "bool"),
    ),
    SignedDocument: (
        ("id", "id", "string?"),
        ("bytes", "bytes", "bytes"),
        ("content_type", "contentType", "string?"),
        ("message_digest", "messageDigest", "bytes?"),
        ("warnings", "warnings", "string[]?"),
        ("signing_time", "signingTime", "time?"),
        ("content_time_stamp", "contentTimeStamp", "time?"),
        ("signature_time_stamp", "signatureTimeStamp", "time?"),
        ("archive_time_stamp", "archiveTimeStamp", "time?"),
        ("signature_id", "signatureId", "string?"),
    ),
    SignResult: (
        ("digest_algo", "digestAlgo", "HashAlgo"),
        ("signer_cert_id", "signerCertId", "string?"),
        ("signatures", "signatures", "SignedDocument[]"),
    ),
    TrustServiceStatus: (
        ("status", "status", "string"),
        ("from_", "from", "time?"),
        ("to", "to", "time?"),
    ),
    TrustService: (
        ("list_id", "listId", "string"),
        ("type", "type", "string"),
        ("tsp_name", "tspName", "string?"),
        ("tsp_id", "tspId", "string?"),
        ("service_name", "serviceName", "string?"),
        ("for_e_signatures", "forESignatures", "bool"),
        ("for_e_seals", "forESeals", "bool"),
        ("statuses", "statuses", "TrustServiceStatus[]?"),
    ),
    TrustListInfo: (
        ("list_id", "listId", "string"),
        ("type", "type", "string?"),
        ("territory", "territory", "string?"),
        ("scheme_name", "schemeName", "string?"),
        ("scheme_operator_name", "schemeOperatorName", "string?"),
        ("sequence_number", "sequenceNumber", "int"),
        ("list_issue_date_time", "listIssueDateTime", "time?"),
        ("next_update", "nextUpdate", "time?"),
        ("signer_cert_id", "signerCertId", "string?"),
        ("count_providers", "countProviders", "int"),
        ("count_services", "countServices", "int"),
        ("count_certs", "countCerts", "int"),
        ("count_added_certs", "countAddedCerts", "int"),
        ("count_trusted_certs", "countTrustedCerts", "int"),
        ("count_skipped_certs", "countSkippedCerts", "int"),
        ("stored", "stored", "bool"),
        ("warnings", "warnings", "string[]?"),
    ),
    AcceptedTrustList: (
        ("list_id", "listId", "string"),
        ("type", "type", "string?"),
        ("territory", "territory", "string?"),
        ("scheme_name", "schemeName", "string?"),
        ("scheme_operator_name", "schemeOperatorName", "string?"),
        ("sequence_number", "sequenceNumber", "int"),
        ("list_issue_date_time", "listIssueDateTime", "time?"),
        ("next_update", "nextUpdate", "time?"),
        ("next_update_passed", "nextUpdatePassed", "bool"),
        ("signer_cert_id", "signerCertId", "string?"),
        ("count_certs", "countCerts", "int"),
        ("count_trusted_certs", "countTrustedCerts", "int"),
        ("stored", "stored", "bool"),
    ),
    SignaturePolicy: (
        ("sig_policy_id", "sigPolicyId", "string"),
    ),
    TimeStampInfo: (
        ("gen_time", "genTime", "time"),
        ("policy_id", "policyId", "string"),
        ("hash_algo", "hashAlgo", "HashAlgo"),
        ("hashed_message", "hashedMessage", "bytes"),
        ("status_digest", "statusDigest", "VerifyStatus"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("status_certificate", "statusCertificate", "VerifyStatus?"),
        ("signer_cert_id", "signerCertId", "string"),
    ),
    HashInfo: (
        ("hash_algo", "hashAlgo", "HashAlgo?"),
        ("hash_algo_params", "hashAlgoParams", "bytes?"),
        ("hash_value", "hashValue", "bytes?"),
    ),
    CertRefInfo: (
        ("cert_hash", "certHash", "HashInfo?"),
        ("issuer", "issuer", "string{}?"),
        ("serial_number", "serialNumber", "hex?"),
        ("status", "status", "VerifyStatus?"),
    ),
    CrlIdentifier: (
        ("crl_issuer", "crlIssuer", "string{}?"),
        ("crl_issued_time", "crlIssuedTime", "time"),
        ("crl_number", "crlNumber", "hex?"),
    ),
    CrlId: (
        ("crl_hash", "crlHash", "HashInfo?"),
        ("crl_identifier", "crlIdentifier", "CrlIdentifier?"),
    ),
    OcspIdentifier: (
        ("responder_id", "responderId", "hex|string{}"),
        ("produced_at", "producedAt", "time"),
    ),
    OcspId: (
        ("ocsp_identifier", "ocspIdentifier", "OcspIdentifier"),
        ("ocsp_hash", "ocspHash", "HashInfo?"),
    ),
    RevocationRefInfo: (
        ("crl_ids", "crlIds", "CrlId[]?"),
        ("ocsp_ids", "ocspIds", "OcspId[]?"),
        ("other_rev", "otherRev", "AttributeInfo?"),
    ),
    ChainCrlInfo: (
        ("crl_id", "crlId", "string"),
        ("cn", "CN", "string"),
        ("issuer_cert_id", "issuerCertId", "string?"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("status", "status", "CertStatus"),
        ("revocation_reason", "revocationReason", "string?"),
        ("this_update", "thisUpdate", "time"),
        ("next_update", "nextUpdate", "time"),
        ("revocation_time", "revocationTime", "time?"),
        ("crl_number", "crlNumber", "hex?"),
        ("delta_crl_indicator", "deltaCrlIndicator", "hex?"),
    ),
    ChainOcspInfo: (
        ("source", "source", "string"),
        ("response_status", "responseStatus", "string"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("signer_cert_id", "signerCertId", "string?"),
        ("responder_by_trust_list", "responderByTrustList", "bool"),
        ("responder_not_authorized", "responderNotAuthorized", "bool"),
        ("status", "status", "CertStatus"),
        ("revocation_reason", "revocationReason", "string?"),
        ("produced_at", "producedAt", "time"),
        ("this_update", "thisUpdate", "time"),
        ("next_update", "nextUpdate", "time?"),
        ("revocation_time", "revocationTime", "time?"),
    ),
    CertChainInfo: (
        ("subject_cert_id", "subjectCertId", "string"),
        ("cn", "CN", "string"),
        ("entity", "entity", "string"),
        ("source", "source", "string"),
        ("validity", "validity", "Validity"),
        ("expired", "expired", "bool"),
        ("self_signed", "selfSigned", "bool"),
        ("trusted", "trusted", "bool"),
        ("issuer_cert_id", "issuerCertId", "string"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("status_validation", "statusValidation", "string"),
        ("validate_by_crl", "validateByCRL", "ChainCrlInfo?"),
        ("validate_by_ocsp", "validateByOCSP", "ChainOcspInfo?"),
    ),
    ExpectedCertInfo: (
        ("entity", "entity", "string"),
        ("issuer", "issuer", "string{}?"),
        ("serial_number", "serialNumber", "hex?"),
        ("issuer_bytes", "issuerBytes", "bytes?"),
        ("key_id", "keyId", "hex?"),
        ("responder_id", "responderId", "hex|string{}?"),
    ),
    CrlFullInfo: (
        ("crl_number", "crlNumber", "hex"),
        ("this_update", "thisUpdate", "time"),
        ("next_update", "nextUpdate", "time"),
    ),
    ExpectedCrlInfo: (
        ("authority_key_id", "authorityKeyId", "hex"),
        ("issuer", "issuer", "string{}?"),
        ("url", "url", "string?"),
        ("full", "full", "CrlFullInfo?"),
    ),
    SignatureData: (
        ("signer_cert_id", "signerCertId", "string"),
        ("signature_format", "signatureFormat", "SignatureFormat"),
        ("status", "status", "SignatureStatus"),
        ("valid_signatures", "validSignatures", "bool"),
        ("valid_digests", "validDigests", "bool"),
        ("best_signature_time", "bestSignatureTime", "time"),
        ("sign_algo", "signAlgo", "SignAlgo"),
        ("digest_algo", "digestAlgo", "HashAlgo"),
        ("status_signature", "statusSignature", "VerifyStatus"),
        ("status_message_digest", "statusMessageDigest", "VerifyStatus"),
        ("signing_time", "signingTime", "time?"),
        ("signature_policy", "signaturePolicy", "SignaturePolicy?"),
        ("status_ess_cert", "statusEssCert", "VerifyStatus"),
        ("content_ts", "contentTS", "TimeStampInfo?"),
        ("content_time_stamps", "contentTimeStamps", "TimeStampInfo[]?"),
        ("signature_ts", "signatureTS", "TimeStampInfo?"),
        ("signature_time_stamps", "signatureTimeStamps", "TimeStampInfo[]?"),
        ("archive_ts", "archiveTS", "TimeStampInfo?"),
        ("archive_time_stamps", "archiveTimeStamps", "TimeStampInfo[]?"),
        ("status_certificate_refs", "statusCertificateRefs", "VerifyStatus?"),
        ("certificate_refs", "certificateRefs", "CertRefInfo[]?"),
        ("cert_values", "certValues", "string[]?"),
        ("revocation_refs", "revocationRefs", "RevocationRefInfo[]?"),
        ("signed_attributes", "signedAttributes", "AttributeInfo[]?"),
        ("unsigned_attributes", "unsignedAttributes", "AttributeInfo[]?"),
        ("references", "references", "XadesReference[]?"),
        ("certificate_chain", "certificateChain", "CertChainInfo[]?"),
        ("expected_certs", "expectedCerts", "ExpectedCertInfo[]?"),
        ("expected_crls", "expectedCrls", "ExpectedCrlInfo[]?"),
        ("warnings", "warnings", "string[]?"),
        ("report_error", "reportError", "string?"),
    ),
    XadesReference: (
        ("uri", "uri", "string?"),
        ("scope", "scope", "string"),
        ("element", "element", "string?"),
        ("type", "type", "string?"),
        ("mime_type", "mimeType", "string?"),
        ("description", "description", "string?"),
        ("digest_algo", "digestAlgo", "HashAlgo"),
        ("digest_value", "digestValue", "bytes?"),
        ("status", "status", "VerifyStatus"),
        ("in_manifest", "inManifest", "bool?"),
        ("bytes", "bytes", "bytes?"),
        ("same_data_as", "sameDataAs", "int?"),
    ),
    ContentInfo: (
        ("type", "type", "string"),
        ("bytes", "bytes", "bytes?"),
    ),
    ValidationResult: (
        ("content", "content", "ContentInfo?"),
        ("cert_ids", "certIds", "string[]?"),
        ("signature_infos", "signatureInfos", "SignatureData[]?"),
        ("signature_validation_reports", "signatureValidationReports", "SignatureValidationReport[]?"),
        ("signature_validation_objects", "signatureValidationObjects", "ValidationObject[]?"),
        ("status_signature", "statusSignature", "VerifyStatus?"),
    ),
    DigestAlgAndValue: (
        ("digest_method", "digestMethod", "string"),
        ("digest_value", "digestValue", "bytes?"),
    ),
    SignatureIdentifier: (
        ("digest_alg_and_value", "digestAlgAndValue", "DigestAlgAndValue?"),
        ("signature_value", "signatureValue", "bytes?"),
        ("hash_only", "hashOnly", "bool"),
        ("doc_hash_only", "docHashOnly", "bool"),
    ),
    CertificateChainRefs: (
        ("signing_certificate", "signingCertificate", "string"),
        ("intermediate_certificates", "intermediateCertificates", "string[]?"),
        ("trust_anchor", "trustAnchor", "string?"),
    ),
    RevocationStatusInformation: (
        ("validation_object_id", "validationObjectId", "string"),
        ("revocation_time", "revocationTime", "time"),
        ("revocation_reason", "revocationReason", "string?"),
    ),
    CryptoInformation: (
        ("validation_object_id", "validationObjectId", "string?"),
        ("algorithm", "algorithm", "string"),
        ("key_size", "keySize", "int?"),
        ("secure_algorithm", "secureAlgorithm", "bool"),
        ("not_after", "notAfter", "time"),
    ),
    TypedData: (
        ("type", "type", "string"),
        ("value", "value", "string"),
    ),
    AdditionalValidationReportData: (
        ("report_data", "reportData", "TypedData[]?"),
    ),
    ValidationReportData: (
        ("trust_anchor", "trustAnchor", "string?"),
        ("certificate_chain", "certificateChain", "CertificateChainRefs?"),
        ("related_validation_object", "relatedValidationObject", "string?"),
        ("revocation_status_information", "revocationStatusInformation", "RevocationStatusInformation?"),
        ("crypto_information", "cryptoInformation", "CryptoInformation?"),
        ("additional_validation_report_data", "additionalValidationReportData", "AdditionalValidationReportData?"),
    ),
    ValidationStatus: (
        ("main_indication", "mainIndication", "string"),
        ("sub_indications", "subIndications", "string[]?"),
        ("associated_validation_report_data", "associatedValidationReportData", "ValidationReportData[]?"),
    ),
    SignatureValidationProcess: (
        ("signature_validation_process_id", "signatureValidationProcessId", "string"),
    ),
    ProofOfExistence: (
        ("poe_time", "poeTime", "time"),
        ("type_of_proof", "typeOfProof", "string?"),
        ("poe_object", "poeObject", "string?"),
    ),
    ValidationTimeInfo: (
        ("validation_time", "validationTime", "time"),
        ("best_signature_time", "bestSignatureTime", "ProofOfExistence?"),
    ),
    SignersDocument: (
        ("digest_alg_and_value", "digestAlgAndValue", "DigestAlgAndValue?"),
    ),
    SignerInformation: (
        ("signer_certificate", "signerCertificate", "string"),
        ("signer", "signer", "string?"),
        ("pseudonym", "pseudonym", "bool?"),
    ),
    SignatureQuality: (
        ("signature_quality_information", "signatureQualityInformation", "string[]?"),
        ("basis", "basis", "string?"),
        ("confirmed_by_trusted_list", "confirmedByTrustedList", "bool?"),
        ("not_confirmed_reason", "notConfirmedReason", "string?"),
        ("not_confirmed_time", "notConfirmedTime", "time?"),
        ("warnings", "warnings", "string[]?"),
        ("trust_service", "trustService", "TrustService?"),
        ("qualifiers", "qualifiers", "string[]?"),
        ("qc_statements", "qcStatements", "string[]?"),
    ),
    SignatureValidationPolicy: (
        ("policy_name", "policyName", "string"),
        ("based_on", "basedOn", "string?"),
    ),
    ConstraintStatus: (
        ("status", "status", "string"),
    ),
    ValidationConstraint: (
        ("validation_constraint_identifier", "validationConstraintIdentifier", "string"),
        ("validation_constraint_parameter", "validationConstraintParameter", "TypedData?"),
        ("constraint_status", "constraintStatus", "ConstraintStatus?"),
        ("level", "level", "string?"),
        ("validation_status", "validationStatus", "ValidationStatus?"),
    ),
    ValidationConstraintsEvaluationReport: (
        ("signature_validation_policy", "signatureValidationPolicy", "SignatureValidationPolicy?"),
        ("validation_constraints", "validationConstraints", "ValidationConstraint[]?"),
    ),
    PastValidationItem: (
        ("id", "id", "string?"),
        ("status", "status", "string"),
        ("reason", "reason", "string?"),
        ("control_time_reason", "controlTimeReason", "string?"),
        ("control_time", "controlTime", "time?"),
        ("poe", "poe", "ProofOfExistence?"),
    ),
    PastValidation: (
        ("signature", "signature", "PastValidationItem"),
        ("time_stamps", "timeStamps", "PastValidationItem[]?"),
    ),
    SignatureValidationReport: (
        ("signer_info_index", "signerInfoIndex", "int"),
        ("report_error", "reportError", "string?"),
        ("signature_identifier", "signatureIdentifier", "SignatureIdentifier?"),
        ("signature_validation_status", "signatureValidationStatus", "ValidationStatus"),
        ("signature_validation_process", "signatureValidationProcess", "SignatureValidationProcess?"),
        ("validation_time_info", "validationTimeInfo", "ValidationTimeInfo?"),
        ("past_validation", "pastValidation", "PastValidation?"),
        ("signers_document", "signersDocument", "SignersDocument?"),
        ("signer_information", "signerInformation", "SignerInformation?"),
        ("signature_quality", "signatureQuality", "SignatureQuality?"),
        ("validation_constraints_evaluation_report", "validationConstraintsEvaluationReport", "ValidationConstraintsEvaluationReport?"),
        ("signature_format", "signatureFormat", "SignatureFormat"),
        ("sign_algo", "signAlgo", "SignAlgo"),
        ("signing_time", "signingTime", "time?"),
        ("time_stamps", "timeStamps", "string[]?"),
        ("certificates", "certificates", "CertChainInfo[]?"),
        ("expected_certs", "expectedCerts", "ExpectedCertInfo[]?"),
        ("expected_crls", "expectedCrls", "ExpectedCrlInfo[]?"),
        ("references", "references", "XadesReference[]?"),
        ("warnings", "warnings", "string[]?"),
        ("signed_attributes", "signedAttributes", "AttributeInfo[]?"),
        ("unsigned_attributes", "unsignedAttributes", "AttributeInfo[]?"),
    ),
    ValidationObject: (
        ("id", "id", "string"),
        ("object_type", "objectType", "string"),
        ("cn", "CN", "string?"),
        ("validity", "validity", "Validity?"),
        ("self_signed", "selfSigned", "bool?"),
        ("trusted", "trusted", "bool?"),
        ("issuer_cert_id", "issuerCertId", "string?"),
        ("revocation_not_checked", "revocationNotChecked", "string?"),
        ("time_stamp_type", "timeStampType", "string?"),
        ("time_stamp_qualification", "timeStampQualification", "string?"),
        ("poe_provisioning", "poeProvisioning", "ProofOfExistence?"),
        ("validation_report", "validationReport", "ValidationObjectReport?"),
        ("gen_time", "genTime", "time?"),
        ("policy_id", "policyId", "string?"),
        ("hash_algo", "hashAlgo", "HashAlgo?"),
        ("hashed_message", "hashedMessage", "bytes?"),
        ("status_digest", "statusDigest", "VerifyStatus?"),
        ("status_signature", "statusSignature", "VerifyStatus?"),
        ("status_certificate", "statusCertificate", "VerifyStatus?"),
        ("signer_cert_id", "signerCertId", "string?"),
    ),
    ValidationObjectReport: (
        ("signature_validation_status", "signatureValidationStatus", "ValidationStatus?"),
    ),
    VersionInfo: (
        ("name", "name", "string"),
        ("version", "version", "string"),
        ("uapkic_version", "uapkicVersion", "string"),
        ("uapkif_version", "uapkifVersion", "string"),
    ),
    Validity: (
        ("not_before", "notBefore", "time"),
        ("not_after", "notAfter", "time"),
    ),
    SubjectPublicKeyInfo: (
        ("bytes", "bytes", "bytes"),
        ("algorithm", "algorithm", "string"),
        ("parameters", "parameters", "bytes?"),
        ("public_key", "publicKey", "bytes"),
    ),
    SignatureInfo: (
        ("algorithm", "algorithm", "string"),
        ("parameters", "parameters", "bytes?"),
        ("signature", "signature", "bytes"),
    ),
    AugmentResult: (
        ("bytes", "bytes", "bytes?"),
        ("signature_infos", "signatureInfos", "SignatureData[]?"),
        ("signature_time_stamp", "signatureTimeStamp", "time?"),
        ("archive_time_stamp", "archiveTimeStamp", "time?"),
        ("warnings", "warnings", "string[]?"),
        ("error_code", "errorCode", "int?"),
    ),
    OcspParams: (
        ("nonce_len", "nonceLen", "int?"),
        ("cache_time", "cacheTime", "int?"),
        ("max_freshness", "maxFreshness", "int?"),
        ("responder_crl_embed_max_size", "responderCrlEmbedMaxSize", "int?"),
    ),
    TspParams: (
        ("url", "url", "string[]?"),
        ("cert_req", "certReq", "bool?"),
        ("forced", "forced", "bool?"),
        ("nonce_len", "nonceLen", "int?"),
        ("policy_id", "policyId", "string?"),
    ),
    ProxyParams: (
        ("url", "url", "string?"),
        ("credentials", "credentials", "string?"),
    ),
    CertCacheParams: (
        ("path", "path", "string?"),
        ("trusted_certs", "trustedCerts", "bytes[]?"),
    ),
    CrlCacheParams: (
        ("path", "path", "string?"),
        ("use_delta_crl", "useDeltaCrl", "bool?"),
    ),
    TrustListCacheParams: (
        ("path", "path", "string?"),
        ("trust_list_signer_certs", "trustListSignerCerts", "bytes[]?"),
        ("trust_list_urls", "trustListUrls", "string[]?"),
    ),
    PfxParams: (
        ("bag_cipher", "bagCipher", "CipherAlgo"),
        ("bag_kdf", "bagKdf", "string"),
        ("mac_algo", "macAlgo", "HashAlgo"),
        ("iterations", "iterations", "int"),
    ),
    Pkcs11Module: (
        ("name", "name", "string"),
        ("eku_device", "ekuDevice", "bool?"),
        ("pka", "pka", "bool?"),
    ),
    CmProviderConfig: (
        ("create_pfx", "createPfx", "PfxParams?"),
        ("modules", "modules", "Pkcs11Module[]?"),
        ("subject_key_id", "subjectKeyId", "bool?"),
    ),
    CmProviderParams: (
        ("lib", "lib", "string"),
        ("config", "config", "CmProviderConfig?"),
    ),
    CmProvidersParams: (
        ("dir", "dir", "string?"),
        ("allowed_providers", "allowedProviders", "CmProviderParams[]?"),
    ),
    OpenParams: (
        ("create_pfx", "createPfx", "PfxParams?"),
        ("bytes", "bytes", "bytes?"),
        ("device_type", "deviceType", "string?"),
    ),
    KeyFlags: (
        ("key_agreement", "keyAgreement", "bool?"),
    ),
    CsrPublicKey: (
        ("bytes", "bytes", "bytes?"),
        ("algorithm", "algorithm", "string?"),
        ("parameters", "parameters", "bytes?"),
        ("public_key", "publicKey", "bytes?"),
    ),
    TwoPassTbs: (
        ("bytes", "bytes", "bytes"),
        ("digest_bytes", "digestBytes", "bytes?"),
        ("content_type", "contentType", "string?"),
        ("signing_time", "signingTime", "time?"),
    ),
    XadesTbs: (
        ("bytes", "bytes", "bytes"),
        ("signature_id", "signatureId", "string"),
        ("signed_info", "signedInfo", "bytes"),
        ("digest_bytes", "digestBytes", "bytes"),
        ("digest_algo", "digestAlgo", "HashAlgo"),
        ("signing_time", "signingTime", "time"),
        ("content_time_stamp", "contentTimeStamp", "time?"),
    ),
    XadesData: (
        ("bytes", "bytes", "bytes?"),
        ("file", "file", "string?"),
        ("ptr", "ptr", "address?"),
        ("size", "size", "int?"),
        ("uri", "uri", "string?"),
        ("mime_type", "mimeType", "string?"),
        ("is_digest", "isDigest", "bool?"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
    ),
    SignaturePolicyParams: (
        ("sig_policy_id", "sigPolicyId", "string"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
        ("digest_value", "digestValue", "bytes?"),
    ),
    SignParams: (
        ("signature_format", "signatureFormat", "SignatureFormat"),
        ("sign_algo", "signAlgo", "SignAlgo?"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
        ("detached_data", "detachedData", "bool?"),
        ("include_cert", "includeCert", "bool?"),
        ("include_time", "includeTime", "bool?"),
        ("include_content_ts", "includeContentTS", "bool?"),
        ("signature_policy", "signaturePolicy", "SignaturePolicyParams?"),
        ("packaging", "packaging", "XadesPackaging?"),
        ("enveloped_signature_transform", "envelopedSignatureTransform", "bool?"),
    ),
    DataToSign: (
        ("id", "id", "string?"),
        ("bytes", "bytes", "bytes?"),
        ("file", "file", "string?"),
        ("ptr", "ptr", "address?"),
        ("size", "size", "int?"),
        ("type", "type", "string?"),
        ("is_digest", "isDigest", "bool?"),
        ("signed_attributes", "signedAttributes", "AttributeInfo[]?"),
        ("unsigned_attributes", "unsignedAttributes", "AttributeInfo[]?"),
        ("uri", "uri", "string?"),
        ("mime_type", "mimeType", "string?"),
        ("references", "references", "XadesData[]?"),
    ),
    SignOptions: (
        ("ignore_cert_status", "ignoreCertStatus", "bool?"),
        ("check_trusted_root", "checkTrustedRoot", "bool?"),
        ("revocation_freshness", "revocationFreshness", "int?"),
    ),
    ModifyCmsAdd: (
        ("bytes", "bytes", "bytes?"),
        ("is_signer_info", "isSignerInfo", "bool?"),
        ("sign_index", "signIndex", "int?"),
        ("content", "content", "bytes?"),
        ("certificates", "certificates", "bytes[]?"),
        ("crls", "crls", "bytes[]?"),
    ),
    ModifyCmsRemove: (
        ("content", "content", "bool?"),
        ("sign_index", "signIndex", "int?"),
        ("certificates", "certificates", "bool?"),
        ("crls", "crls", "bool?"),
    ),
    ModifyCmsOptions: (
        ("return_content", "returnContent", "bool?"),
        ("return_certs", "returnCerts", "bool?"),
        ("return_crls", "returnCrls", "bool?"),
        ("return_encoded_signer_info", "returnEncodedSignerInfo", "bool?"),
    ),
    SignedData: (
        ("bytes", "bytes", "bytes"),
        ("content", "content", "bytes?"),
        ("file", "file", "string?"),
        ("ptr", "ptr", "address?"),
        ("size", "size", "int?"),
        ("is_digest", "isDigest", "bool?"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
        ("references", "references", "XadesData[]?"),
    ),
    RawSignParams: (
        ("signature_format", "signatureFormat", "SignatureFormat?"),
        ("sign_algo", "signAlgo", "SignAlgo"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
    ),
    SignerPublicKey: (
        ("certificate", "certificate", "bytes?"),
        ("cert_id", "certId", "string?"),
        ("spki", "spki", "bytes?"),
    ),
    VerifyOptions: (
        ("validation_type", "validationType", "ValidationType?"),
        ("validation_policy", "validationPolicy", "ValidationPolicy?"),
        ("verify_signer_info_index", "verifySignerInfoIndex", "int?"),
        ("proof_of_existence_time", "proofOfExistenceTime", "time?"),
        ("only_crl", "onlyCrl", "bool?"),
        ("check_critical_extensions", "checkCriticalExtensions", "bool?"),
        ("ca_removes_expired_certs", "caRemovesExpiredCerts", "bool?"),
    ),
    ValidationPolicy: (
        ("based_on", "basedOn", "ValidationPolicyName?"),
        ("revocation_freshness", "revocationFreshness", "int?"),
        ("tsa_extended_key_usage", "tsaExtendedKeyUsage", "string?"),
        ("tsa_trust", "tsaTrust", "string?"),
        ("past_validation", "pastValidation", "string?"),
        ("certificate_path_model", "certificatePathModel", "string?"),
        ("time_stamp_delay", "timeStampDelay", "int?"),
        ("cryptographic_constraints", "cryptographicConstraints", "string?"),
        ("cryptographic_algorithms", "cryptographicAlgorithms", "CryptoAlgorithm[]?"),
        ("signer_key_usage", "signerKeyUsage", "string?"),
        ("ca_removes_expired_certs", "caRemovesExpiredCerts", "bool?"),
        ("check_critical_extensions", "checkCriticalExtensions", "bool?"),
    ),
    CryptoAlgorithm: (
        ("algorithm", "algorithm", "string"),
        ("key_size_below", "keySizeBelow", "int?"),
        ("reliable_until", "reliableUntil", "string"),
    ),
    AugmentOptions: (
        ("revocation_freshness", "revocationFreshness", "int?"),
        ("only_crl", "onlyCrl", "bool?"),
        ("check_critical_extensions", "checkCriticalExtensions", "bool?"),
        ("ca_removes_expired_certs", "caRemovesExpiredCerts", "bool?"),
    ),
    ContentToEncrypt: (
        ("bytes", "bytes", "bytes?"),
        ("file", "file", "string?"),
        ("ptr", "ptr", "address?"),
        ("size", "size", "int?"),
        ("type", "type", "string?"),
        ("encryption_algo", "encryptionAlgo", "CipherAlgo?"),
        ("encryption_algo_params", "encryptionAlgoParams", "bytes?"),
        ("data_encryption_key", "dataEncryptionKey", "bytes?"),
    ),
    EncryptRecipient: (
        ("cert_id", "certId", "string"),
        ("kdf_algo", "kdfAlgo", "string?"),
        ("key_wrap_algo", "keyWrapAlgo", "string?"),
        ("key_encryption_algo", "keyEncryptionAlgo", "string?"),
        ("digest_algo", "digestAlgo", "HashAlgo?"),
    ),
    DataOutput: (
        ("file", "file", "string?"),
        ("ptr", "ptr", "address?"),
        ("size", "size", "int?"),
    ),
    DecryptOptions: (
        ("no_decrypt", "noDecrypt", "bool?"),
        ("return_encrypted_content", "returnEncryptedContent", "bool?"),
        ("return_encryption_key", "returnEncryptionKey", "bool?"),
    ),
    Asn1Item: (
        ("id", "id", "string?"),
        ("tag", "tag", "string"),
        ("value", "value", "any?"),
        ("integer", "integer", "int?"),
    ),
    Asn1Data: (
        ("id", "id", "string?"),
        ("bytes", "bytes", "bytes"),
    ),
    Asn1DecodedItem: (
        ("id", "id", "string?"),
        ("tag", "tag", "any?"),
        ("value", "value", "any?"),
        ("integer", "integer", "int?"),
        ("bytes", "bytes", "bytes?"),
        ("error", "error", "bool?"),
    ),
    Asn1EncodedItem: (
        ("id", "id", "string?"),
        ("bytes", "bytes", "bytes?"),
        ("error", "error", "bool?"),
    ),
}

TYPES: dict[str, type] = {t.__name__: t for t in FIELDS}
ENUMS: dict[str, type[enum.StrEnum]] = {
    "KeyAlgo": KeyAlgo,
    "KeyParameter": KeyParameter,
    "SignAlgo": SignAlgo,
    "HashAlgo": HashAlgo,
    "CipherAlgo": CipherAlgo,
    "SignatureFormat": SignatureFormat,
    "XadesPackaging": XadesPackaging,
    "StorageMode": StorageMode,
    "ValidationType": ValidationType,
    "CertValidationType": CertValidationType,
    "ValidationPolicyName": ValidationPolicyName,
    "SignatureStatus": SignatureStatus,
    "VerifyStatus": VerifyStatus,
    "CertStatus": CertStatus,
    "KeyPresence": KeyPresence,
}

__all__ = [
    "KeyAlgo",
    "KeyParameter",
    "SignAlgo",
    "HashAlgo",
    "CipherAlgo",
    "SignatureFormat",
    "XadesPackaging",
    "StorageMode",
    "ValidationType",
    "CertValidationType",
    "ValidationPolicyName",
    "SignatureStatus",
    "VerifyStatus",
    "CertStatus",
    "KeyPresence",
    "Certificate",
    "CertStatusInfo",
    "CertificateShortInfo",
    "CertsList",
    "AddedCert",
    "SearchCertsResult",
    "CrlShortInfo",
    "ValidateByCrlInfo",
    "ValidateByOcspInfo",
    "CertValidation",
    "QcStatements",
    "OtherName",
    "GeneralNames",
    "PolicyQualifier",
    "CertificatePolicy",
    "Attribute",
    "AttributeInfo",
    "CaInfoAccessDescriptor",
    "DecodedExtensionValue",
    "DecodedExtension",
    "Extension",
    "KeyUsage",
    "CmProviderModule",
    "CmProvider",
    "RevokedCertInfo",
    "CrlInfo",
    "AddedCrl",
    "CrlsList",
    "MechanismInfo",
    "ExtensionRequest",
    "VerifyCsrInfo",
    "DigestInfo",
    "EncryptResult",
    "DecryptedContent",
    "EncryptedContent",
    "RecipientKey",
    "DecryptedData",
    "CertCacheInfo",
    "CrlCacheInfo",
    "TrustListUpdateInfo",
    "TrustListCacheInfo",
    "FailedCmProvider",
    "CmProvidersInfo",
    "InitResponse",
    "Key",
    "KeyState",
    "ExportedKey",
    "KeyStorage",
    "KeyStorageInfo",
    "ModifyCmsResult",
    "SignContent",
    "SignatureInfoEx",
    "ErrorDetails",
    "SelfTestAlgorithm",
    "SelfTestResult",
    "SignedDocument",
    "SignResult",
    "TrustServiceStatus",
    "TrustService",
    "TrustListInfo",
    "AcceptedTrustList",
    "SignaturePolicy",
    "TimeStampInfo",
    "HashInfo",
    "CertRefInfo",
    "CrlIdentifier",
    "CrlId",
    "OcspIdentifier",
    "OcspId",
    "RevocationRefInfo",
    "ChainCrlInfo",
    "ChainOcspInfo",
    "CertChainInfo",
    "ExpectedCertInfo",
    "CrlFullInfo",
    "ExpectedCrlInfo",
    "SignatureData",
    "XadesReference",
    "ContentInfo",
    "ValidationResult",
    "DigestAlgAndValue",
    "SignatureIdentifier",
    "CertificateChainRefs",
    "RevocationStatusInformation",
    "CryptoInformation",
    "TypedData",
    "AdditionalValidationReportData",
    "ValidationReportData",
    "ValidationStatus",
    "SignatureValidationProcess",
    "ProofOfExistence",
    "ValidationTimeInfo",
    "SignersDocument",
    "SignerInformation",
    "SignatureQuality",
    "SignatureValidationPolicy",
    "ConstraintStatus",
    "ValidationConstraint",
    "ValidationConstraintsEvaluationReport",
    "PastValidationItem",
    "PastValidation",
    "SignatureValidationReport",
    "ValidationObject",
    "ValidationObjectReport",
    "VersionInfo",
    "Validity",
    "SubjectPublicKeyInfo",
    "SignatureInfo",
    "AugmentResult",
    "OcspParams",
    "TspParams",
    "ProxyParams",
    "CertCacheParams",
    "CrlCacheParams",
    "TrustListCacheParams",
    "PfxParams",
    "Pkcs11Module",
    "CmProviderConfig",
    "CmProviderParams",
    "CmProvidersParams",
    "OpenParams",
    "KeyFlags",
    "CsrPublicKey",
    "TwoPassTbs",
    "XadesTbs",
    "XadesData",
    "SignaturePolicyParams",
    "SignParams",
    "DataToSign",
    "SignOptions",
    "ModifyCmsAdd",
    "ModifyCmsRemove",
    "ModifyCmsOptions",
    "SignedData",
    "RawSignParams",
    "SignerPublicKey",
    "VerifyOptions",
    "ValidationPolicy",
    "CryptoAlgorithm",
    "AugmentOptions",
    "ContentToEncrypt",
    "EncryptRecipient",
    "DataOutput",
    "DecryptOptions",
    "Asn1Item",
    "Asn1Data",
    "Asn1DecodedItem",
    "Asn1EncodedItem",
]
