"""What the extensions and the public key of a certificate say"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field

from ._names import CURVES
from .types import Certificate, DecodedExtensionValue, KeyAlgo, KeyParameter, KeyUsage, SignAlgo, SubjectPublicKeyInfo

# DSTU 4145 by its four branches - one for each hash; the basis and the byte order below them are not told apart
_DSTU4145 = tuple("1.2.804.2.1.1.1.1.3." + branch for branch in ("1", "6.1", "6.2", "6.3"))
_DSTU4145_SIGN = {
    "1.2.804.2.1.1.1.1.3.6.1": SignAlgo.DSTU4145_KUPYNA256,
    "1.2.804.2.1.1.1.1.3.6.2": SignAlgo.DSTU4145_KUPYNA384,
    "1.2.804.2.1.1.1.1.3.6.3": SignAlgo.DSTU4145_KUPYNA512,
}
_USER_CODES = {
    "1": "drfo", "2": "edrpou", "3": "nbu", "4": "spfm", "5": "organization_code", "6": "unit_code", "7": "user_code", "11": "eddr",
}
_USER_CODE = "1.2.804.2.1.1.1.11.1.4."


def key_algo(oid: str, parameter: KeyParameter | str | None = None) -> KeyAlgo | str:
    """The key algorithm by the identifier from a certificate or a storage (mechanism_id, parameter_id)"""
    if parameter == KeyParameter.SM2:  # the identifier of the algorithm is that of ECDSA, only the curve tells them apart
        return KeyAlgo.SM2
    if any(oid == branch or oid.startswith(branch + ".") for branch in _DSTU4145):
        return KeyAlgo.DSTU4145
    try:
        return KeyAlgo(oid)
    except ValueError:
        return oid


def sign_algo(oid: str) -> SignAlgo | str:
    """The signature algorithm by the identifier from a certificate"""
    for branch, algo in _DSTU4145_SIGN.items():
        if oid == branch or oid.startswith(branch + "."):
            return algo
    try:
        return SignAlgo(oid)
    except ValueError:
        return oid


def signs_message(algo: SignAlgo | str) -> bool:
    """The algorithm signs the message itself, not its hash: EdDSA, ML-DSA, SLH-DSA, DSTU 9212"""
    return SignAlgo(algo).name.startswith(("ED", "ML_DSA", "SLH_DSA", "DSTU9212"))


def is_kem(algo: KeyAlgo | str) -> bool:
    """A key of this algorithm encapsulates secrets, it does not sign: ML-KEM, DSTU 8961"""
    return KeyAlgo(algo).name.startswith(("ML_KEM", "DSTU8961"))


@dataclass(kw_only=True, slots=True)
class PublicKeyDetails:
    """The algorithm, the curve and the length of a public key"""

    algo: KeyAlgo | str
    #: The curve or the length of an RSA key; None - it is not known or the algorithm has none
    parameter: KeyParameter | None
    #: Length of the key in bits; 0 - it is not known
    bits: int


def public_key_details(key: SubjectPublicKeyInfo) -> PublicKeyDetails:
    algo = key_algo(key.algorithm)
    parameter = _curve(key.parameters) if algo in (KeyAlgo.DSTU4145, KeyAlgo.ECDSA) and key.parameters else None
    algo = key_algo(key.algorithm, parameter)
    size = len(key.public_key)
    if algo in (KeyAlgo.ECDSA, KeyAlgo.SM2):
        bits = max(size - 1, 0) * (4 if key.public_key[:1] == b"\x04" else 8)
    elif algo == KeyAlgo.RSA:
        bits = _rsa_bits(key.public_key)
        parameter = {p.value: p for p in KeyParameter}.get(str(bits))
    else:
        bits = size * 8 if isinstance(algo, KeyAlgo) else 0
    return PublicKeyDetails(algo=algo, parameter=parameter, bits=bits)


def _der(data: bytes, tag: int) -> bytes | None:
    """The value of the first element, if it has this tag"""
    if len(data) < 2 or data[0] != tag:
        return None
    start, size = 2, data[1]
    if size >= 0x80:
        start += size & 0x7F
        size = int.from_bytes(data[2:start], "big")
    return data[start : start + size] if start + size <= len(data) else None


def _curve(parameters: bytes) -> KeyParameter | None:
    """By the DER of the curve: the identifier or, for DSTU 4145, the explicit parameters, the first element of a sequence"""
    inner = _der(parameters, 0x30)
    if inner is not None:
        first = _der(inner, inner[0]) if inner else None
        if first is None:
            return None
        parameters = inner[: inner.index(first, 2) + len(first)] if first else inner[:2]
    name = CURVES.get(hashlib.sha256(parameters).hexdigest())
    return KeyParameter[name] if name else None


def _rsa_bits(key: bytes) -> int:
    modulus = _der(_der(key, 0x30) or b"", 0x02)
    return len(modulus.lstrip(b"\0")) * 8 if modulus else 0


@dataclass(kw_only=True, slots=True)
class CertificateDetails:
    """What the extensions of a certificate say, in one place"""

    key: PublicKeyDetails
    signature_algo: SignAlgo | str
    key_usage: KeyUsage | None = None
    subject_key_identifier: str = ""
    authority_key_identifier: str = ""
    path_len_constraint: int | None = None
    #: Key purposes other than time-stamping, OCSP and CMP
    other_key_purposes: list[str] = field(default_factory=list)
    #: The certificate is stated to be qualified
    is_qualified: bool = False
    #: The policy of the certificates issued in Ukraine as qualified before the statements were used
    is_old_qualified: bool = False
    #: The key is stated to be in a qualified signature creation device
    is_qscd: bool = False
    #: The address of the terms of use of the qualified certificate
    pds_url: str | None = None
    other_qc_statements: list[str] = field(default_factory=list)
    certificate_policies: list[str] = field(default_factory=list)
    dns_name: str | None = None
    email: str | None = None
    crl_urls: list[str] = field(default_factory=list)
    delta_crl_urls: list[str] = field(default_factory=list)
    ocsp_urls: list[str] = field(default_factory=list)
    ca_issuers_urls: list[str] = field(default_factory=list)
    tsp_urls: list[str] = field(default_factory=list)
    #: RNOKPP (DRFO) of the person
    drfo: str | None = None
    #: EDRPOU of the organization
    edrpou: str | None = None
    #: The number of the record in the Unified State Demographic Register
    eddr: str | None = None
    #: The code of the bank
    nbu: str | None = None
    #: The code of a subject of primary financial monitoring
    spfm: str | None = None
    organization_code: str | None = None
    unit_code: str | None = None
    user_code: str | None = None


def certificate_details(certificate: Certificate) -> CertificateDetails:
    """The details of a certificate from CERT_INFO"""
    details = CertificateDetails(key=public_key_details(certificate.subject_public_key_info), signature_algo=sign_algo(certificate.signature_info.algorithm))
    for extension in certificate.extensions:
        value = extension.decoded.value if extension.decoded else None
        if value is not None:
            _add(details, extension.extn_id, value)

    number, organization = certificate.subject.get("SERIALNUMBER", ""), certificate.subject.get("OI", "")
    if details.drfo is None and number.startswith("TINUA-"):
        details.drfo = number.removeprefix("TINUA-")
    if details.edrpou is None and organization.startswith("NTRUA-"):
        details.edrpou = organization.removeprefix("NTRUA-")
    return details


def _add(details: CertificateDetails, extension: str, value: DecodedExtensionValue) -> None:
    match extension:
        case "2.5.29.15":
            details.key_usage = KeyUsage(**{name: bool(getattr(value, name)) for name in KeyUsage.__slots__})
        case "2.5.29.14":
            details.subject_key_identifier = value.key_identifier or ""
        case "2.5.29.35":
            details.authority_key_identifier = value.key_identifier or ""
        case "2.5.29.19":
            details.path_len_constraint = value.path_len_constraint
        case "2.5.29.37":
            own = ("1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9", "1.3.6.1.4.1.19398.1.1.8.1")
            details.other_key_purposes = [purpose for purpose in value.key_purpose_id or [] if purpose not in own]
        case "1.3.6.1.5.5.7.1.3":
            for statement in value.qc_statements or []:
                match statement.statement_id:
                    case "0.4.0.1862.1.1":
                        details.is_qualified = True
                    case "0.4.0.1862.1.4":
                        details.is_qscd = True
                    case "0.4.0.1862.1.5":
                        details.pds_url = _pds_url(statement.statement_info)
                    case other:
                        details.other_qc_statements.append(other)
        case "2.5.29.17":  # the first name of each kind
            for name in value.general_names or []:
                details.dns_name = details.dns_name or name.dns
                details.email = details.email or name.email
        case "2.5.29.32":
            details.certificate_policies = [policy.policy_identifier for policy in value.certificate_policies or []]
            details.is_old_qualified = "1.2.804.2.1.1.1.2.2" in details.certificate_policies
        case "2.5.29.31":
            details.crl_urls = value.distribution_points or []
        case "2.5.29.46":
            details.delta_crl_urls = value.distribution_points or []
        case "1.3.6.1.5.5.7.1.1":
            for access in value.access_descriptions or []:
                details.ocsp_urls += [access.ocsp] if access.ocsp else []
                details.ca_issuers_urls += [access.ca_issuers] if access.ca_issuers else []
        case "1.3.6.1.5.5.7.1.11":
            details.tsp_urls = [access.time_stamping for access in value.access_descriptions or [] if access.time_stamping]
        case "2.5.29.9":
            for attribute in value.attributes or []:
                code = _USER_CODES.get(attribute.type.removeprefix(_USER_CODE).removesuffix(".1")) if attribute.type.startswith(_USER_CODE) else None
                if code:
                    setattr(details, code, attribute.value)


def _pds_url(info: bytes | str | None) -> str | None:
    """PdsLocations ::= SEQUENCE OF SEQUENCE { url IA5String, language PrintableString }: the first address"""
    data = base64.b64decode(info) if isinstance(info, str) else info
    location = _der(_der(data or b"", 0x30) or b"", 0x30)
    url = _der(location or b"", 0x16)
    return url.decode("ascii", "replace") if url else None
