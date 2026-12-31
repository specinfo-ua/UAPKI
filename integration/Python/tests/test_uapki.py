"""Tests of the wrapper: python -m unittest discover -s tests

UAPKI_TEST_DATA - the directory library/test/data, UAPKI_LIBRARY - the library, if it is not in the package. No network is
needed. An answer of the library that the description of the API does not match is an error (_codec.strict).
"""

import base64
import ctypes
import hashlib
import http.server
import json
import os
import shutil
import struct
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import uapki
from uapki import (
    Asn1Data,
    Asn1Item,
    AttributeInfo,
    AugmentOptions,
    CertCacheParams,
    CertStatus,
    CertValidationType,
    CipherAlgo,
    CmProviderParams,
    CmProvidersParams,
    ContentToEncrypt,
    CrlCacheParams,
    CsrPublicKey,
    CryptoAlgorithm,
    DataOutput,
    DataToSign,
    DecryptOptions,
    EncryptRecipient,
    Global,
    HashAlgo,
    KeyAlgo,
    KeyParameter,
    ModifyCmsAdd,
    ModifyCmsOptions,
    RawSignParams,
    Session,
    SharedMemory,
    SignAlgo,
    SignatureFormat,
    SignatureStatus,
    SignedData,
    SignerPublicKey,
    SignOptions,
    SignParams,
    StorageMode,
    TrustListCacheParams,
    TspParams,
    UapkiError,
    ValidationPolicy,
    ValidationType,
    VerifyOptions,
    VerifyStatus,
    XadesData,
    XadesPackaging,
)
from uapki import _codec

_codec.strict = True

DATA = Path(os.environ["UAPKI_TEST_DATA"])
PKI = DATA / "pki"
CERTS = {item["name"]: item for item in json.loads((PKI / "index.json").read_text("utf-8"))["certificates"]}
PASSWORD = "testpassword"
TEXT = b"The quick brown fox jumps over the lazy dog"
OID_DATA = "1.2.840.113549.1.7.1"
STRUCT = VerifyOptions(validation_type=ValidationType.STRUCT)
FULL = VerifyOptions(validation_type=ValidationType.FULL)
UNCHECKED = SignOptions(ignore_cert_status=True)


def cert(name: str) -> bytes:
    return (PKI / CERTS[name]["cert"]).read_bytes()


def cert_id(name: str) -> str:
    return CERTS[name]["certId"]


def key_file(name: str) -> str:
    return str(PKI / CERTS[name]["key"])


def signature(name: str) -> bytes:
    return (PKI / "signatures" / name).read_bytes()


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.work = Path(tempfile.mkdtemp(prefix="uapki-"))
        self.addCleanup(shutil.rmtree, self.work, ignore_errors=True)

    def copy(self, folder: str) -> str:
        """The caches rename files, so every session gets its own copy"""
        target = Path(tempfile.mkdtemp(dir=self.work))
        shutil.copytree(PKI / folder, target, dirs_exist_ok=True)
        return str(target) + os.sep

    def init(self, target, *, trusted=(), certs=True, crls=True, providers=True, offline=True, **options):
        return target.init(
            cm_providers=CmProvidersParams(allowed_providers=[CmProviderParams(lib="cm-pkcs12")]) if providers else None,
            cert_cache=CertCacheParams(path=self.copy("certs") if certs else "", trusted_certs=[cert(name) for name in trusted]),
            crl_cache=CrlCacheParams(path=self.copy("crls") if crls else ""),
            offline=offline,
            **options,
        )

    def session(self, memory: SharedMemory | None = None, **options) -> Session:
        session = Session(memory)
        self.addCleanup(session.close)
        self.init(session, **options)
        return session

    def open(self, session: Session, name: str) -> None:
        session.open_storage("PKCS12", key_file(name), password=PASSWORD, mode=StorageMode.RO)
        session.select_key(id=CERTS[name]["keyId"])

    def sign(
        self,
        session: Session,
        algo: SignAlgo,
        data: bytes = TEXT,
        form: SignatureFormat = SignatureFormat.CADES_BES,
        **data_options,
    ) -> bytes:
        raw = form == SignatureFormat.RAW
        params = (
            SignParams(signature_format=form, sign_algo=algo)
            if raw
            else SignParams(signature_format=form, sign_algo=algo, detached_data=False, include_cert=True, include_time=True)
        )
        return session.sign(params, [DataToSign(bytes=data, **data_options)]).signatures[0].bytes

    def fails(self, code: int, name: str):
        test = self

        class Expected:
            def __enter__(self):
                return self

            def __exit__(self, kind, error, trace):
                test.assertIsInstance(error, UapkiError)
                test.assertEqual((error.code, error.name, str(error)), (code, name, f"{name} (0x{code:04X})"))
                self.error = error
                return True

        return Expected()


class Contexts(Base):
    def test_global(self) -> None:
        library = Global()
        self.assertTrue(library.version().version)
        answer = self.init(library)
        self.assertEqual((answer.count_cm_providers, answer.offline, answer.validation_policy), (1, True, "UkraineDefault"))
        self.assertEqual([provider.id for provider in library.list_providers()], ["PKCS12"])
        library.deinit()
        urls = ["http://127.0.0.1/tsp", "http://127.0.0.2/tsp"]
        self.assertEqual(library.init(offline=True, tsp=TspParams(url=urls)).tsp.url, urls)
        library.deinit()
        with self.fails(0x1009, "NOT_INITIALIZED"):
            library.list_certs()

    def test_parallel_sessions(self) -> None:
        def work(_: int) -> list[bytes]:
            with Session() as session:
                self.init(session)
                self.open(session, "dstu4145-m257")
                return [self.sign(session, SignAlgo.DSTU4145_GOST34311) for _ in range(5)]

        with ThreadPoolExecutor(4) as pool:
            results = list(pool.map(work, range(4)))
        self.assertEqual([len(result) for result in results], [5] * 4)
        info = self.session().verify(SignedData(bytes=results[3][4]), options=STRUCT).signature_infos[0]
        self.assertEqual(info.status, SignatureStatus.TOTAL_VALID)

    def test_shared_memory(self) -> None:
        memory = SharedMemory()
        self.addCleanup(memory.close)
        self.init(memory, providers=False)
        count = memory.list_certs().count
        session = self.session(memory, certs=False, crls=False)
        self.assertGreater(count, 0)
        self.assertEqual(session.list_certs().count, count)
        session.deinit()
        self.assertFalse(hasattr(memory, "open_storage"))
        memory.close()
        with self.fails(0x101E, "INVALID_SHARED_MEMORY"):
            session.version()

    def test_close(self) -> None:
        session = Session()
        session.close()
        session.close()
        with self.fails(0x101D, "INVALID_SESSION"):
            session.version()

    def test_close_waits_for_the_calls(self) -> None:
        session, errors, started = Session(), [], threading.Event()

        def work() -> None:
            try:
                for _ in range(100000):
                    session.version()
                    started.set()
            except UapkiError as error:
                errors.append(error.name)

        threads = [threading.Thread(target=work) for _ in range(4)]
        for thread in threads:
            thread.start()
        started.wait()
        session.close()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, ["INVALID_SESSION"] * 4)

    def test_raw_request(self) -> None:
        answer = self.session().process({"method": "NO_SUCH_METHOD"})
        self.assertEqual((answer["errorCode"], answer["error"]), (0x1004, "INVALID_METHOD"))


class Verification(Base):
    def test_status_of_the_certificate(self) -> None:
        session = self.session(trusted=("root",))
        algorithms = {"rsa": SignAlgo.RSA_PKCS1_SHA256, "dst": SignAlgo.DSTU4145_KUPYNA256, "ful": SignAlgo.DSTU4145_KUPYNA256}
        for name, expected in {
            "dstu4145-m257": None,
            "dstu4145-m257-revoked": "CERT_STATUS_REVOKED",
            "ecdsa-p256": None,
            "ecdsa-p256-revoked": "CERT_STATUS_REVOKED",
            "rsa-2048": None,
            "rsa-2048-revoked": "CERT_STATUS_REVOKED",
            "full": None,
            "on-hold": "CERT_STATUS_REVOKED",
            "issuer-revoked": "CERT_STATUS_REVOKED",
            "expired": "CERT_VALIDITY_NOT_AFTER_ERROR",
            "not-yet-valid": "CERT_VALIDITY_NOT_BEFORE_ERROR",
            "no-crl": "CRL_NOT_FOUND",
        }.items():
            with self.subTest(name):
                self.open(session, name)
                error = None
                try:
                    signed = self.sign(session, algorithms.get(name[:3], SignAlgo.ECDSA_SHA256))
                    self.assertEqual(
                        session.verify(SignedData(bytes=signed), options=FULL).signature_infos[0].status,
                        SignatureStatus.TOTAL_VALID,
                    )
                except UapkiError as e:
                    error = e.name
                self.assertEqual(error, expected)
                session.close_storage()
        for sample in json.loads((PKI / "signatures" / "index.json").read_text("utf-8")):
            with self.subTest(sample["file"]):
                content = (PKI / sample["content"]).read_bytes() if "content" in sample else None
                result = session.verify(SignedData(bytes=(PKI / sample["file"]).read_bytes(), content=content), options=FULL)
                self.assertEqual(result.signature_infos[0].status, sample["status"])

    def etsi(self, session: Session, data: SignedData, policy: ValidationPolicy | None = None):
        result = session.verify(data, options=VerifyOptions(validation_type=ValidationType.FULL_ETSI, validation_policy=policy))
        self.assertEqual(len(result.signature_validation_reports), 1)
        return result.signature_validation_reports[0], {item.id: item for item in result.signature_validation_objects}

    def test_full_etsi(self) -> None:
        attached, detached = signature("dstu4145-m257-cades-b-lta.p7s"), signature("dstu4145-m257-cades-bes-detached.p7s")
        session = self.session()
        report, objects = self.etsi(session, SignedData(bytes=attached))
        status = report.signature_validation_status
        self.assertEqual(
            (status.main_indication, "NO_CERTIFICATE_CHAIN_FOUND" in status.sub_indications), ("INDETERMINATE", True)
        )
        self.assertEqual(
            report.validation_constraints_evaluation_report.signature_validation_policy.policy_name, "UkraineDefault"
        )
        self.assertIsNone(report.signature_quality)
        self.assertEqual(objects[report.time_stamps[0]].object_type, "timestamp")
        self.assertEqual(objects[report.signer_information.signer_certificate].object_type, "certificate")

        status = self.etsi(session, SignedData(bytes=detached, content=detached))[0].signature_validation_status
        self.assertEqual((status.main_indication, status.sub_indications[0]), ("TOTAL-FAILED", "HASH_FAILURE"))
        by_file = SignedData(bytes=detached, file=str(PKI / "signatures" / "content.txt"))
        self.assertNotIn("HASH_FAILURE", self.etsi(session, by_file)[0].signature_validation_status.sub_indications)
        self.assertIn(
            "SIGNED_DATA_NOT_FOUND", self.etsi(session, SignedData(bytes=detached))[0].signature_validation_status.sub_indications
        )
        with self.fails(0x1005, "INVALID_PARAMETER"):
            self.etsi(session, SignedData(bytes=attached), ValidationPolicy(tsa_extended_key_usage="other"))

        trusting = self.session(trusted=("root",))
        self.assertEqual(
            self.etsi(trusting, SignedData(bytes=attached))[0].signature_validation_status.main_indication, "TOTAL-PASSED"
        )
        status = self.etsi(trusting, SignedData(bytes=signature("signed-after-revocation-cades-t.p7s")))[
            0
        ].signature_validation_status
        self.assertTrue(
            status.main_indication != "TOTAL-PASSED" and any(item.startswith("REVOKED") for item in status.sub_indications)
        )

    def test_not_augmented(self) -> None:
        signed = SignedData(bytes=signature("dstu4145-m257-cades-b-lta.p7s"))
        result = self.session().augment_cms(signed, SignatureFormat.CADES_B_LTA)
        self.assertEqual((result.bytes, result.error_code, result.signature_infos[0].status), (None, 0x1017, "INDETERMINATE"))

    def test_validation_policy(self) -> None:
        data = SignedData(bytes=signature("dstu4145-m257-cades-b-lta.p7s"))

        def used(session: Session, policy: ValidationPolicy | None = None) -> tuple[str, str | None]:
            found = self.etsi(session, data, policy)[0].validation_constraints_evaluation_report.signature_validation_policy
            return found.policy_name, found.based_on

        strict = ValidationPolicy(based_on="EtsiStrict")
        self.assertEqual(used(self.session(), strict), ("EtsiStrict", None))
        self.assertEqual(
            used(self.session(), ValidationPolicy(based_on="EtsiStrict", revocation_freshness=3600)), ("custom", "EtsiStrict")
        )
        old = [CryptoAlgorithm(algorithm=name, reliable_until="2000-01-01") for name in ("GOST34311", "DSTU7564-256", "SHA256")]
        status = self.etsi(self.session(), data, ValidationPolicy(based_on="EtsiStrict", cryptographic_algorithms=old))[0].signature_validation_status
        found = [item.crypto_information for item in status.associated_validation_report_data if item.crypto_information]
        self.assertTrue(found and all(not item.secure_algorithm and item.not_after.year == 2000 for item in found))
        session = self.session(validation_policy=strict)
        self.assertEqual(used(session), ("EtsiStrict", None))
        self.assertEqual(used(session, ValidationPolicy(based_on="UkraineDefault")), ("UkraineDefault", None))

    def test_long_term_signature(self) -> None:
        info = (
            self.session()
            .verify(
                SignedData(bytes=signature("dstu4145-m257-cades-b-lta.p7s")),
                options=VerifyOptions(validation_type=ValidationType.CHAIN),
            )
            .signature_infos[0]
        )
        self.assertTrue(info.archive_ts and info.signature_ts and info.certificate_chain)

    def test_trust_lists(self) -> None:
        lists = PKI / "trust-lists"
        text = (lists / "trust-list.xml").read_text("utf-8")
        cache = TrustListCacheParams(path=str(self.work) + os.sep, trust_list_signer_certs=[cert("trust-list-signer")])
        with Session() as session:
            session.init(offline=True, trust_list_cache=cache)
            self.assertFalse(session.cert_info(bytes=cert("ca-dstu")).trusted)
            info = session.add_trust_list(bytes=text.encode())
            self.assertEqual(
                (info.sequence_number, info.count_services, info.count_trusted_certs, info.stored, info.territory, info.warnings),
                (2, 4, 4, True, "UA", None),
            )
            ca = session.cert_info(bytes=cert("ca-dstu"))
            self.assertTrue(ca.trusted and ca.trust_services[0].for_e_signatures)
            self.assertEqual((ca.trust_services[0].type, ca.trust_services[0].statuses[0].status), ("National-CA/QC", "granted"))
            signer = session.cert_info(bytes=cert("trust-list-signer"))
            self.assertEqual((signer.trust_list_signer, signer.trusted), (True, False))
            self.assertEqual(session.add_trust_list(text=text).sequence_number, 2)
            self.assertEqual([item.list_id for item in session.list_trust_lists()], [info.list_id])
            with self.fails(0x107B, "TRUST_LIST_OBSOLETE"):
                session.add_trust_list(bytes=(lists / "trust-list-old.xml").read_bytes())
            with self.fails(0x1079, "TRUST_LIST_VERIFY_FAILED"):
                session.add_trust_list(text=text.replace("/Svcstatus/granted", "/Svcstatus/grantee"))
            self.assertEqual(
                session.add_trust_list(bytes=(lists / "trust-list-withdrawn.xml").read_bytes()).count_trusted_certs, 3
            )
            self.assertFalse(session.cert_info(bytes=cert("ca-dstu")).trusted)
        with Session() as session:
            answer = session.init(offline=True, trust_list_cache=cache)
            self.assertEqual((answer.trust_list_cache.count_lists, answer.trust_list_cache.count_refused_lists), (1, 0))
            list_id = session.list_trust_lists()[0].list_id
            session.remove_trust_list(list_id)
            self.assertEqual((session.list_trust_lists(), list(self.work.glob("*.xml"))), ([], []))
            with self.fails(0x107D, "TRUST_LIST_NOT_FOUND"):
                session.remove_trust_list(list_id)

    def test_trust_list_addresses(self) -> None:
        urls = ["http://127.0.0.1:1/trust-list.xml", "https://127.0.0.1:1/other.xml"]
        cache = TrustListCacheParams(trust_list_signer_certs=[cert("trust-list-signer")], trust_list_urls=urls)
        with Session() as session:
            answer = session.init(offline=True, trust_list_cache=cache).trust_list_cache
            # Offline no address is asked
            for updates in (answer.updates, session.list_trust_list_updates()):
                self.assertEqual(
                    [(item.url, item.check_time, item.state, item.error_code, item.list_id) for item in updates],
                    [(url, None, None, None, None) for url in urls],
                )
            self.assertEqual((answer.count_lists, session.list_trust_lists()), (None, []))
        with Session() as session:
            with self.fails(0x1005, "INVALID_PARAMETER"):
                session.init(offline=True, trust_list_cache=TrustListCacheParams(trust_list_urls=urls))
            self.assertEqual((session.init(offline=True).trust_list_cache, session.list_trust_list_updates()), (None, []))


class Signing(Base):
    def test_sign(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        attribute = bytes([4, 1, 5])
        params = SignParams(
            signature_format=SignatureFormat.CADES_BES,
            sign_algo=SignAlgo.DSTU4145_KUPYNA256,
            detached_data=False,
            include_cert=True,
            include_time=True,
        )
        result = session.sign(
            params,
            [
                DataToSign(
                    bytes=TEXT,
                    type="1.2.3.4",
                    signed_attributes=[AttributeInfo(type="1.2.3.5", bytes=attribute)],
                    unsigned_attributes=[AttributeInfo(type="1.2.3.6", bytes=attribute)],
                ),
                DataToSign(id="second", bytes=b""),
            ],
            options=UNCHECKED,
        )
        first = result.signatures[0]
        self.assertEqual(
            (result.digest_algo, result.signer_cert_id, len(result.signatures), result.signatures[1].id),
            (HashAlgo.KUPYNA256, cert_id("dstu4145-m257"), 2, "second"),
        )
        self.assertEqual(
            (first.content_type, first.message_digest),
            ("1.2.3.4", session.digest(hash_algo=HashAlgo.KUPYNA256, bytes=TEXT).bytes),
        )
        self.assertLess(abs(datetime.now(timezone.utc) - first.signing_time), timedelta(minutes=5))
        checked = session.verify(SignedData(bytes=first.bytes), options=STRUCT)
        info = checked.signature_infos[0]
        self.assertEqual(
            (checked.content.type, checked.content.bytes, info.status), ("1.2.3.4", TEXT, SignatureStatus.TOTAL_VALID)
        )
        self.assertIn(AttributeInfo(type="1.2.3.5", bytes=attribute), info.signed_attributes)
        self.assertIn(AttributeInfo(type="1.2.3.6", bytes=attribute), info.unsigned_attributes)
        self.assertFalse(session.verify(SignedData(bytes=first.bytes), options=STRUCT, return_content=False).content.bytes)
        with self.fails(0x1018, "OFFLINE_MODE"):
            session.sign(
                SignParams(signature_format=SignatureFormat.CADES_T, sign_algo=SignAlgo.DSTU4145_KUPYNA256),
                [DataToSign(bytes=TEXT)],
                options=UNCHECKED,
            )

    def test_raw(self) -> None:
        session = self.session()
        for name, algo in (
            ("dstu4145-m257", SignAlgo.DSTU4145_KUPYNA256),
            ("ecdsa-p256", SignAlgo.ECDSA_SHA256),
            ("rsa-2048", SignAlgo.RSA_PSS),
            ("ed25519", SignAlgo.ED25519),
            ("ml-dsa-44", SignAlgo.ML_DSA_44),
        ):
            with self.subTest(name):
                self.open(session, name)
                raw = self.sign(session, algo, form=SignatureFormat.RAW)
                params = RawSignParams(sign_algo=algo)
                for data, status in ((TEXT, VerifyStatus.VALID), (TEXT + b".", VerifyStatus.INVALID)):
                    result = session.verify(
                        SignedData(bytes=raw, content=data),
                        sign_params=params,
                        signer_pubkey=SignerPublicKey(cert_id=cert_id(name)),
                    )
                    self.assertEqual(result.status_signature, status)
                session.close_storage()

    def test_detached_by_hash_and_memory(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        digest = session.digest(hash_algo=HashAlgo.KUPYNA256, bytes=TEXT).bytes
        params = SignParams(
            signature_format=SignatureFormat.CADES_BES,
            sign_algo=SignAlgo.DSTU4145_KUPYNA256,
            detached_data=True,
            include_cert=True,
        )
        buffer = ctypes.create_string_buffer(TEXT, len(TEXT))
        pointer = ctypes.addressof(buffer)
        by_hash, in_memory = session.sign(
            params, [DataToSign(bytes=digest, is_digest=True), DataToSign(ptr=pointer, size=len(TEXT))], options=UNCHECKED
        ).signatures
        for signed in (
            SignedData(bytes=by_hash.bytes, content=digest, is_digest=True),
            SignedData(bytes=by_hash.bytes, content=TEXT),
            SignedData(bytes=in_memory.bytes, ptr=pointer, size=len(TEXT)),
        ):
            self.assertEqual(session.verify(signed, options=STRUCT).signature_infos[0].status_message_digest, VerifyStatus.VALID)
        for algo, status in ((HashAlgo.KUPYNA256, VerifyStatus.VALID), (HashAlgo.SHA256, VerifyStatus.INDETERMINATE)):
            hashed = SignedData(
                bytes=by_hash.bytes, content=session.digest(hash_algo=algo, bytes=TEXT).bytes, is_digest=True, digest_algo=algo
            )
            self.assertEqual(session.verify(hashed, options=STRUCT).signature_infos[0].status_message_digest, status)
        changed = session.modify_cms(
            by_hash.bytes, add=ModifyCmsAdd(content=TEXT), options=ModifyCmsOptions(return_content=True, return_certs=True)
        )
        self.assertEqual((len(changed.signature_infos), changed.certificates), (1, [cert("dstu4145-m257")]))
        self.assertEqual(session.verify(SignedData(bytes=changed.bytes), options=STRUCT).content.bytes, TEXT)
        with self.fails(0x1018, "OFFLINE_MODE"):
            session.augment_cms(SignedData(bytes=by_hash.bytes, content=TEXT), SignatureFormat.CADES_T, options=AugmentOptions())

    def test_cms_two_pass(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        time = datetime(2023, 6, 1, 10, 20, 30, tzinfo=timezone.utc)
        digest = session.digest(hash_algo=HashAlgo.KUPYNA256, bytes=TEXT).bytes
        step1 = session.build_cms_step1(
            digest,
            digest_algo=HashAlgo.KUPYNA256,
            signing_time=time.astimezone(timezone(timedelta(hours=3))),
            cert_id=cert_id("dstu4145-m257"),
            include_signing_cert=True,
        )
        value = (
            session.sign(
                SignParams(signature_format=SignatureFormat.RAW, sign_algo=SignAlgo.DSTU4145_KUPYNA256),
                [DataToSign(bytes=step1.digest_bytes, is_digest=True)],
            )
            .signatures[0]
            .bytes
        )
        signed = session.build_cms_step2(
            step1.bytes,
            SignatureFormat.CADES_BES,
            SignAlgo.DSTU4145_KUPYNA256,
            value,
            HashAlgo.KUPYNA256,
            cert_id=cert_id("dstu4145-m257"),
            content_bytes=TEXT,
            include_cert=True,
            options=UNCHECKED,
        )
        info = session.verify(SignedData(bytes=signed.bytes), options=STRUCT).signature_infos[0]
        self.assertEqual(
            (step1.content_type, step1.signing_time, info.signing_time, info.status),
            (OID_DATA, time, time, SignatureStatus.TOTAL_VALID),
        )

    def test_revocation_freshness(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        algo, name = SignAlgo.DSTU4145_KUPYNA256, cert_id("dstu4145-m257")
        step1 = session.build_cms_step1(
            session.digest(hash_algo=HashAlgo.KUPYNA256, bytes=TEXT).bytes,
            digest_algo=HashAlgo.KUPYNA256,
            cert_id=name,
            include_signing_cert=True,
        )
        raw = SignParams(signature_format=SignatureFormat.RAW, sign_algo=algo)
        value = session.sign(raw, [DataToSign(bytes=step1.digest_bytes, is_digest=True)]).signatures[0].bytes

        def sign(options: SignOptions | None) -> bytes:
            params = SignParams(signature_format=SignatureFormat.CADES_BES, sign_algo=algo)
            return session.sign(params, [DataToSign(bytes=TEXT)], options=options).signatures[0].bytes

        def step2(options: SignOptions | None) -> bytes:
            return session.build_cms_step2(
                step1.bytes, SignatureFormat.CADES_BES, algo, value, HashAlgo.KUPYNA256, cert_id=name, options=options
            ).bytes

        for make in (sign, step2):
            with self.subTest(make.__name__):
                self.assertTrue(make(None))
                with self.fails(0x1005, "INVALID_PARAMETER"):
                    make(SignOptions(revocation_freshness=86401))
                with self.fails(0x1005, "INVALID_PARAMETER"):
                    make(SignOptions(ignore_cert_status=True, revocation_freshness=0))

    def test_revocation_freshness_of_xades_in_two_passes(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        algo, files = SignAlgo.DSTU4145_GOST34311, [XadesData(bytes=b"<doc/>", uri="document.xml")]
        step1 = session.build_xades_step1(cert_id("dstu4145-m257"), algo, packaging=XadesPackaging.DETACHED, references=files)
        raw = SignParams(signature_format=SignatureFormat.RAW, sign_algo=algo)
        value = session.sign(raw, [DataToSign(bytes=step1.digest_bytes, is_digest=True)]).signatures[0].bytes

        def step2(options: SignOptions | None) -> bytes:
            return session.build_xades_step2(step1.bytes, step1.signature_id, value, references=files, options=options).bytes

        self.assertTrue(step2(None))
        with self.fails(0x1005, "INVALID_PARAMETER"):
            step2(SignOptions(revocation_freshness=86401))
        with self.fails(0x1005, "INVALID_PARAMETER"):
            step2(SignOptions(ignore_cert_status=True, revocation_freshness=0))

    def test_xades(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        xml, algo = "<doc><b>текст</b></doc>".encode(), SignAlgo.DSTU4145_GOST34311

        def check(document: bytes, references: list[XadesData] | None = None):
            return session.verify(SignedData(bytes=document, references=references), options=STRUCT).signature_infos[0]

        signed = (
            session.sign(
                SignParams(signature_format=SignatureFormat.XADES_B_B, sign_algo=algo), [DataToSign(bytes=xml)], options=UNCHECKED
            )
            .signatures[0]
            .bytes
        )
        info = check(signed)
        self.assertEqual(
            (info.status, info.signature_format, [(r.scope, r.status) for r in info.references]),
            (SignatureStatus.TOTAL_VALID, SignatureFormat.XADES_B_B, [("DOCUMENT", VerifyStatus.VALID)]),
        )
        self.assertEqual(check(signed.replace("текст".encode(), "тексТ".encode())).status, SignatureStatus.TOTAL_FAILED)

        document = self.work / "document.txt"
        document.write_bytes(TEXT)
        files = [
            XadesData(file=str(document), uri="document.txt", mime_type="text/plain"),
            XadesData(bytes=xml, uri="document.xml"),
        ]
        step1 = session.build_xades_step1(cert_id("dstu4145-m257"), algo, packaging=XadesPackaging.DETACHED, references=files)
        self.assertEqual(session.digest(hash_algo=HashAlgo.GOST34311, bytes=step1.signed_info).bytes, step1.digest_bytes)
        value = (
            session.sign(
                SignParams(signature_format=SignatureFormat.RAW, sign_algo=algo),
                [DataToSign(bytes=step1.digest_bytes, is_digest=True)],
            )
            .signatures[0]
            .bytes
        )
        signed = session.build_xades_step2(step1.bytes, step1.signature_id, value, references=files, options=UNCHECKED).bytes
        info = check(signed, files)
        self.assertEqual(
            (info.status, [(r.scope, r.uri, r.mime_type) for r in info.references]),
            (
                SignatureStatus.TOTAL_VALID,
                [("EXTERNAL", "document.txt", "text/plain"), ("EXTERNAL", "document.xml", "application/octet-stream")],
            ),
        )
        self.assertEqual(
            [r.status for r in check(signed, [files[0], XadesData(bytes=TEXT, uri="document.xml")]).references],
            [VerifyStatus.VALID, VerifyStatus.INVALID],
        )
        for hash_algo, statuses in (
            (HashAlgo.GOST34311, [VerifyStatus.VALID, VerifyStatus.VALID]),
            (HashAlgo.SHA256, [VerifyStatus.INDETERMINATE, VerifyStatus.VALID]),
        ):
            digest = session.digest(hash_algo=HashAlgo.GOST34311, bytes=TEXT).bytes
            by_hash = XadesData(bytes=digest, uri="document.txt", is_digest=True, digest_algo=hash_algo)
            self.assertEqual([r.status for r in check(signed, [by_hash, files[1]]).references], statuses)
        unnamed = XadesData(bytes=TEXT, uri="other.txt")
        full_etsi = VerifyOptions(validation_type=ValidationType.FULL_ETSI)
        result = session.verify(SignedData(bytes=signed, references=[*files, unnamed]), options=full_etsi)
        report = result.signature_validation_reports[0]
        self.assertEqual([r.status for r in report.references], [VerifyStatus.VALID] * 2)
        self.assertIn("THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED", report.warnings)
        with self.fails(0x1018, "OFFLINE_MODE"):
            session.augment_xades(SignedData(bytes=signed, references=files), SignatureFormat.XADES_B_T)

    def test_encryption(self) -> None:
        session = self.session()
        names = ("dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768")
        encrypted = session.encrypt(
            ContentToEncrypt(bytes=TEXT), [EncryptRecipient(cert_id=cert_id(name)) for name in names]
        ).bytes
        for name in names:
            with self.subTest(name):
                self.open(session, name)
                self.assertEqual(session.decrypt(bytes=encrypted).content.bytes, TEXT)
                session.close_storage()

        source, box, opened = DATA / "test-fox.txt", self.work / "fox.p7e", self.work / "fox.txt"
        result = session.encrypt(
            ContentToEncrypt(file=str(source), type="1.2.3.4", encryption_algo=CipherAlgo.DSTU7624_CFB),
            [EncryptRecipient(cert_id=cert_id(names[0]))],
            unprotected_attrs=[AttributeInfo(type="1.2.3.6", bytes=bytes([4, 1, 5]))],
            output=DataOutput(file=str(box)),
        )
        self.assertEqual((result.bytes, result.size), (None, box.stat().st_size))
        self.open(session, names[0])
        data = session.decrypt(
            file=str(box),
            output=DataOutput(file=str(opened)),
            options=DecryptOptions(return_encrypted_content=True, return_encryption_key=True),
        )
        self.assertEqual(
            (
                opened.read_bytes(),
                data.content.type,
                data.content.bytes,
                len(data.encrypted_content.data_encryption_key),
                len(data.recipient_keys),
            ),
            (source.read_bytes(), "1.2.3.4", None, 32, 1),
        )
        self.assertIsNone(session.decrypt(file=str(box), options=DecryptOptions(no_decrypt=True)).content.bytes)


class Keys(Base):
    def test_algorithms(self) -> None:
        session = self.session()
        session.open_storage("PKCS12", str(self.work / "new.p12"), password=PASSWORD, mode=StorageMode.CREATE)
        for algo, parameter, sign_algo in (
            (KeyAlgo.DSTU4145, KeyParameter.M257_PB, SignAlgo.DSTU4145_KUPYNA256),
            (KeyAlgo.ECDSA, KeyParameter.P384, SignAlgo.ECDSA_SHA3_384),
            (KeyAlgo.RSA, KeyParameter.RSA_2048, SignAlgo.RSA_PKCS1_SHA512_256),
            (KeyAlgo.SM2, KeyParameter.SM2, SignAlgo.SM2_SM3),
            (KeyAlgo.ED25519, None, SignAlgo.ED25519),
            (KeyAlgo.ED448, None, SignAlgo.ED448),
            (KeyAlgo.DSTU9212_256_128, None, SignAlgo.DSTU9212_256_128),
            (KeyAlgo.X25519, None, None),
            (KeyAlgo.ML_KEM_768, None, None),
            (KeyAlgo.DSTU8961_256_128, None, None),
        ):
            with self.subTest(algo.name):
                key_id = session.create_key(algo, parameter_id=parameter, label="Ключ " + algo.name)
                key = next(key for key in session.list_keys() if key.id == key_id)
                self.assertEqual(
                    (uapki.key_algo(key.mechanism_id, key.parameter_id), key.parameter_id or None, key.label),
                    (algo, parameter, "Ключ " + algo.name),
                )
                self.assertEqual(uapki.is_kem(algo), algo.name.startswith(("ML_KEM", "DSTU8961")))
                if sign_algo:
                    request = session.verify_csr(session.get_csr(sign_algo=sign_algo))
                    self.assertEqual(
                        (request.status_signature, uapki.sign_algo(request.signature_info.algorithm)),
                        (VerifyStatus.VALID, sign_algo),
                    )
                    details = uapki.public_key_details(request.subject_public_key_info)
                    self.assertEqual((details.algo, details.parameter), (algo, parameter))
        session.change_password("newpassword")
        session.close_storage()
        with self.fails(0x040B, "INVALID_MAC"):
            session.open_storage("PKCS12", str(self.work / "new.p12"), password=PASSWORD, mode=StorageMode.RO)
        session.open_storage("PKCS12", str(self.work / "new.p12"), password="newpassword", mode=StorageMode.RW)
        self.assertEqual(len(session.list_keys()), 10)

    def test_export_import(self) -> None:
        session = self.session()
        session.open_storage("PKCS12", str(self.work / "keys.p12"), password=PASSWORD, mode=StorageMode.CREATE)
        key_id = session.create_key(KeyAlgo.ECDSA, parameter_id=KeyParameter.P256)
        plain, encrypted = (
            session.export_key(),
            session.export_key(password="keypassword", cipher=CipherAlgo.AES256_CBC, iterations=2000),
        )
        self.assertEqual((plain.cipher, encrypted.cipher, encrypted.iterations), (None, CipherAlgo.AES256_CBC, 2000))
        for data, password in ((plain.bytes, None), (encrypted.bytes, "keypassword")):
            session.delete_key(key_id)
            self.assertEqual((session.list_keys(), session.import_key(data, password=password, label="again")), ([], key_id))
        self.assertTrue(session.key_state())

    def test_csr_two_pass(self) -> None:
        session = self.session()
        self.open(session, "dstu4145-m257")
        key = session.cert_info(bytes=cert("dstu4145-m257")).subject_public_key_info
        step1 = session.build_csr_step1(
            CsrPublicKey(algorithm=key.algorithm, parameters=key.parameters, public_key=key.public_key),
            digest_algo=HashAlgo.KUPYNA256,
        )
        value = (
            session.sign(
                SignParams(signature_format=SignatureFormat.RAW, sign_algo=SignAlgo.DSTU4145_KUPYNA256),
                [DataToSign(bytes=step1.digest_bytes, is_digest=True)],
            )
            .signatures[0]
            .bytes
        )
        self.assertEqual(
            session.verify_csr(session.build_csr_step2(step1.bytes, SignAlgo.DSTU4145_KUPYNA256, value)).status_signature,
            VerifyStatus.VALID,
        )


class Caches(Base):
    def test_certificates(self) -> None:
        session = self.session(crls=False)
        part = session.list_certs(show_cert_infos=True, offset=1, page_size=2)
        self.assertEqual(
            (part.offset, part.page_size, len(part.cert_infos), part.count), (1, 2, 2, len(session.list_certs().cert_ids))
        )
        name, ca, crl = "dstu4145-m257", cert("ca-dstu"), (PKI / "crls" / "ca-dstu.crl").read_bytes()
        added = session.add_cert(bundle=session.generate_cert_bundle(certificates=[ca, cert(name)], crls=[crl]))
        self.assertEqual([(item.error_code, item.is_unique) for item in added], [(0, False)] * 2)
        session.remove_cert(cert_id=cert_id(name))
        with self.fails(0x1041, "CERT_NOT_FOUND"):
            session.get_cert(cert_id(name))
        added = session.add_cert(certificates=[cert(name), bytes([0x30, 0])])
        self.assertEqual((added[0].is_unique, added[0].cert_id, added[1].error_code != 0), (True, cert_id(name), True))
        self.assertEqual(session.get_cert(cert_id(name)), cert(name))
        self.assertEqual(session.verify_cert(cert_id=cert_id(name)).status_signature, VerifyStatus.VALID)

        by_crl = {"cert_id": cert_id(name), "validation_type": CertValidationType.CRL}
        with self.fails(0x1053, "CRL_NOT_FOUND") as failed:
            session.verify_cert(**by_crl)
        self.assertTrue(failed.error.details.expected_crls)
        crl_id = session.add_crl(crl).crl_id
        self.assertEqual(
            (session.crl_info(bytes=crl).crl_number, session.list_crls().crl_ids),
            (session.crl_info(crl_id=crl_id, show_revoked_certs=False).crl_number, [crl_id]),
        )
        session.add_crl((PKI / "crls" / "root.crl").read_bytes())
        self.assertEqual(session.verify_cert(**by_crl).validate_by_crl.status, CertStatus.GOOD)
        revoked = session.verify_cert(cert_id=cert_id(name + "-revoked"), validation_type=CertValidationType.CRL).validate_by_crl
        self.assertEqual(
            (revoked.status, revoked.revocation_time.year, bool(revoked.revocation_reason)), (CertStatus.REVOKED, 2026, True)
        )
        session.remove_crl(crl_id=crl_id)
        self.assertEqual(session.list_crls().count, 1)

        info = session.cert_info(cert_id=cert_id(name))
        request = session.cert_status_by_ocsp(info.serial_number, issuer_cert_id=cert_id("ca-dstu"), nonce_len=16)
        self.assertTrue(request.request_bytes and request.bytes is None)

    def test_search(self) -> None:
        session = self.session(certs=False, offline=False)
        bundle = session.generate_cert_bundle(certificates=[cert("rsa-2048")])

        def der(tag: int, value: bytes) -> bytes:
            return bytes([tag, 0x82]) + len(value).to_bytes(2, "big") + value

        class CmpServer(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                data = struct.pack("<ii", 13, 1 if self.path == "/found" else 9) + bundle
                self.send_response(200)
                self.end_headers()
                self.wfile.write(der(0x30, bytes.fromhex("06092a864886f70d010701") + der(0xA0, der(4, data))))

            def log_message(self, *_: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CmpServer)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        other, found = (f"http://127.0.0.1:{server.server_port}/{name}" for name in ("other", "found"))
        dead, key_ids = "http://127.0.0.1:1/", [CERTS["rsa-2048"]["keyId"]]

        result = session.search_certs([other, dead, found], key_ids)
        self.assertEqual((result.url, result.not_answered), (found, None))
        self.assertEqual([(item.cert_id, item.is_unique) for item in result.added], [(cert_id("rsa-2048"), True)])
        result = session.search_certs([other, dead], key_ids)
        self.assertEqual((result.added, result.url, result.not_answered), ([], None, [dead]))
        with self.fails(0x1002, "CONNECTION_ERROR"):
            session.search_certs([dead], key_ids)

    def test_certificate_details(self) -> None:
        session = self.session()
        details = uapki.certificate_details(session.cert_info(cert_id=cert_id("dstu4145-m257")))
        self.assertEqual(
            (details.key.algo, details.key.parameter, details.signature_algo in SignAlgo),
            (KeyAlgo.DSTU4145, KeyParameter.M257_PB, True),
        )
        self.assertEqual(details.subject_key_identifier, CERTS["dstu4145-m257"]["keyId"])
        self.assertEqual(uapki.certificate_details(session.cert_info(cert_id=cert_id("rsa-2048"))).key.bits, 2048)


class Other(Base):
    def test_library(self) -> None:
        session = self.session()
        version = session.version()
        self.assertTrue(all((version.name, version.version, version.uapkic_version, version.uapkif_version)))
        result = session.self_test()
        self.assertTrue(result.passed and len(result.algorithms) > 10)
        self.assertEqual(len(session.self_test(run=False).algorithms), len(result.algorithms))
        self.assertEqual(len(session.random_bytes(32)), 32)
        fox = DATA / "test-fox.txt"
        self.assertEqual(
            session.digest(hash_algo=HashAlgo.SHA256, file=str(fox)).bytes, hashlib.sha256(fox.read_bytes()).digest()
        )
        found = session.digest(sign_algo=SignAlgo.ECDSA_SHA256, bytes=TEXT)
        self.assertEqual(
            (found.hash_algo, found.bytes, found.message_representative), (HashAlgo.SHA256, hashlib.sha256(TEXT).digest(), False)
        )

    def test_asn1(self) -> None:
        session = self.session()
        items = [
            Asn1Item(tag="BOOLEAN", value=True),
            Asn1Item(tag="INTEGER", integer=5),
            Asn1Item(tag="OCTET_STRING", value=base64.b64encode(TEXT).decode()),
            Asn1Item(tag="NULL"),
            Asn1Item(tag="OID", value=OID_DATA),
            Asn1Item(tag="UTF8_STRING", value='Її "тест"'),
            Asn1Item(tag="UTC_TIME", value="2026-12-29 10:20:30"),
        ]
        encoded = session.asn1_encode(items)
        self.assertEqual(encoded[1].bytes, bytes([2, 1, 5]))
        decoded = session.asn1_decode([Asn1Data(bytes=item.bytes) for item in encoded])
        items[1].value, items[6].integer = "BQ==", 1798539630000  # these are given both ways
        self.assertEqual(
            [(item.tag, item.value, item.integer) for item in decoded], [(item.tag, item.value, item.integer) for item in items]
        )
        self.assertTrue(session.asn1_decode([Asn1Data(bytes=bytes([2, 5, 1]))])[0].error)

    def test_names(self) -> None:
        self.assertNotEqual(uapki.display_name(KeyAlgo.DSTU4145), uapki.display_name(KeyAlgo.DSTU4145, "en"))
        self.assertEqual(uapki.display_name("1.2.3.4"), "1.2.3.4")

    def test_wrong_type(self) -> None:
        with self.assertRaises(TypeError):
            self.session().verify(DataToSign(bytes=TEXT))


if __name__ == "__main__":
    unittest.main()
