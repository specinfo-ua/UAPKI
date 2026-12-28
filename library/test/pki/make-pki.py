#!/usr/bin/env python3
"""
Тестовий ЦСК: ключі, сертифікати і списки скасованих сертифікатів для всіх алгоритмів UAPKI.

    python3 make-pki.py --lib <libuapki> --out <новий каталог>

Для кожного алгоритму ключа створюються два сертифікати: чинний і скасований. OCSP немає, стан сертифікатів дають лише
списки скасованих; їхній nextUpdate - це кінець строку чинності сертифікатів, тож оновлювати їх не треба.
Окремі сертифікати - для відмов: прострочений, ще не чинний, призупинений, від скасованого ЦСК, від ЦСК без списку,
скасований лише в частковому (дельта) списку.

Каталог, який складає цей скрипт: keys/*.p12 (пароль testpassword, один ключ у файлі), certs/*.cer, crls/*.crl і
index.json - перелік усього з ідентифікаторами. Ключі випадкові, повторний запуск дає інші.

Ключі відкриті для всіх: довіряти цим сертифікатам можна лише в тестах.
"""
import argparse, base64, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crosscheck"))
from crosscheck import Ctx, OIDS, SLHDSA, b64, children, spki_of_csr
from importlib import import_module
pq = import_module("crosscheck-pq")
der, der_oid, der_int, der_spki = pq.der, pq.der_oid, pq.der_int, pq.der_spki

PASSWORD = "testpassword"
#  Дати до 2049 року включно кодуються як UTCTime (RFC 5280, 4.1.2.5 і 5.1.2.4)
NOT_BEFORE, NOT_AFTER = "20260101000000Z", "20491231235959Z"
REVOKED_AT = "20260701000000Z"
#  Частковий список виданий після повного: він має більший номер і посилається на номер повного (RFC 5280, 5.2.3, 5.2.4)
THIS_UPDATE, DELTA_THIS_UPDATE = "20261228000000Z", "20261228120000Z"
#  Домен .invalid ніколи не існує (RFC 2606, 2): по списки ніхто не піде в мережу
CRL_URL = "http://pki.uapki-test.invalid/%s.crl"

DIGITAL_SIGNATURE, NON_REPUDIATION, KEY_ENCIPHERMENT, KEY_AGREEMENT, KEY_CERT_SIGN, CRL_SIGN = 0x80, 0x40, 0x20, 0x08, 0x04, 0x02
SIGNER, CA = DIGITAL_SIGNATURE | NON_REPUDIATION, KEY_CERT_SIGN | CRL_SIGN
#  Причини скасування (RFC 5280, 5.3.1); None - без причини
KEY_COMPROMISE, CA_COMPROMISE, CERTIFICATE_HOLD = 1, 2, 6
REASONS = [KEY_COMPROMISE, 3, 4, 5, 9, None]
REASON_NAMES = {None: "UNSPECIFIED", 1: "KEY_COMPROMISE", 2: "CA_COMPROMISE", 3: "AFFILIATION_CHANGED", 4: "SUPERSEDED", 5: "CESSATION_OF_OPERATION",
    6: "CERTIFICATE_HOLD", 9: "PRIVILEGE_WITHDRAWN"}

DSTU4145, EC, RSA = OIDS["dstu4145"], OIDS["ec"], OIDS["rsa"]
DSTU4145_KUPYNA256, ECDSA_SHA256, ECDSA_SHA384, RSA_SHA256 = "1.2.804.2.1.1.1.1.3.6.1.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.113549.1.1.11"
#  Назва, механізм і параметр ключа, алгоритм підпису ЦСК, видавець
CAS = [
    ("root", EC, OIDS["p384"], ECDSA_SHA384, "root"),
    ("ca-dstu", DSTU4145, "1.2.804.2.1.1.1.1.3.1.1.2.6", DSTU4145_KUPYNA256, "root"),
    ("ca-ecdsa", EC, OIDS["p256"], ECDSA_SHA256, "root"),
    ("ca-rsa", RSA, "3072", RSA_SHA256, "root"),
    ("ca-pq", OIDS["mldsa65"], None, OIDS["mldsa65"], "root"),
    ("ca-revoked", EC, OIDS["p256"], ECDSA_SHA256, "root"),
    ("ca-no-crl", EC, OIDS["p256"], ECDSA_SHA256, "root"),
]
#  Назва, механізм і параметр ключа, keyUsage, видавець: кожен - чинний і скасований
KEYS = [("dstu4145-m%d" % m, DSTU4145, "1.2.804.2.1.1.1.1.3.1.1.2.%d" % i, SIGNER, "ca-dstu") for m, i in ((257, 6), (233, 5), (307, 7), (367, 8), (431, 9))]
KEYS += [("dstu9212-%d" % i, "1.2.804.2.1.1.1.1.3.9.%d" % i, None, SIGNER, "ca-dstu") for i in (1, 2, 3, 4)]
KEYS += [("ecdsa-" + x, EC, OIDS[x], SIGNER, "ca-ecdsa") for x in ("p256", "p384", "p521")]
KEYS += [("sm2", OIDS["sm2"], OIDS["sm2p256"], SIGNER, "ca-ecdsa"), ("ed25519", "1.3.101.112", None, SIGNER, "ca-ecdsa"), ("ed448", "1.3.101.113", None, SIGNER, "ca-ecdsa")]
KEYS += [("rsa-" + x, RSA, x, SIGNER, "ca-rsa") for x in ("2048", "3072", "4096")]
KEYS += [("ml-dsa-" + x, OIDS["mldsa" + x], None, SIGNER, "ca-pq") for x in ("44", "65", "87")]
KEYS += [(name.lower(), oid, None, SIGNER, "ca-pq") for name, oid in SLHDSA]
KEYS += [("dstu4145-encryption", DSTU4145, "1.2.804.2.1.1.1.1.3.1.1.2.6", KEY_AGREEMENT, "ca-dstu")]
KEYS += [("dstu8961-%d" % i, "1.2.804.2.1.1.1.1.3.10.%d" % i, None, KEY_ENCIPHERMENT, "ca-dstu") for i in (1, 2, 3)]
KEYS += [("ecdh-p256", EC, OIDS["p256"], KEY_AGREEMENT, "ca-ecdsa"), ("x25519", "1.3.101.110", None, KEY_AGREEMENT, "ca-ecdsa"), ("x448", "1.3.101.111", None, KEY_AGREEMENT, "ca-ecdsa")]
KEYS += [("rsa-2048-encryption", RSA, "2048", KEY_ENCIPHERMENT, "ca-rsa")]
KEYS += [("ml-kem-" + x, "2.16.840.1.101.3.4.4.%d" % i, None, KEY_ENCIPHERMENT, "ca-pq") for i, x in ((1, "512"), (2, "768"), (3, "1024"))]
P256 = (EC, OIDS["p256"])

def time(t): return der(0x17, t[2:].encode())
def human(t): return "%s-%s-%s %s:%s:%s" % (t[:4], t[4:6], t[6:8], t[8:10], t[10:12], t[12:14])
def seq(*items): return der(0x30, b"".join(items))
def utf8(s): return der(0x0c, s.encode())
def printable(s): return der(0x13, s.encode())
def ia5(tag, s): return der(tag, s.encode())
def ext(oid, value, critical=False): return seq(der_oid(oid), der(0x01, b"\xff") if critical else b"", der(0x04, value))
def name(*attrs): return seq(*[der(0x31, seq(der_oid(oid), value)) for oid, value in attrs])
def common_name(cn): return name(("2.5.4.6", printable("UA")), ("2.5.4.10", utf8("UAPKI Test PKI - TEST ONLY")), ("2.5.4.3", utf8(cn)))
def key_usage(bits): return ext("2.5.29.15", der(0x03, bytes([(bits & -bits).bit_length() - 1, bits])), True)
def key_id_ext(key_id): return ext("2.5.29.14", der(0x04, key_id))
def authority_ext(key_id): return ext("2.5.29.35", seq(der(0x80, key_id)))
def points_ext(oid, url): return ext(oid, seq(seq(der(0xa0, der(0xa0, ia5(0x86, url))))))
#  Параметри алгоритму підпису: для RSA - NULL (RFC 4055, 5), для решти їх немає (RFC 5758, 3.2; RFC 9881)
def algorithm(oid): return seq(der_oid(oid), der(0x05, b"") if oid == RSA_SHA256 else b"")

class Pki:
    def __init__(self, lib, out):
        self.c, self.out = Ctx(lib, "openssl", False), out
        self.keys, self.issued, self.opened = {}, [], None
        for d in ("keys", "certs", "crls"): os.makedirs(os.path.join(out, d))
        self.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, certCache={"path": ""}, crlCache={"path": ""})
    def call(self, method, **params):
        e, s, r = self.c.call(method, **params)
        if e != 0: raise RuntimeError("%s: 0x%04X %s" % (method, e, s))
        return r
    def path(self, *parts): return os.path.join(self.out, *parts)
    def write(self, folder, file, data):
        with open(self.path(folder, file), "wb") as f: f.write(data)
        return folder + "/" + file

    def create(self, key, mech, param, usage):
        """Новий ключ у власному файлі; відкритий ключ бібліотека дає в запиті, а для ключів, які не підписують, - окремо."""
        self.open(None)
        self.call("OPEN", provider="PKCS12", storage=self.path("keys", key + ".p12"), password=PASSWORD, mode="CREATE")
        params = {"mechanismId": mech, "label": key}
        if param: params["parameterId"] = param
        if usage == KEY_AGREEMENT: params["flags"] = {"keyAgreement": True}
        key_id = self.call("CREATE_KEY", **params)["id"]
        self.call("SELECT_KEY", id=key_id)
        if param or (usage & (DIGITAL_SIGNATURE | KEY_CERT_SIGN)):
            spki = spki_of_csr(base64.b64decode(self.call("GET_CSR")["bytes"]))
        else:
            spki = der_spki(mech, base64.b64decode(self.call("KEYS", returnPublicKey=True)["keys"][0]["publicKey"]))
        self.call("CLOSE")
        self.keys[key] = {"mechanismId": mech, "parameterId": param, "usage": usage, "id": bytes.fromhex(key_id), "spki": spki}
    def open(self, key):
        if self.opened == key: return
        if self.opened: self.call("CLOSE")
        self.opened = key
        if not key: return
        self.call("OPEN", provider="PKCS12", storage=self.path("keys", key + ".p12"), password=PASSWORD, mode="RO")
        self.call("SELECT_KEY", id=self.keys[key]["id"].hex().upper())
    def signed(self, ca, tbs):
        """Підписані дані за RFC 5280, 4.1 і 5.1: дані, алгоритм, підпис (для ДСТУ 4145 - ще й у OCTET STRING)."""
        self.open(ca)
        algo = SIGN_ALGO[ca]
        r = self.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": algo}, dataTbs=[{"id": "tbs", "bytes": b64(tbs)}])
        value = base64.b64decode(r["signatures"][0]["bytes"])
        if algo == DSTU4145_KUPYNA256: value = der(0x04, value)
        return seq(tbs, algorithm(algo), der(0x03, b"\0" + value))

    def issue(self, key, ca, state, subject=None, extensions=b"", not_before=NOT_BEFORE, not_after=NOT_AFTER, reason=None, cn=None):
        """Сертифікат ключа; state - стан для index.json, reason - причина скасування."""
        k, issuer = self.keys[key], self.keys[ca]
        subject = subject or common_name(cn or "UAPKI Test " + key)
        issuer.setdefault("subject", subject)  # самопідписаний
        serial = 0x55000000 + len(self.issued) + 1
        if k["usage"] == CA: basic = seq(der(0x01, b"\xff"), der_int(1 if key == ca else 0))
        else: basic = seq()
        exts = key_id_ext(k["id"]) + authority_ext(issuer["id"]) + key_usage(k["usage"]) + ext("2.5.29.19", basic, k["usage"] == CA)
        if key != ca: exts += points_ext("2.5.29.31", CRL_URL % ca)
        tbs = seq(der(0xa0, der_int(2)), der_int(serial), algorithm(SIGN_ALGO[ca]), issuer["subject"], seq(time(not_before), time(not_after)),
                  subject, k["spki"], der(0xa3, seq(exts, extensions)))
        cert = self.signed(ca, tbs)
        k["subject"] = subject
        info = {"name": key, "state": state, "issuer": ca, "mechanismId": k["mechanismId"], "parameterId": k["parameterId"],
                "keyUsage": {SIGNER: "signature", CA: "ca", KEY_AGREEMENT: "keyAgreement", KEY_ENCIPHERMENT: "keyEncipherment", DIGITAL_SIGNATURE: "timeStamping", NON_REPUDIATION: "trustedList"}[k["usage"]],
                "keyId": k["id"].hex().upper(), "serialNumber": "%X" % serial, "notBefore": human(not_before), "notAfter": human(not_after),
                "key": "keys/%s.p12" % key, "cert": self.write("certs", key + ".cer", cert)}
        if state in ("REVOKED", "ON_HOLD", "REVOKED_IN_DELTA"):
            info["revocationTime"] = human(REVOKED_AT)
            info["revocationReason"] = REASON_NAMES[reason]
        self.issued.append(info)
        return serial
    def crl(self, ca, delta=False):
        """Список скасованих сертифікатів ЦСК (RFC 5280, 5): номер списку і ключ видавця обов'язкові."""
        entries = b""
        for x in self.issued:
            if x["issuer"] != ca or "revocationTime" not in x: continue
            if delta != (x["state"] == "REVOKED_IN_DELTA"): continue
            reason = next(n for n, s in REASON_NAMES.items() if s == x["revocationReason"])
            exts = ext("2.5.29.21", der(0x0a, bytes([reason]))) if reason else b""
            if reason == KEY_COMPROMISE: exts += ext("2.5.29.24", der(0x18, b"20260630120000Z"))
            entries += seq(der_int(int(x["serialNumber"], 16)), time(REVOKED_AT), seq(exts) if exts else b"")
        exts = authority_ext(self.keys[ca]["id"]) + ext("2.5.29.20", der_int(2 if delta else 1))
        if delta: exts += ext("2.5.29.27", der_int(1), True)
        this_update = DELTA_THIS_UPDATE if delta else THIS_UPDATE
        tbs = seq(der_int(1), algorithm(SIGN_ALGO[ca]), self.keys[ca]["subject"], time(this_update), time(NOT_AFTER),
                  seq(entries) if entries else b"", der(0xa0, seq(exts)))
        file = self.write("crls", ca + ("-delta.crl" if delta else ".crl"), self.signed(ca, tbs))
        return {"issuer": ca, "delta": delta, "crl": file, "thisUpdate": human(this_update), "nextUpdate": human(NOT_AFTER)}

SIGN_ALGO = {x[0]: x[3] for x in CAS}

def full_certificate():
    """Суб'єкт і розширення, які бувають у кваліфікованих сертифікатах; усі дані вигадані (коди - нулі)."""
    subject = name(("2.5.4.6", printable("UA")), ("2.5.4.7", utf8("Київ")), ("2.5.4.10", utf8("ТОВ «ТЕСТ»")), ("2.5.4.11", utf8("Відділ тестування")),
        ("2.5.4.12", utf8("Тестувальник")), ("2.5.4.3", utf8("ТЕСТОВИЙ Підписувач Перший")), ("2.5.4.4", utf8("ТЕСТОВИЙ")), ("2.5.4.42", utf8("Підписувач Перший")),
        ("2.5.4.5", printable("TINUA-0000000000")), ("2.5.4.97", utf8("NTRUA-00000000")))
    attribute = lambda n, value: seq(der_oid("1.2.804.2.1.1.1.11.1.4.%d.1" % n), der(0x31, printable(value)))
    url = "http://pki.uapki-test.invalid/"
    exts = ext("2.5.29.37", seq(der_oid("1.2.804.2.1.1.1.3.9")))
    exts += ext("2.5.29.32", seq(seq(der_oid("1.2.804.2.1.1.1.2.2"), seq(seq(der_oid("1.3.6.1.5.5.7.2.1"), ia5(0x16, url + "policy"))))))
    exts += ext("1.3.6.1.5.5.7.1.3", seq(seq(der_oid("0.4.0.1862.1.1")), seq(der_oid("0.4.0.1862.1.4")),
        seq(der_oid("0.4.0.1862.1.5"), seq(seq(ia5(0x16, url + "pds"), printable("en")))), seq(der_oid("1.2.804.2.1.1.1.2.1"))))
    exts += ext("2.5.29.17", seq(ia5(0x82, "signer.uapki-test.invalid"), ia5(0x81, "signer@uapki-test.invalid")))
    exts += points_ext("2.5.29.46", CRL_URL % "ca-dstu-delta")
    exts += ext("1.3.6.1.5.5.7.1.1", seq(seq(der_oid("1.3.6.1.5.5.7.48.1"), ia5(0x86, url + "ocsp")), seq(der_oid("1.3.6.1.5.5.7.48.2"), ia5(0x86, url + "ca-dstu.cer"))))
    exts += ext("1.3.6.1.5.5.7.1.11", seq(seq(der_oid("1.3.6.1.5.5.7.48.3"), ia5(0x86, url + "tsp"))))
    exts += ext("2.5.29.9", seq(attribute(1, "0000000000"), attribute(2, "00000000"), attribute(3, "000000"), attribute(4, "TEST"), attribute(11, "00000000-00000")))
    return subject, exts

def main():
    p = argparse.ArgumentParser(description="Test PKI for UAPKI")
    p.add_argument("--lib", required=True); p.add_argument("--out", required=True)
    a = p.parse_args()
    pki = Pki(a.lib, a.out)

    for ca, mech, param, _, _ in CAS: pki.create(ca, mech, param, CA)
    for ca, _, _, _, issuer in CAS:
        pki.issue(ca, issuer, "REVOKED" if ca == "ca-revoked" else "VALID", reason=CA_COMPROMISE, cn="UAPKI Test " + ("Root CA" if ca == "root" else "CA " + ca[3:].upper()))
    for i, (key, mech, param, usage, ca) in enumerate(KEYS):
        pki.create(key, mech, param, usage); pki.create(key + "-revoked", mech, param, usage)
        pki.issue(key, ca, "VALID")
        pki.issue(key + "-revoked", ca, "REVOKED", reason=REASONS[i % len(REASONS)])

    for key, ca, state, more in (
        ("expired", "ca-ecdsa", "EXPIRED", {"not_before": "20260101000000Z", "not_after": "20260201000000Z"}),
        ("not-yet-valid", "ca-ecdsa", "NOT_YET_VALID", {"not_before": "20490101000000Z"}),
        ("on-hold", "ca-ecdsa", "ON_HOLD", {"reason": CERTIFICATE_HOLD}),
        ("issuer-revoked", "ca-revoked", "ISSUER_REVOKED", {}),
        ("no-crl", "ca-no-crl", "NO_CRL", {})):
        pki.create(key, *P256, SIGNER); pki.issue(key, ca, state, **more)
    #  Служба позначок часу: extendedKeyUsage критичне і лише з id-kp-timeStamping (RFC 3161, 2.3)
    time_stamping = ext("2.5.29.37", seq(der_oid("1.3.6.1.5.5.7.3.8")), True)
    for key, state in (("tsa", "VALID"), ("tsa-revoked", "REVOKED")):
        pki.create(key, *P256, DIGITAL_SIGNATURE); pki.issue(key, "ca-ecdsa", state, extensions=time_stamping, reason=KEY_COMPROMISE)
    #  Підписувач довірчих списків: ETSI TS 119 612, 5.7.1 (видавець - ЦСК, який є послугою списку)
    pki.create("trust-list-signer", *P256, NON_REPUDIATION)
    pki.issue("trust-list-signer", "root", "VALID", extensions=ext("2.5.29.37", seq(der_oid("0.4.0.2231.3.0"))))
    subject, exts = full_certificate()
    for key, state in (("full", "VALID"), ("full-revoked", "REVOKED_IN_DELTA")):
        pki.create(key, DSTU4145, "1.2.804.2.1.1.1.1.3.1.1.2.6", SIGNER); pki.issue(key, "ca-dstu", state, subject=subject, extensions=exts, reason=KEY_COMPROMISE)

    crls = [pki.crl(ca) for ca, *_ in CAS if ca != "ca-no-crl"] + [pki.crl("ca-dstu", True)]
    pki.open(None)
    for x in pki.issued:
        with open(pki.path(x["cert"]), "rb") as f:
            x["certId"] = pki.call("ADD_CERT", certificates=[b64(f.read())])["added"][0]["certId"]
    with open(pki.path("index.json"), "w", encoding="utf-8") as f:
        json.dump({"comment": "Test only: the keys are public", "password": PASSWORD, "certificates": pki.issued, "crls": crls}, f, indent=1)
        f.write("\n")
    print("%d certificates, %d CRLs" % (len(pki.issued), len(crls)))

if __name__ == "__main__": main()
