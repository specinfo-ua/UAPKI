#!/usr/bin/env python3
"""
Готові підписи ключами тестового ЦСК: ними тести всіх обгорток перевіряють метод VERIFY без мережі.

    python3 make-signatures.py --lib <libuapki> [--pki <каталог тестового ЦСК>]

Складає каталог signatures/ і signatures/index.json, де для кожного файла вказано очікуваний стан. Крім чинних підписів
усіх рівнів тут є підписи скасованими ключами з позначкою часу до скасування і після нього: перші чинні, другі - ні.
Позначка часу скасованої служби не враховується: підпис чинним ключем залишається чинним.
"""
import argparse, base64, glob, hashlib, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "crosscheck")]
import tsa
from crosscheck import Ctx, b64

SHA256, ECDSA_SHA256 = "2.16.840.1.101.3.4.2.1", "1.2.840.10045.4.3.2"
CONTENT = "Тестові дані UAPKI\n".encode()
XML = '<?xml version="1.0" encoding="UTF-8"?>\n<document><text>Тестові дані UAPKI</text></document>\n'.encode()
#  Скасування - 2026-07-01, строк чинності сертифіката "expired" - січень 2026. Стан після скасування ключа служби позначок
#  часу і для простроченого сертифіката (параметр caRemovesExpiredCerts) - за описом методу VERIFY
BEFORE, AFTER, WHILE_VALID = "20260301000000Z", "20261228000000Z", "20260115000000Z"
#  Файл, ключ, формат, служба позначок часу і її час (None - поточний), очікуваний стан
CURRENT = [("%s-%s" % (key, f.lower()), key, f) for key in ("ecdsa-p256", "dstu4145-m257")
           for f in ("CAdES-BES", "CAdES-T", "CAdES-B-LT", "CAdES-B-LTA", "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA")]
PAST = [
    ("signed-before-revocation", "ecdsa-p256-revoked", "tsa", BEFORE, "TOTAL-VALID"),
    ("signed-after-revocation", "ecdsa-p256-revoked", "tsa", AFTER, "TOTAL-FAILED"),
    ("time-stamp-of-revoked-tsa", "ecdsa-p256", "tsa-revoked", AFTER, "TOTAL-VALID"),
    ("signed-before-expiration", "expired", "tsa", WHILE_VALID, "TOTAL-VALID"),
]

#  Довірчі списки (ETSI TS 119 612): файл, порядковий номер, стан послуги ca-dstu
TRUST_LISTS = [("trust-list-old", 1, "granted"), ("trust-list", 2, "granted"), ("trust-list-withdrawn", 3, "withdrawn")]
TSL = "http://uri.etsi.org/TrstSvc/"

def trust_list(number, services):
    """Довірчий список без підпису; services - перелік (тип послуги, стан, сертифікат, чи є уточнення)."""
    for_what = "".join('<Extension Critical="true"><AdditionalServiceInformation><URI xml:lang="en">%sTrustedList/SvcInfoExt/%s</URI></AdditionalServiceInformation></Extension>' % (TSL, x)
                       for x in ("ForeSignatures", "ForeSeals"))
    items = "".join('<TSPService><ServiceInformation><ServiceTypeIdentifier>%sSvctype/%s</ServiceTypeIdentifier><ServiceName><Name xml:lang="en">%s</Name></ServiceName>'
                    '<ServiceDigitalIdentity><DigitalId><X509Certificate>%s</X509Certificate></DigitalId></ServiceDigitalIdentity>'
                    '<ServiceStatus>%sTrustedList/Svcstatus/%s</ServiceStatus><StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>%s</ServiceInformation></TSPService>'
                    % (TSL, kind, kind, cert, TSL, status, "<ServiceInformationExtensions>%s</ServiceInformationExtensions>" % for_what if qualified else "")
                    for kind, status, cert, qualified in services)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" Id="tl" TSLTag="http://uri.etsi.org/19612/TSLTag"><SchemeInformation>'
            '<TSLVersionIdentifier>5</TSLVersionIdentifier><TSLSequenceNumber>%d</TSLSequenceNumber><TSLType>%sTrustedList/TSLType/CClist</TSLType>'
            '<SchemeOperatorName><Name xml:lang="en">UAPKI Test PKI - TEST ONLY</Name></SchemeOperatorName><SchemeTerritory>UA</SchemeTerritory>'
            '<ListIssueDateTime>2026-12-28T00:00:00Z</ListIssueDateTime><NextUpdate><dateTime>2049-12-31T23:59:59Z</dateTime></NextUpdate>'
            '<DistributionPoints><URI>http://pki.uapki-test.invalid/trust-list.xml</URI></DistributionPoints></SchemeInformation>'
            '<TrustServiceProviderList><TrustServiceProvider><TSPInformation><TSPName><Name xml:lang="en">Test TSP</Name></TSPName></TSPInformation>'
            '<TSPServices>%s</TSPServices></TrustServiceProvider></TrustServiceProviderList></TrustServiceStatusList>' % (number, TSL, items)).encode()

ENCRYPTED = [("dstu4145-encryption", ["dstu4145-encryption"]),
             ("six-recipients", ["dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768"])]

class Maker:
    def __init__(self, lib, pki):
        self.lib, self.pki = lib, pki
        with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: self.index = json.load(f)
        self.certs = {x["name"]: x for x in self.index["certificates"]}
        self.process, self.url = tsa.start(lib, pki)
        self.c, self.key, self.out = Ctx(lib, "openssl", False), None, []
        os.makedirs(os.path.join(pki, "signatures"), exist_ok=True)
    def read(self, file):
        with open(os.path.join(self.pki, file), "rb") as f: return f.read()
    def call(self, method, **params):
        e, s, r = self.c.call(method, **params)
        if e != 0: raise RuntimeError("%s: 0x%04X %s %s" % (method, e, s, r))
        return r
    def init(self, service):
        """Бібліотека з усіма сертифікатами і списками скасованих та заданою службою позначок часу."""
        if self.key: self.call("CLOSE"); self.key = None
        self.c.call("DEINIT")
        self.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=False, crlCache={"path": ""},
                  certCache={"path": "", "trustedCerts": [b64(self.read("certs/root.cer"))]}, tsp={"url": self.url + "/" + service, "forced": True, "certReq": True})
        for x in self.index["certificates"]: self.call("ADD_CERT", certificates=[b64(self.read(x["cert"]))])
        for x in self.index["crls"]: self.call("ADD_CRL", bytes=b64(self.read(x["crl"])))
    def open(self, key):
        if self.key == key: return
        if self.key: self.call("CLOSE")
        self.call("OPEN", provider="PKCS12", storage=os.path.join(self.pki, self.certs[key]["key"]), password=self.index["password"], mode="RO")
        self.call("SELECT_KEY", id=self.certs[key]["keyId"])
        self.key = key
    def raw(self, data):
        return self.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": ECDSA_SHA256}, dataTbs=[{"id": "0", "bytes": data}])["signatures"][0]["bytes"]
    def save(self, name, key, fmt, data, expected, detached=False):
        file = "signatures/%s%s" % (name, ".xml" if fmt[0] == "X" else ".p7s")
        with open(os.path.join(self.pki, file), "wb") as f: f.write(data)
        info = {"file": file, "key": key, "signatureFormat": fmt, "status": expected}
        if detached: info["content"] = "signatures/content.txt"
        self.out.append(info)

    def current(self, name, key, fmt, detached=False):
        self.open(key)
        params = {"signatureFormat": fmt, "includeCert": True, "includeTime": True}
        if fmt[0] == "C": params["detachedData"] = detached
        r = self.call("SIGN", signParams=params, dataTbs=[{"id": "0", "bytes": b64(XML if fmt[0] == "X" else CONTENT)}])
        self.save(name, key, fmt, base64.b64decode(r["signatures"][0]["bytes"]), "TOTAL-VALID", detached)
    def with_attributes(self, name, key):
        """Підпис з додатковими підписаними і непідписаним атрибутами."""
        self.open(key)
        attribute = lambda oid, value: {"type": oid, "bytes": b64(value)}
        r = self.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "includeCert": True, "includeTime": True, "detachedData": False}, dataTbs=[{"id": "0", "bytes": b64(CONTENT),
                      "signedAttributes": [attribute("1.2.3.4.1", b"\x02\x01\x01"), attribute("1.2.3.4.2", b"\x02\x01\x02")], "unsignedAttributes": [attribute("2.3.4.5.1", b"\x05\x00")]}])
        self.save(name, key, "CAdES-BES", base64.b64decode(r["signatures"][0]["bytes"]), "TOTAL-VALID")
    def past(self, name, key, time, expected):
        """Підпис у два проходи: лише так можна задати час підпису в минулому."""
        self.open(key)
        cert_id = self.certs[key]["certId"]
        signing_time = "%s-%s-%s %s:%s:%s" % (time[:4], time[4:6], time[6:8], time[8:10], time[10:12], time[12:14])
        r = self.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": b64(hashlib.sha256(CONTENT).digest()), "certId": cert_id,
                      "includeSigningCert": True, "signingTime": signing_time})["step1"]
        r = self.call("BUILD_CMS_2PASS", step2={"bytes": r["bytes"], "signatureFormat": "CAdES-T", "signAlgo": ECDSA_SHA256, "signBytes": self.raw(r["bytes"]), "digestAlgo": SHA256,
                      "certId": cert_id, "contentBytes": b64(CONTENT), "includeCert": True, "options": {"ignoreCertStatus": True}})["step2"]
        self.save(name + "-cades-t", key, "CAdES-T", base64.b64decode(r["bytes"]), expected)
        r = self.call("BUILD_XADES_2PASS", step1={"certId": cert_id, "signAlgo": ECDSA_SHA256, "signingTime": signing_time, "references": [{"bytes": b64(XML)}]})["step1"]
        r = self.call("BUILD_XADES_2PASS", step2={"signatureFormat": "XAdES-B-T", "bytes": r["bytes"], "signatureId": r["signatureId"], "signBytes": self.raw(r["signedInfo"]),
                      "options": {"ignoreCertStatus": True}})["step2"]
        self.save(name + "-xades-b-t", key, "XAdES-B-T", base64.b64decode(r["bytes"]), expected)

    def trust_lists(self):
        os.makedirs(os.path.join(self.pki, "trust-lists"), exist_ok=True)
        self.open("trust-list-signer")
        cert = lambda name: b64(self.read(self.certs[name]["cert"]))
        for name, number, status in TRUST_LISTS:
            data = trust_list(number, (("NationalRootCA-QC", "recognisedatnationallevel", cert("root"), False), ("National-CA/QC", status, cert("ca-dstu"), True),
                                       ("National-CA/QC", "granted", cert("ca-ecdsa"), True), ("National-TSA/QTST", "granted", cert("tsa"), False)))
            r = self.call("SIGN", signParams={"signatureFormat": "XAdES-B-B", "envelopedSignatureTransform": True}, dataTbs=[{"id": "0", "bytes": b64(data)}])
            with open(os.path.join(self.pki, "trust-lists", name + ".xml"), "wb") as f: f.write(base64.b64decode(r["signatures"][0]["bytes"]))

    def encrypted(self):
        """Зашифровані повідомлення: одному отримувачу і шістьом з ключами різних алгоритмів."""
        os.makedirs(os.path.join(self.pki, "encrypted"), exist_ok=True)
        for name, keys in ENCRYPTED:
            r = self.call("ENCRYPT", content={"bytes": b64(CONTENT)}, recipientInfos=[{"certId": self.certs[x]["certId"]} for x in keys])
            with open(os.path.join(self.pki, "encrypted", name + ".p7e"), "wb") as f: f.write(base64.b64decode(r["bytes"]))
    def examples(self):
        """Приклади запитів data/*.json: значення, після якого в коментарі названо файл, - вміст цього файла або ідентифікатор."""
        def value(m):
            file, what = m.group(3), m.group(4)
            if what: new = self.certs[os.path.basename(file).rsplit(".", 1)[0]][what.strip()]
            else: new = b64(self.read(file))
            return '"%s"%s%s%s' % (new, m.group(2), file, what or "")
        for name in sorted(glob.glob(os.path.join(self.pki, "..", "*.json"))):
            with open(name, encoding="utf-8") as f: text = f.read()
            text = re.sub(r'"([A-Za-z0-9+/=]*)"(,? // pki/)(\S+)( keyId| certId)?$', value, text, flags=re.M)
            with open(name, "w", encoding="utf-8") as f: f.write(text)

def main():
    p = argparse.ArgumentParser(description="Sample signatures of the test PKI")
    p.add_argument("--lib", required=True); p.add_argument("--pki", default=tsa.PKI)
    a = p.parse_args()
    m = Maker(a.lib, a.pki)
    with open(os.path.join(a.pki, "signatures/content.txt"), "wb") as f: f.write(CONTENT)
    m.init("tsa")
    for name, key, fmt in CURRENT: m.current(name, key, fmt)
    for key in ("ecdsa-p256", "dstu4145-m257"): m.current(key + "-cades-bes-detached", key, "CAdES-BES", True)
    m.with_attributes("dstu4145-m257-cades-bes-attributes", "dstu4145-m257")
    m.trust_lists()
    m.encrypted()
    for name, key, service, time, expected in PAST:
        m.init(service + "/" + time); m.past(name, key, time, expected)
    m.process.stdin.close(); m.process.wait(10)
    with open(os.path.join(a.pki, "signatures/index.json"), "w", encoding="utf-8") as f:
        json.dump(m.out, f, indent=1); f.write("\n")
    m.examples()
    print("%d signatures" % len(m.out))

if __name__ == "__main__": main()
