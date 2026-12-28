#!/usr/bin/env python3
"""
Підроблені й неправильно складені підписи: VERIFY не повинен визнавати їх дійсними, а справжні, з яких їх зроблено, -
дійсні. Кожен випадок перевіряється з validationType FULL і FULL-ETSI.

  A. Дані підпису CMS (EN 319 102-1, 5.2.7.4; RFC 5652, 5.6): вписані в зовнішній підпис дані, геш іншого документа.
  B. Тип вмісту CMS: eContentType, відмінний від підписаного атрибута content-type (RFC 5652, 5.6).
  C. Повторні атрибути content-type і message-digest та кілька їхніх значень (RFC 5652, 11.1, 11.2).
  D. XAdES: дані, перелічені в підписаному ds:Manifest (EN 319 102-1, 5.1.3).
  E. Версія SignerInfo і SignedData, яка не вміщується в ціле число (RFC 5652, 5.1, 5.3): помилка має назву, підпис поруч
     перевіряється; перевірка за FULL, UkraineDefault і EtsiStrict.

    python3 crosscheck-forged.py --lib <libuapki> [--pki <каталог>] [--verbose]

Ключі, сертифікати й готові підписи - тестового ЦСК (data/pki), мережа не потрібна.
"""
import argparse, base64, hashlib, json, os, sys
from crosscheck import Ctx, b64, children, rd

HERE = os.path.dirname(os.path.abspath(__file__))
KEY, ECDSA_SHA256 = "ecdsa-p256", "1.2.840.10045.4.3.2"
OID_DATA, OID_DIGESTED_DATA = bytes.fromhex("06092a864886f70d010701"), bytes.fromhex("06092a864886f70d010705")
CONTENT_TYPE, MESSAGE_DIGEST = bytes.fromhex("06092a864886f70d010903"), bytes.fromhex("06092a864886f70d010904")

def sha256(data): return hashlib.sha256(data).digest()
def der(tag, *values):
    v = b"".join(values); n = len(v)
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([0x80 | len(size)]) + size) + v

class Cms:
    """Частини SignedData з одним підписувачем: їх можна змінити і скласти знову."""
    def __init__(self, data):
        self.oid, content = (x[1] for x in children(data))
        self.version, self.digests, encap, *self.certs, infos = (x[1] for x in children(children(content)[0][1]))
        self.type, *self.content = (x[1] for x in children(encap))
        info = [x[1] for x in children(children(infos)[0][1])]
        self.info, self.attrs, self.alg, self.signature, self.unsigned = info[:3], [x[1] for x in children(info[3])], info[4], info[5], info[6:]
    def encode(self):
        info = der(0x30, *self.info, der(0xa0, *self.attrs), self.alg, self.signature, *self.unsigned)
        return der(0x30, self.oid, der(0xa0, der(0x30, self.version, self.digests, der(0x30, self.type, *self.content), *self.certs, der(0x31, info))))

class Check:
    def __init__(self, c, pki):
        self.c, self.pki = c, pki
        with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: index = json.load(f)
        x = next(x for x in index["certificates"] if x["name"] == KEY)
        self.cert = self.read(x["cert"])
        for method, params in (
            ("INIT", {"cmProviders": {"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, "offline": True, "crlCache": {"path": ""}, "certCache": {"path": "", "trustedCerts": [b64(self.read("certs/root.cer"))]}}),
            ("ADD_CERT", {"certificates": [b64(self.read("certs/ca-ecdsa.cer"))]}),
            ("ADD_CRL", {"bytes": b64(self.read("crls/root.crl"))}), ("ADD_CRL", {"bytes": b64(self.read("crls/ca-ecdsa.crl"))}),
            ("OPEN", {"provider": "PKCS12", "storage": os.path.join(pki, x["key"]), "password": index["password"], "mode": "RO"}), ("SELECT_KEY", {"id": x["keyId"]}),
        ):
            e, s, _ = c.call(method, **params)
            if e: raise RuntimeError("%s: %d %s" % (method, e, s))
    def read(self, file): return rd(os.path.join(self.pki, file))
    def sign(self, data):
        e, s, r = self.c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": ECDSA_SHA256}, dataTbs=[{"id": "0", "bytes": b64(data)}])
        if e: raise RuntimeError("SIGN: %d %s" % (e, s))
        return base64.b64decode(r["signatures"][0]["bytes"])
    def verify(self, name, valid, signature, **data):
        for kind in ("FULL", "FULL-ETSI"):
            e, s, r = self.c.call("VERIFY", signature=dict({"bytes": b64(signature)}, **data), options={"validationType": kind})
            status = r["signatureInfos"][0]["status"] if kind == "FULL" and "signatureInfos" in r else \
                r["signatureValidationReports"][0]["signatureValidationStatus"]["mainIndication"] if "signatureValidationReports" in r else ""
            #  Стан відомий: відмова через помилку самого методу підробки не виявляє
            ok = status in ("TOTAL-VALID", "TOTAL-PASSED") if valid else status in ("TOTAL-FAILED", "INDETERMINATE")
            self.c.chk("%s: %s, %s" % (name, "valid" if valid else "refused", kind), ok, "%d %s %s" % (e, s, status))

def part_a(k, document, attached, detached):
    other = b"Another document"
    digest = lambda data: {"content": b64(sha256(data)), "isDigest": True}
    k.verify("A. detached, the data", True, detached, content=b64(document))
    k.verify("A. detached, the digest of the data", True, detached, **digest(document))
    k.verify("A. detached, other data", False, detached, content=b64(other))
    k.verify("A. detached, the digest of other data", False, detached, **digest(other))
    k.verify("A. attached", True, attached)
    k.verify("A. attached, the digest of the data", True, attached, **digest(document))
    k.verify("A. attached, the digest of other data", False, attached, **digest(other))
    #  Не підписано нічого, крім гешу: дані в підпис може вписати будь-хто
    x = Cms(detached)
    x.content = [der(0xa0, der(0x04, sha256(document)))]
    k.verify("A. the digest inserted as the data", False, x.encode())
    k.verify("A. the digest inserted as the data, the digest of the data", False, x.encode(), **digest(document))
    k.verify("A. the digest inserted as the data, the digest of other data", False, x.encode(), **digest(other))
    x.content = [der(0xa0, der(0x04, other))]
    k.verify("A. other data inserted", False, x.encode())
    k.verify("A. other data inserted, their digest", False, x.encode(), **digest(other))
    k.verify("A. other data inserted, the digest of the data", False, x.encode(), **digest(document))
    x.content = [der(0xa0, der(0x04, document))]
    k.verify("A. the same data inserted", True, x.encode())

def part_b(k, attached):
    x = Cms(attached)
    k.verify("B. the parts put together again", True, x.encode())
    x.type = OID_DIGESTED_DATA
    k.verify("B. another eContentType", False, x.encode())

def part_c(k, document, attached):
    values = {CONTENT_TYPE: (OID_DATA, OID_DIGESTED_DATA), MESSAGE_DIGEST: (der(0x04, sha256(document)), der(0x04, bytes(32)))}
    def signed(attrs):
        x = Cms(attached)
        x.attrs = sorted([a for a in x.attrs if children(a)[0][1] not in values] + attrs)
        x.signature = der(0x04, k.sign(der(0x31, *x.attrs)))
        return x.encode()
    single = {oid: der(0x30, oid, der(0x31, v[0])) for oid, v in values.items()}
    k.verify("C. one attribute of each type", True, signed(list(single.values())))
    for name, oid in (("content-type", CONTENT_TYPE), ("message-digest", MESSAGE_DIGEST)):
        good, bad = values[oid]
        rest = [v for o, v in single.items() if o != oid]
        k.verify("C. %s twice, another value" % name, False, signed(rest + [single[oid], der(0x30, oid, der(0x31, bad))]))
        k.verify("C. %s twice, the same value" % name, False, signed(rest + [single[oid], single[oid]]))
        k.verify("C. %s with two values" % name, False, signed(rest + [der(0x30, oid, der(0x31, *sorted((good, bad))))]))

DS, XADES, EXC_C14N = "http://www.w3.org/2000/09/xmldsig#", "http://uri.etsi.org/01903/v1.3.2#", "http://www.w3.org/2001/10/xml-exc-c14n#"
def digest_of(data, ns=""):
    return '<ds:DigestMethod%s Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod><ds:DigestValue%s>%s</ds:DigestValue>' % (ns, ns, b64(sha256(data)))
def reference(uri, data, kind="", transform=EXC_C14N):
    return '<ds:Reference%s URI="%s">%s%s</ds:Reference>' % (' Type="%s"' % kind if kind else "", uri,
        '<ds:Transforms><ds:Transform Algorithm="%s"></ds:Transform></ds:Transforms>' % transform if transform else "", digest_of(data))

def xades(k, references, objects):
    """Підпис ENVELOPING; усі елементи записано так, як їх дає канонізація."""
    props = ('<xades:SignedProperties xmlns:xades="%s" Id="props"><xades:SignedSignatureProperties><xades:SigningTime>2026-12-28T12:00:00Z</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest>%s'
             '</xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties></xades:SignedProperties>') % (XADES, digest_of(k.cert, ' xmlns:ds="%s"' % DS))
    info = ('<ds:SignedInfo xmlns:ds="%s"><ds:CanonicalizationMethod Algorithm="%s"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"></ds:SignatureMethod>%s%s</ds:SignedInfo>'
            % (DS, EXC_C14N, references, reference("#props", props.encode(), "http://uri.etsi.org/01903#SignedProperties")))
    value = b"".join(int.from_bytes(x[0], "big").to_bytes(32, "big") for x in children(k.sign(info.encode())))
    return ('<ds:Signature xmlns:ds="%s" Id="sig">%s<ds:SignatureValue>%s</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>%s'
            '<ds:Object><xades:QualifyingProperties xmlns:xades="%s" Target="#sig">%s</xades:QualifyingProperties></ds:Object></ds:Signature>' % (DS, info, b64(value), b64(k.cert), objects, XADES, props)).encode()

def part_d(k):
    kind, file, other = DS + "Manifest", b"The file", b"Another file"
    data = '<ds:Object xmlns:ds="%s" Id="data">The data</ds:Object>' % DS
    def signed(refs, objects=data, manifest_id="manifest", uri="#manifest", transform=EXC_C14N):
        manifest = '<ds:Manifest xmlns:ds="%s" Id="%s">%s</ds:Manifest>' % (DS, manifest_id, refs)
        return xades(k, reference(uri, manifest.encode(), kind, transform), "<ds:Object>%s</ds:Object>%s" % (manifest, objects))
    inner, outer = reference("#data", data.encode()), reference("file.bin", file, transform=None)
    x = signed(inner)
    k.verify("D. data in the signature", True, x)
    k.verify("D. changed data in the signature", False, x.replace(b">The data<", b">Any data<"))
    k.verify("D. a wrong digest in the manifest", False, signed(reference("#data", b"")))
    x = signed(inner + outer)
    k.verify("D. a file", True, x, references=[{"uri": "file.bin", "bytes": b64(file)}])
    k.verify("D. a file, one by content", True, x, content=b64(file))
    k.verify("D. another file", False, x, references=[{"uri": "file.bin", "bytes": b64(other)}])
    k.verify("D. a file that is not given", False, x)
    k.verify("D. a manifest in a manifest", False, signed(reference("#data", data.encode(), kind)))
    r = k.c.call("VERIFY", signature={"bytes": b64(x), "content": b64(file)}, options={"validationType": "FULL"})[2]
    refs = [(y["uri"], y["scope"], y.get("inManifest", False), y["status"]) for y in r["signatureInfos"][0]["references"]]
    k.c.chk("D. the references in the answer", refs == [("#manifest", "ELEMENT", False, "VALID"), ("#data", "ELEMENT", True, "VALID"), ("file.bin", "EXTERNAL", True, "VALID")], refs)

def part_e(k, document, attached, detached):
    long_version = der(0x02, b"\x01" + bytes(8))
    def statuses(signature, policy, data):
        options = {"validationType": "FULL"} if policy == "FULL" else {"validationType": "FULL-ETSI", "validationPolicy": policy}
        e, s, r = k.c.call("VERIFY", signature=dict({"bytes": b64(signature)}, **data), options=options)
        got = [x["status"] for x in r.get("signatureInfos", [])] or [x["signatureValidationStatus"]["mainIndication"] for x in r.get("signatureValidationReports", [])]
        return got, "%d %s %s" % (e, s, json.dumps(r))
    for name, source, data in (("attached", attached, {}), ("detached", detached, {"content": b64(document)})):
        x = Cms(source)
        info = lambda version: der(0x30, version, *x.info[1:], der(0xa0, *x.attrs), x.alg, x.signature, *x.unsigned)
        signed = lambda *infos, version=x.version: der(0x30, x.oid, der(0xa0, der(0x30, version, x.digests, der(0x30, x.type, *x.content), *x.certs, der(0x31, *infos))))
        for policy in ("FULL", "UkraineDefault", "EtsiStrict"):
            valid = "TOTAL-VALID" if policy == "FULL" else "TOTAL-PASSED"
            got, why = statuses(signed(info(long_version)), policy, data)
            k.c.chk("E. %s, the version of the SignerInfo of nine octets: not processed, %s" % (name, policy), got == ["INDETERMINATE"] and "INVALID_STRUCT_VERSION" in why, why[:200])
            got, why = statuses(signed(info(x.info[0]), info(long_version)), policy, data)
            k.c.chk("E. %s, such a SignerInfo beside a valid one: the valid one is verified, %s" % (name, policy), got == [valid, "INDETERMINATE"] and "INVALID_STRUCT_VERSION" in why, why[:200])
            got, why = statuses(signed(info(x.info[0]), version=long_version), policy, data)
            k.c.chk("E. %s, the version of the SignedData of nine octets: INVALID_STRUCT_VERSION, %s" % (name, policy), got == [] and " INVALID_STRUCT_VERSION " in why, why[:200])

def main():
    a = argparse.ArgumentParser(description="Forged signatures")
    a.add_argument("--lib", required=True); a.add_argument("--pki", default=os.path.join(HERE, "..", "data", "pki"))
    a.add_argument("--openssl", default="openssl"); a.add_argument("--verbose", action="store_true")
    a = a.parse_args()
    c = Ctx(a.lib, a.openssl, a.verbose)
    k = Check(c, a.pki)
    document, attached, detached = k.read("signatures/content.txt"), k.read("signatures/%s-cades-bes.p7s" % KEY), k.read("signatures/%s-cades-bes-detached.p7s" % KEY)
    part_a(k, document, attached, detached)
    part_b(k, attached)
    part_c(k, document, attached)
    part_d(k)
    part_e(k, document, attached, detached)
    c.call("DEINIT")
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    sys.exit(1 if c.failed else 0)

if __name__ == "__main__": main()
