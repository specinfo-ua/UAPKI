#!/usr/bin/env python3
"""
Підписи CMS і CAdES: геші поруч з підписом SHAKE, атрибут CMSAlgorithmProtection, призначення ключа підписувача, nonce OCSP.

  A. Геш вмісту SHAKE (Ed448: RFC 8419, 2.3 і 3.1; SLH-DSA-SHAKE: RFC 9814, розділ 4). digestAlgorithm - id-shake256-len
     з параметром 512 для Ed448, id-shake128 або id-shake256 без параметрів для SLH-DSA. Усе, що обчислюється поруч з
     підписом - геш сертифіката в signing-certificate-v2, відбитки позначок часу вмісту, підпису й архівної, індекс
     ats-hash-index-v3 (EN 319 122-1, 5.2.8, 5.3, 5.5.2, 5.5.3) - має SHA3-256 замість SHAKE128 і SHA3-512 замість SHAKE256.
     Інші алгоритми - як були. VERIFY приймає й Ed448 з id-shake256 без параметрів. Архівна позначка підпису з SHAKE
     потребує самого вмісту (5.5.3, крок 2); позначка вмісту у два проходи - теж.
  B. CMSAlgorithmProtection (RFC 6211, розділ 2; RFC 9882, розділ 4; RFC 9814, розділ 5) є в підписах ML-DSA і SLH-DSA,
     повторює digestAlgorithm і signatureAlgorithm, підписані атрибути впорядковані за DER; в інших підписах його немає;
     другий такий атрибут від застосунку - відмова. OpenSSL такі підписи перевіряє.
  C. Сертифікат з призначенням ключа id-kp-timeStamping або id-kp-OCSPSigning (RFC 5280, 4.2.1.12) документів не
     підписує: SIGN, BUILD_CMS_2PASS і XAdES відмовляють, VERIFY дає INDETERMINATE із зауваженням. Ключ служби позначок
     підписує TSTInfo (RFC 3161, 2.3), окрема позначка часу проходить VERIFY. Інші призначення підписувача не обмежують.
  D. INIT без ocsp.nonceLen: nonce запиту OCSP має 32 октети (RFC 9654, 2.1); задана довжина і 0 - як задано.
  E. Геш вмісту, якого вимагає алгоритм підпису. SHAKE256 з виходом 512 бітів запит називає id-shake256 або
     id-shake256-len (RFC 8419, 2.3): DIGEST, SIGN, VERIFY з isDigest і BUILD_CMS_2PASS приймають обидва, відповіді
     називають id-shake256. Ed25519 підписує лише з SHA-512, Ed448 - лише з SHAKE256 (RFC 8419, 2.3 і 3.1); у два
     проходи діє й мінімальна довжина гешу SLH-DSA (RFC 9814, розділ 4). Інакше - INVALID_PARAMETER.

    python3 crosscheck-cms-attrs.py --lib <libuapki> [--openssl <openssl>] [--pki <каталог>] [--verbose] [A] [B] [C] [D] [E]

Мережа не потрібна: служби - на 127.0.0.1. Код завершення 0, якщо немає жодної розбіжності.
"""
import argparse, base64, hashlib, importlib, os, shutil, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(HERE, "..", "pki"))
from crosscheck import Ctx, b64
import pkikit as pk, tsa
cp = importlib.import_module("crosscheck-pki")
cs = importlib.import_module("crosscheck-sign")

DATA = b"UAPKI cross-check"
SHA256, SHA512, SHA3_256, SHA3_512 = "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.3", "2.16.840.1.101.3.4.2.8", "2.16.840.1.101.3.4.2.10"
SHAKE128, SHAKE256, SHAKE256_LEN = "2.16.840.1.101.3.4.2.11", "2.16.840.1.101.3.4.2.12", "2.16.840.1.101.3.4.2.18"
CONTENT_TS, SIGNATURE_TS, ARCHIVE_TS, HASH_INDEX = "1.2.840.113549.1.9.16.2.20", "1.2.840.113549.1.9.16.2.14", "0.4.0.1733.2.4", "0.4.0.19122.1.5"
SIGNING_CERT, PROTECTION, TST_INFO, ECDSA_SHA256 = "1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.52", "1.2.840.113549.1.9.16.1.4", "1.2.840.10045.4.3.2"
WARN_PURPOSE = "THE KEY PURPOSE OF THE SIGNER CERTIFICATE IS TIME-STAMPING OR OCSP SIGNING"
SHAKE256_512 = pk.seq(pk.oid(SHAKE256_LEN), pk.integer(512))
#  Ключ: digestAlgorithm і геш усього, що поруч з підписом
SHAKE_KEYS = (("ed448", SHAKE256_512, SHA3_512), ("slh-dsa-shake-128f", pk.seq(pk.oid(SHAKE128)), SHA3_256), ("slh-dsa-shake-256f", pk.seq(pk.oid(SHAKE256)), SHA3_512))
OTHER_KEYS = (("ecdsa-p256", pk.seq(pk.oid(SHA256)), SHA256), ("ed25519", pk.seq(pk.oid(SHA512)), SHA512), ("slh-dsa-sha2-128f", pk.seq(pk.oid(SHA256)), SHA256))

def signed_data(cms): return pk.children(pk.children(pk.children(cms)[1])[0])
def signer_info(cms): return pk.children(pk.children(signed_data(cms)[-1])[0])
def attributes(fields, tag):
    """{тип: [значення]} підписаних (0xa0) або непідписаних (0xa1) атрибутів"""
    found = {}
    for x in fields:
        if x[0] == tag:
            for a in pk.children(x): found.setdefault(pk.children(a)[0], []).extend(pk.children(pk.children(a)[1]))
    return found
def imprint_algo(token):
    """Ідентифікатор геш-алгоритму відбитка позначки часу"""
    info = pk.children(pk.children(pk.children(signed_data(token)[2])[1])[0])[0]
    return pk.children(pk.children(pk.children(info)[2])[0])[0]
def describe(cms):
    """digestAlgorithm, геш ESSCertIDv2 і геші відбитків позначок підпису"""
    fields = signer_info(cms); signed, unsigned = attributes(fields, 0xa0), attributes(fields, 0xa1)
    found = {"digest": fields[2], "signed": signed, "ordered": [x for x in fields if x[0] == 0xa0] == [pk.der(0xa0, *sorted(pk.children(x))) for x in fields if x[0] == 0xa0]}
    if pk.oid(SIGNING_CERT) in signed:
        ess = pk.children(pk.children(pk.children(signed[pk.oid(SIGNING_CERT)][0])[0])[0])
        found["ess"] = pk.children(ess[0])[0] if ess[0][0] == 0x30 else pk.oid(SHA256)
    for name, source, o in (("content", signed, CONTENT_TS), ("signature", unsigned, SIGNATURE_TS), ("archive", unsigned, ARCHIVE_TS)):
        if pk.oid(o) in source: found[name] = imprint_algo(source[pk.oid(o)][-1])
    if pk.oid(ARCHIVE_TS) in unsigned:
        index = attributes(signer_info(unsigned[pk.oid(ARCHIVE_TS)][-1]), 0xa1)[pk.oid(HASH_INDEX)][0]
        found["index"] = pk.children(pk.children(index)[0])[0]
    return found
def rebuild(d, old, new):
    """Те саме кодування, де кожне входження old замінено на new"""
    if d == old: return new
    return pk.der(d[0], *[rebuild(x, old, new) for x in pk.children(d)]) if d[0] & 0x20 else d
def verify(c, sig, content=None, kind="FULL"):
    q = {"bytes": b64(sig)}
    if content is not None: q["content"] = b64(content)
    e, s, r = c.call("VERIFY", signature=q, options={"validationType": kind})
    return r["signatureInfos"][0] if e == 0 else {"status": "%d %s" % (e, s)}
def stamps(info): return [info[x]["statusDigest"] for x in ("contentTS", "signatureTS", "archiveTS") if info.get(x)]

def part_a(c, k):
    def sign(fmt, detached=False, **params):
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": fmt, "includeCert": True, "includeTime": True, "detachedData": detached}, **params),
                         dataTbs=[{"id": "0", "bytes": b64(DATA)}])
        return s, base64.b64decode(r["signatures"][0]["bytes"]) if e == 0 else None
    for name, digest, aux in SHAKE_KEYS + OTHER_KEYS:
        k.open(k.certs[name]); aux = pk.oid(aux)
        for fmt, detached, params, parts in (("CMS", False, {}, []), ("CAdES-BES", True, {}, ["ess"]), ("CAdES-T", True, {"includeContentTS": True}, ["ess", "content", "signature"]),
                                             ("CAdES-B-LTA", False, {}, ["ess", "signature", "archive", "index"]), ("CAdES-B-LTA", True, {}, ["ess", "signature", "archive", "index"])):
            what = "%s, %s%s" % (name, fmt, " detached" if detached else "")
            s, sig = sign(fmt, detached, **params)
            if not c.chk(what + ": signed", sig, s): continue
            found = describe(sig)
            c.chk(what + ": digestAlgorithm", found["digest"] == digest and pk.children(signed_data(sig)[1]) == [digest], found["digest"].hex())
            c.chk(what + ": the hashes beside the signature", [found.get(x) for x in parts] == [aux] * len(parts), {x: found.get(x, b"").hex() for x in parts})
            info = verify(c, sig, DATA if detached else None)
            c.chk(what + ": TOTAL-VALID", info.get("status") == "TOTAL-VALID" and stamps(info) == ["VALID"] * len([x for x in parts if x in ("content", "signature", "archive")]), "%s %s" % (info.get("status"), stamps(info)))
    #  Ed448 з id-shake256 без параметрів: digestAlgorithm підписом не охоплено
    k.open(k.certs["ed448"]); s, sig = sign("CMS")
    old = rebuild(sig, SHAKE256_512, pk.seq(pk.oid(SHAKE256)))
    c.chk("Ed448 with id-shake256: TOTAL-VALID", old != sig and SHAKE256_512 not in old and verify(c, old).get("status") == "TOTAL-VALID", verify(c, old).get("status"))
    wrong = rebuild(sig, SHAKE256_512, pk.seq(pk.oid(SHAKE256_LEN), pk.integer(256)))
    c.chk("Ed448 with id-shake256-len of 256 bits: not valid", verify(c, wrong).get("status") != "TOTAL-VALID", verify(c, wrong).get("status"))
    #  AUGMENT_CMS: позначка підпису - SHA-3; архівній потрібен сам вміст
    s, sig = sign("CAdES-BES", True)
    e, s, r = c.call("AUGMENT_CMS", signature={"bytes": b64(sig), "content": b64(DATA)}, signatureFormat="CAdES-T")
    if c.chk("Ed448, AUGMENT_CMS to CAdES-T", e == 0, "%d %s" % (e, s)):
        found = describe(base64.b64decode(r["bytes"])); c.chk("Ed448, AUGMENT_CMS to CAdES-T: the imprint", found.get("signature") == pk.oid(SHA3_512), found.get("signature", b"").hex())
    s, sig = sign("CAdES-B-LT", True); shake = hashlib.shake_256(DATA).digest(64)
    e, s, r = c.call("AUGMENT_CMS", signature={"bytes": b64(sig), "content": b64(DATA)}, signatureFormat="CAdES-B-LTA")
    if c.chk("Ed448, AUGMENT_CMS of CAdES-B-LT to CAdES-B-LTA with the content", e == 0, "%d %s" % (e, s)):
        lta = base64.b64decode(r["bytes"]); found = describe(lta); info = verify(c, lta, DATA)
        c.chk("Ed448, AUGMENT_CMS to CAdES-B-LTA: the imprint and the index", found.get("archive") == found.get("index") == pk.oid(SHA3_512), found.get("archive", b"").hex())
        c.chk("Ed448, AUGMENT_CMS to CAdES-B-LTA: TOTAL-VALID", info.get("status") == "TOTAL-VALID" and stamps(info) == ["VALID", "VALID"], "%s %s" % (info.get("status"), stamps(info)))
    e, s, r = c.call("AUGMENT_CMS", signature={"bytes": b64(sig), "content": b64(shake), "isDigest": True}, signatureFormat="CAdES-B-LTA")
    c.chk("Ed448, AUGMENT_CMS to CAdES-B-LTA with the hash of the content: refused", s == "CONTENT_NOT_PRESENT", "%d %s" % (e, s))
    e, s, r = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHAKE256, "messageDigest": b64(shake), "certId": k.certs["ed448"]["certId"], "includeSigningCert": True, "includeContentTS": True})
    c.chk("Ed448, a content time-stamp in two passes: refused", s == "CONTENT_NOT_PRESENT", "%d %s" % (e, s))
    #  Вміст задано гешем: позначка від підпису є, позначки від даних і архівної зробити немає з чого
    def sign_digest(fmt, **params):
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": fmt, "includeCert": True, "includeTime": True}, **params), dataTbs=[{"id": "0", "bytes": b64(shake), "isDigest": True}])
        return s, base64.b64decode(r["signatures"][0]["bytes"]) if e == 0 else None
    s, sig = sign_digest("CAdES-T")
    if c.chk("Ed448, the content is given by its hash, CAdES-T: signed", sig, s):
        info = verify(c, sig, DATA); c.chk("Ed448, the content is given by its hash, CAdES-T: TOTAL-VALID", info.get("status") == "TOTAL-VALID" and stamps(info) == ["VALID"], "%s %s" % (info.get("status"), stamps(info)))
    for fmt, params in (("CAdES-T", {"includeContentTS": True}), ("CAdES-B-LTA", {})):
        s, sig = sign_digest(fmt, **params)
        c.chk("Ed448, the content is given by its hash, %s%s: refused" % (fmt, " with a content time-stamp" if params else ""), sig is None and s == "CONTENT_NOT_PRESENT", s or "signed")
    #  У два проходи: архівна позначка - лише з вмістом у другому проході
    cert_id = k.certs["ed448"]["certId"]
    e, s, r = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHAKE256, "messageDigest": b64(shake), "certId": cert_id, "includeSigningCert": True, "includeTime": True})
    if c.chk("Ed448, two passes: step 1", e == 0, "%d %s" % (e, s)):
        tbs = r["step1"]["bytes"]
        value = c.call("SIGN", signParams={"signatureFormat": "RAW"}, dataTbs=[{"id": "0", "bytes": tbs}])[2]["signatures"][0]["bytes"]
        step2 = {"bytes": tbs, "signatureFormat": "CAdES-B-LTA", "signAlgo": "1.3.101.113", "signBytes": value, "digestAlgo": SHAKE256, "certId": cert_id, "includeCert": True}
        e, s, r = c.call("BUILD_CMS_2PASS", step2=step2)
        c.chk("Ed448, two passes, CAdES-B-LTA without the content: refused", s == "CONTENT_NOT_PRESENT", "%d %s" % (e, s))
        e, s, r = c.call("BUILD_CMS_2PASS", step2=dict(step2, contentBytes=b64(DATA)))
        if c.chk("Ed448, two passes, CAdES-B-LTA with the content", e == 0, "%d %s" % (e, s)):
            lta = base64.b64decode(r["step2"]["bytes"]); found = describe(lta); info = verify(c, lta)
            c.chk("Ed448, two passes, CAdES-B-LTA: the hashes beside the signature", [found.get(x) for x in ("ess", "signature", "archive", "index")] == [pk.oid(SHA3_512)] * 4, found.get("archive", b"").hex())
            c.chk("Ed448, two passes, CAdES-B-LTA: TOTAL-VALID", info.get("status") == "TOTAL-VALID" and stamps(info) == ["VALID", "VALID"], "%s %s" % (info.get("status"), stamps(info)))
    #  ML-DSA з "digestAlgo" SHAKE256 (RFC 9882, 3.3): id-shake256 без параметрів, поруч - SHA3-512
    k.open(k.certs["ml-dsa-65"]); s, sig = sign("CAdES-T", False, digestAlgo=SHAKE256)
    if c.chk("ml-dsa-65 with SHAKE256, CAdES-T: signed", sig, s):
        found = describe(sig); info = verify(c, sig)
        c.chk("ml-dsa-65 with SHAKE256, CAdES-T: digestAlgorithm and the hashes beside the signature", found["digest"] == pk.seq(pk.oid(SHAKE256)) and found.get("ess") == found.get("signature") == pk.oid(SHA3_512), found["digest"].hex())
        c.chk("ml-dsa-65 with SHAKE256, CAdES-T: TOTAL-VALID", info.get("status") == "TOTAL-VALID" and stamps(info) == ["VALID"], "%s %s" % (info.get("status"), stamps(info)))

def part_b(c, k, wd):
    def sign(fmt, attrs=None, **params):
        doc = {"id": "0", "bytes": b64(DATA)}
        if attrs: doc["signedAttributes"] = attrs
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": fmt, "includeCert": True, "detachedData": False}, **params), options={"ignoreCertStatus": True}, dataTbs=[doc])
        return "%d %s" % (e, s), base64.b64decode(r["signatures"][0]["bytes"]) if e == 0 else None
    for name in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128f", "slh-dsa-shake-128f", "slh-dsa-shake-256f"):
        k.open(k.certs[name])
        for fmt in ("CMS", "CAdES-BES"):
            what = "%s, %s" % (name, fmt); s, sig = sign(fmt)
            if not c.chk(what + ": signed", sig, s): continue
            fields = signer_info(sig); found = describe(sig); values = found["signed"].get(pk.oid(PROTECTION), [])
            want = pk.seq(fields[2], pk.der(0xa1, *pk.children(fields[4])))
            c.chk(what + ": one CMSAlgorithmProtection with the algorithms of the SignerInfo", values == [want], [x.hex() for x in values])
            c.chk(what + ": the signed attributes are in the order of DER", found["ordered"])
            c.chk(what + ": TOTAL-VALID", verify(c, sig).get("status") == "TOTAL-VALID", verify(c, sig).get("status"))
            if c.version < (3, 5): c.skip(what + ": OpenSSL", "no ML-DSA and SLH-DSA before OpenSSL 3.5"); continue
            path = os.path.join(wd, "signature.p7s")
            with open(path, "wb") as f: f.write(sig)
            rc, out = c.ossl("cms", "-verify", "-inform", "DER", "-in", path, "-noverify", "-out", os.devnull)
            c.chk(what + ": OpenSSL verifies the signature", rc == 0, out[-200:])
            other = rebuild(sig, want, pk.seq(pk.seq(pk.oid(SHA3_512)), pk.der(0xa1, *pk.children(fields[4]))))
            c.chk(what + ": another algorithm in the attribute - not valid", verify(c, other).get("status") != "TOTAL-VALID", verify(c, other).get("status"))
        if name == "ml-dsa-65":
            s, sig = sign("CMS", [{"type": PROTECTION, "bytes": b64(want)}])
            c.chk("ml-dsa-65: a second CMSAlgorithmProtection of the application is refused", sig is None and s == cs.ERR_ATTRIBUTE, s)
            e, s, r = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA512, "messageDigest": b64(hashlib.sha512(DATA).digest()), "certId": k.certs[name]["certId"], "includeSigningCert": True})
            if c.chk("ml-dsa-65, two passes: step 1", e == 0, "%d %s" % (e, s)):
                attrs = attributes([b"\xa0" + base64.b64decode(r["step1"]["bytes"])[1:]], 0xa0)
                c.chk("ml-dsa-65, two passes: CMSAlgorithmProtection", attrs.get(pk.oid(PROTECTION)) == [want], [x.hex() for x in attrs.get(pk.oid(PROTECTION), [])])
    for name in ("ecdsa-p256", "ed448", "ed25519", "rsa-2048", "dstu4145-m257"):
        k.open(k.certs[name]); s, sig = sign("CAdES-BES")
        c.chk("%s: no CMSAlgorithmProtection" % name, sig and pk.oid(PROTECTION) not in describe(sig)["signed"], s)
    k.open(k.certs["ecdsa-p256"]); own = pk.seq(pk.seq(pk.oid(SHA256)), pk.der(0xa1, pk.oid(ECDSA_SHA256)))
    s, sig = sign("CAdES-BES", [{"type": PROTECTION, "bytes": b64(own)}], signAlgo=ECDSA_SHA256)
    c.chk("ecdsa-p256: CMSAlgorithmProtection of the application is signed", sig and describe(sig)["signed"].get(pk.oid(PROTECTION)) == [own] and verify(c, sig).get("status") == "TOTAL-VALID", s)

def part_c(c, k, lib, wd):
    def sign(fmt, content_type=None, **params):
        doc = dict({"id": "0", "bytes": b64(b"<a/>" if fmt[0] == "X" else DATA)}, **({"type": content_type} if content_type else {}))
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": fmt, "detachedData": False}, **params), options={"ignoreCertStatus": True}, dataTbs=[doc])
        return s, base64.b64decode(r["signatures"][0]["bytes"]) if e == 0 else None
    x = k.certs["tsa"]; k.open(x)
    for fmt in ("CAdES-BES", "XAdES-B-B"):
        s, sig = sign(fmt); c.chk("the key of a TSA, %s of a document: refused" % fmt, sig is None and s == "INVALID_KEY_USAGE", s or "signed")
    s, sig = sign("CMS", includeCert=True); c.chk("the key of a TSA, CMS of a document with the certificate: refused", sig is None and s == "INVALID_KEY_USAGE", s or "signed")
    for fmt in ("CMS", "CAdES-BES"):
        s, sig = sign(fmt, TST_INFO, includeCert=True)
        if c.chk("the key of a TSA, %s of TSTInfo: signed" % fmt, sig, s):
            info = verify(c, sig, kind="CHAIN"); c.chk("the key of a TSA, %s of TSTInfo: TOTAL-VALID" % fmt, info.get("status") == "TOTAL-VALID", info.get("status"))
    #  Підпис без сертифіката: SIGN застосовує правило, коли знає сертифікат ключа; не знає - підписує, а VERIFY знаходить
    #  сертифікат за ідентифікатором ключа
    s, sig = sign("CMS"); c.chk("the key of a TSA, CMS of a document without the certificate, the certificate is known: refused", sig is None and s == "INVALID_KEY_USAGE", s or "signed")
    c.call("REMOVE_CERT", certId=x["certId"]); s, sig = sign("CMS"); c.call("ADD_CERT", certificates=[b64(k.read(x["cert"]))])
    if c.chk("the key of a TSA, CMS of a document without the certificate, the certificate is not known: signed", sig, s):
        info = verify(c, sig, kind="CHAIN")
        c.chk("the key of a TSA, CMS of a document: INDETERMINATE with the warning", info.get("status") == "INDETERMINATE" and WARN_PURPOSE in info.get("warnings", []), "%s %s" % (info.get("status"), info.get("warnings")))
    digest = b64(hashlib.sha256(DATA).digest())
    e, s, _ = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": digest, "certId": x["certId"], "includeSigningCert": True})
    c.chk("the key of a TSA, two passes of a document: refused", s == "INVALID_KEY_USAGE", "%d %s" % (e, s))
    e, s, _ = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": digest, "certId": x["certId"], "includeSigningCert": True, "contentType": TST_INFO})
    c.chk("the key of a TSA, two passes of TSTInfo: step 1", e == 0, "%d %s" % (e, s))
    #  Другий прохід CMS з keyId без certId: правило діє, коли бібліотека знає сертифікат ключа, як у SIGN
    sign_algo = c.call("SELECT_KEY", id=x["keyId"])[2]["signAlgo"][0]
    def second_pass(content_type=None):
        e, s, r = c.call("BUILD_CMS_2PASS", step1=dict({"digestAlgo": SHA256, "messageDigest": digest}, **({"contentType": content_type} if content_type else {})))
        if e != 0: return "step 1: " + s
        tbs = r["step1"]["bytes"]; value = c.call("SIGN", signParams={"signatureFormat": "RAW"}, dataTbs=[{"id": "0", "bytes": tbs}])[2]["signatures"][0]["bytes"]
        return c.call("BUILD_CMS_2PASS", step2={"bytes": tbs, "signatureFormat": "CMS", "signAlgo": sign_algo, "signBytes": value, "digestAlgo": SHA256, "keyId": x["keyId"]})[1]
    s = second_pass(); c.chk("the key of a TSA, the second pass of a document by keyId, the certificate is known: refused", s == "INVALID_KEY_USAGE", s or "signed")
    s = second_pass(TST_INFO); c.chk("the key of a TSA, the second pass of TSTInfo by keyId, the certificate is known: signed", s == "", s)
    c.call("REMOVE_CERT", certId=x["certId"]); s = second_pass(); c.call("ADD_CERT", certificates=[b64(k.read(x["cert"]))])
    c.chk("the key of a TSA, the second pass of a document by keyId, the certificate is not known: signed", s == "", s)
    c.call("CLOSE")

    #  Сертифікати pkikit: VERIFY підписів, зроблених поза бібліотекою
    #  Друга конфігурація - у копії бібліотеки
    path = os.path.join(wd, "second" + os.path.splitext(lib)[1]); shutil.copy(lib, path)
    v = Ctx(path, c.openssl, False); root = pk.Cert("P-Root", kind="ca")
    e, s, _ = v.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(root.der)]})
    if e != 0: raise RuntimeError("INIT: %d %s" % (e, s))
    server_auth, kp_tsa, kp_ocsp, carrier = "1.3.6.1.5.5.7.3.1", pk.EKU_TSA, pk.EKU_OCSP, "1.2.804.2.1.1.1.3.9"
    for what, extra, valid in (("no key purposes", [], True), ("id-kp-timeStamping", [pk.EKU(kp_tsa, critical=True)], False), ("id-kp-OCSPSigning", [pk.EKU(kp_ocsp)], False),
                               ("another key purpose", [pk.EKU(server_auth, carrier)], True), ("id-kp-timeStamping and another one", [pk.EKU(carrier, kp_tsa)], False),
                               ("id-kp-OCSPSigning and another one", [pk.EKU(kp_ocsp, carrier)], False)):
        cert = pk.Cert("P-Signer " + what, root, extra=extra); sig = pk.Cades(cert, certs=[cert]).encode()
        for kind in ("CHAIN", "FULL-ETSI"):
            if kind == "CHAIN":
                info = verify(v, sig, kind=kind); got, warned = info.get("status"), WARN_PURPOSE in info.get("warnings", [])
                ok = (got == "TOTAL-VALID" and not warned) if valid else (got == "INDETERMINATE" and warned)
            else:
                e, s, r = v.call("VERIFY", signature={"bytes": b64(sig)}, options={"validationType": kind})
                got = r["signatureValidationReports"][0]["signatureValidationStatus"] if e == 0 else s; warned = WARN_PURPOSE in str(r)
                ok = (not warned) if valid else (got.get("mainIndication") == "INDETERMINATE" and "CHAIN_CONSTRAINTS_FAILURE" in str(got.get("subIndications")) and warned)
            v.chk("a signer with %s, %s: %s" % (what, kind, "not restricted" if valid else "INDETERMINATE with the warning"), ok, "%s %s" % (got, warned))
    service = pk.Cert("P-TSA", root, kind="tsa"); token = pk.time_stamp(service, 0, hashlib.sha256(DATA).digest())
    info = verify(v, token, kind="CHAIN")
    v.chk("a time-stamp token given as a document: TOTAL-VALID", info.get("status") == "TOTAL-VALID" and WARN_PURPOSE not in info.get("warnings", []), "%s %s" % (info.get("status"), info.get("warnings")))
    both = pk.Cert("P-TSA and OCSP", root, base=[pk.KU_SIGNER, pk.EKU(kp_tsa, kp_ocsp)]); fields, _ = pk.signer_info(both, TST_INFO, DATA, [pk.ess_cert_id(both)])
    info = verify(v, pk.signed_data(TST_INFO, DATA, [both.der], (), fields, ()), kind="CHAIN")
    v.chk("TSTInfo by a key of a TSA that is also of an OCSP responder: not restricted", WARN_PURPOSE not in info.get("warnings", []), "%s %s" % (info.get("status"), info.get("warnings")))
    responder = pk.Cert("P-OCSP", root, kind="ocsp"); fields, _ = pk.signer_info(responder, TST_INFO, DATA, [pk.ess_cert_id(responder)])
    info = verify(v, pk.signed_data(TST_INFO, DATA, [responder.der], (), fields, ()), kind="CHAIN")
    v.chk("TSTInfo by the key of an OCSP responder: INDETERMINATE with the warning", info.get("status") == "INDETERMINATE" and WARN_PURPOSE in info.get("warnings", []), "%s %s" % (info.get("status"), info.get("warnings")))
    c.passed += v.passed; c.failed += v.failed

def part_d(c):
    sv = cs.Fresh(); lengths = []; status = sv.status
    def recorded(request):
        _, nonce = pk.ocsp_request(request)
        #  Extension: extnValue - OCTET STRING з Nonce ::= OCTET STRING
        lengths.append(len(pk.children(nonce[0])[-1]) - 4 if nonce else 0)
        return status(request)
    sv.status = recorded
    for what, ocsp, want in (("no ocsp.nonceLen", None, 32), ("ocsp without nonceLen", {}, 32), ("nonceLen 16", {"nonceLen": 16}, 16), ("nonceLen 64", {"nonceLen": 64}, 64), ("nonceLen 0", {"nonceLen": 0}, 0)):
        c.call("DEINIT"); del lengths[:]
        e, s, r = c.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=False, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(sv.root.der)]},
                         **({} if ocsp is None else {"ocsp": ocsp}))
        c.chk("INIT, %s: the length %d is reported" % (what, want), e == 0 and r.get("ocsp", {}).get("nonceLen") == want, "%d %s %s" % (e, s, r.get("ocsp")))
        e, s, r = c.call("VERIFY_CERT", bytes=b64(sv.signer.der), validationType="OCSP")
        c.chk("INIT, %s: the nonce of the OCSP request has %d octets" % (what, want), e == 0 and lengths == [want], "%d %s %s" % (e, s, lengths))
    c.call("DEINIT")

def part_e(c, k):
    def sign(fmt, algo, detached=False):
        e, s, r = c.call("SIGN", signParams={"signatureFormat": fmt, "includeCert": True, "detachedData": detached, "digestAlgo": algo}, dataTbs=[{"id": "0", "bytes": b64(DATA)}])
        return s, r if e == 0 else None
    def two_passes(algo, sign_algo, cert_id=None, params=None, digest=None):
        """Помилка першого проходу, помилка другого проходу, підпис"""
        step1 = {"digestAlgo": algo, "messageDigest": b64(digest or shake), "includeSigningCert": bool(cert_id)}
        if cert_id: step1["certId"] = cert_id
        if params: step1["digestAlgoParams"] = b64(params)
        e, s, r = c.call("BUILD_CMS_2PASS", step1=step1)
        if e != 0: return s, None, None
        tbs = r["step1"]["bytes"]
        value = c.call("SIGN", signParams={"signatureFormat": "RAW"}, dataTbs=[{"id": "0", "bytes": tbs}])[2]["signatures"][0]["bytes"]
        step2 = {"bytes": tbs, "signatureFormat": "CAdES-BES" if cert_id else "CMS", "signAlgo": sign_algo, "signBytes": value, "digestAlgo": algo, "certId": k.certs[name]["certId"], "includeCert": True, "contentBytes": b64(DATA)}
        if params: step2["digestAlgoParams"] = b64(params)
        e, s, r = c.call("BUILD_CMS_2PASS", step2=step2)
        return "", s, base64.b64decode(r["step2"]["bytes"]) if e == 0 else None
    shake = hashlib.shake_256(DATA).digest(64); name = "ed448"; k.open(k.certs[name])
    for what, algo, params in (("id-shake256", SHAKE256, None), ("id-shake256-len", SHAKE256_LEN, None), ("id-shake256-len with 512", SHAKE256_LEN, pk.integer(512))):
        if not params:
            e, s, r = c.call("DIGEST", hashAlgo=algo, bytes=b64(DATA))
            c.chk("DIGEST with %s: SHAKE256 of 64 octets, named id-shake256" % what, e == 0 and r.get("hashAlgo") == SHAKE256 and r.get("bytes") == b64(shake), "%d %s %s" % (e, s, r))
            s, r = sign("CMS", algo, True)
            if c.chk("Ed448, SIGN with %s: signed" % what, r, s):
                sig = base64.b64decode(r["signatures"][0]["bytes"])
                c.chk("Ed448, SIGN with %s: digestAlgorithm is id-shake256-len, the answer names id-shake256" % what, describe(sig)["digest"] == SHAKE256_512 and r.get("digestAlgo") == SHAKE256, r.get("digestAlgo"))
                info = verify(c, sig, DATA)
                c.chk("Ed448, VERIFY of that: TOTAL-VALID, the answer names id-shake256", info.get("status") == "TOTAL-VALID" and info.get("digestAlgo") == SHAKE256, "%s %s" % (info.get("status"), info.get("digestAlgo")))
                e, s, r = c.call("MODIFY_CMS", bytes=b64(sig))
                named = (r.get("digestAlgorithms"), [x.get("digestAlgo") for x in r.get("signatureInfos", [])])
                c.chk("Ed448, MODIFY_CMS of that: the answer names id-shake256", e == 0 and named == ([SHAKE256], [SHAKE256]), "%d %s %s" % (e, s, named))
                e, s, r = c.call("VERIFY", signature={"bytes": b64(sig), "content": b64(DATA)}, options={"validationType": "FULL-ETSI"})
                named = [x.get("signersDocument", {}).get("digestAlgAndValue", {}).get("digestMethod") for x in r.get("signatureValidationReports", [])] if e == 0 else s
                c.chk("Ed448, the FULL-ETSI report of that: signersDocument names id-shake256", named == [SHAKE256], named)
                for content, status in ((shake, "TOTAL-VALID"), (hashlib.shake_256(b"other").digest(64), "TOTAL-FAILED")):
                    e, s, r = c.call("VERIFY", signature={"bytes": b64(sig), "content": b64(content), "isDigest": True, "digestAlgo": algo}, options={"validationType": "FULL"})
                    got = r["signatureInfos"][0]["status"] if e == 0 else "%d %s" % (e, s)
                    c.chk("Ed448, VERIFY with the hash named %s: %s" % (what, status), got == status, got)
        first, second, sig = two_passes(algo, "1.3.101.113", k.certs[name]["certId"], params)
        if c.chk("Ed448, two passes with %s: signed" % what, sig, "%s %s" % (first, second)):
            c.chk("Ed448, two passes with %s: id-shake256-len, TOTAL-VALID" % what, describe(sig)["digest"] == SHAKE256_512 and verify(c, sig).get("status") == "TOTAL-VALID", verify(c, sig).get("status"))
    first, second, sig = two_passes(SHAKE256_LEN, "1.3.101.113", None, pk.integer(256))
    c.chk("two passes with id-shake256-len of 256 bits: refused", first == "UNSUPPORTED_ALG", first or "step 1 is done")
    #  Геш, якого алгоритм підпису не дозволяє
    for name, sign_algo, algos in (("ed25519", "1.3.101.112", (SHA256, SHA3_512, SHAKE256)), ("ed448", "1.3.101.113", (SHA512, SHA3_512, SHAKE128)),
                                   ("slh-dsa-sha2-256f", k.certs.get("slh-dsa-sha2-256f", {}).get("keyAlgo"), (SHA256,))):
        if name not in k.certs: c.skip(name, "no such key in the test PKI"); continue
        k.open(k.certs[name]); sign_algo = sign_algo or c.call("SELECT_KEY", id=k.certs[name]["keyId"])[2]["signAlgo"][0]
        for algo in algos:
            digest = c.call("DIGEST", hashAlgo=algo, bytes=b64(DATA))[2]["bytes"]; digest = base64.b64decode(digest)
            for fmt in ("CMS", "CAdES-BES"):
                s, r = sign(fmt, algo); c.chk("%s, SIGN %s with the digest %s: INVALID_PARAMETER" % (name, fmt, algo), r is None and s == "INVALID_PARAMETER", s or "signed")
            first, second, sig = two_passes(algo, sign_algo, k.certs[name]["certId"], digest=digest)
            c.chk("%s, two passes with the digest %s, the certificate is named: step 1 gives INVALID_PARAMETER" % (name, algo), first == "INVALID_PARAMETER", first or "step 1 is done")
            first, second, sig = two_passes(algo, sign_algo, digest=digest)
            c.chk("%s, two passes with the digest %s: step 2 gives INVALID_PARAMETER" % (name, algo), first == "" and second == "INVALID_PARAMETER", "%s, %s" % (first or "step 1 is done", second or "signed"))

def main():
    p = argparse.ArgumentParser(description="CMS and CAdES: hashes beside a SHAKE signature, CMSAlgorithmProtection, key purposes of the signer, the OCSP nonce")
    p.add_argument("--lib", required=True); p.add_argument("--openssl", default="openssl"); p.add_argument("--pki", default=tsa.PKI); p.add_argument("--verbose", action="store_true")
    p.add_argument("parts", nargs="*")
    a = p.parse_args(); parts = a.parts or ["A", "B", "C", "D", "E"]
    c = Ctx(a.lib, a.openssl, a.verbose)
    process, url = tsa.start(a.lib, a.pki)
    try:
        k = cp.Check(c, a.pki, url)
        if "A" in parts: part_a(c, k)
        if "E" in parts: part_e(c, k)
        with tempfile.TemporaryDirectory() as wd:
            if "B" in parts: part_b(c, k, wd)
            if "C" in parts: part_c(c, k, a.lib, wd)
        c.call("CLOSE"); c.call("DEINIT")
        if "D" in parts: part_d(c)
    finally:
        process.stdin.close(); process.wait()
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
