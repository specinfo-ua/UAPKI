#!/usr/bin/env python3
"""
Дані для підпису в усіх видах: метод SIGN з даними в запиті ("bytes"), за адресою в пам'яті ("ptr", "size") і з
файла ("file"), з готовим гешем або представленням повідомлення mu ("isDigest"), ключами файлового сховища і токена.

  F. Ключі файлового сховища: ДСТУ 4145, ECDSA, RSA PKCS #1 і PSS, Ed25519, ML-DSA, SLH-DSA, ДСТУ 9212
     «Вершина».
  T. Ті самі алгоритми, крім SLH-DSA, ключами токена (потрібні --pkcs11 і --pin). Кожен створений ключ видаляється.
  P. Що записано в підпис і запит: атрибут політики підпису, атрибути застосунку, підпис у два проходи кожним
     алгоритмом, запит на сертифікат з RSASSA-PSS, перевірка запиту кожного алгоритму.
  S. Служби на 127.0.0.1: відповіді служби позначок часу (зайвий підпис, інша політика, маркер без ідентифікатора
     сертифіката служби або з ідентифікатором іншого сертифіката, маркер у BER), посилання на повний і частковий СВС
     у CAdES-C.
  R. Свіжість даних про статус сертифікатів (options.revocationFreshness методів SIGN і BUILD_CMS_2PASS, секунди;
     ocsp.cacheTime і ocsp.maxFreshness методу INIT): служба позначок часу, відповідач OCSP і СВС на 127.0.0.1 записують
     кожен запит; підпис перевіряє VERIFY (FULL-ETSI) з тим самим значенням у політиці.

Для кожного ключа: підпис RAW малих, порожніх і великих (50 МБ) даних кожним способом, готового геша чи mu
(метод DIGEST), кількох документів різних видів одним запитом, CMS п'яти документів одним запитом, відмови
(немає файла, каталог замість файла, геш не тієї довжини). Кожен підпис перевіряє бібліотека, отримуючи дані іншим
способом, ніж під час підпису, і OpenSSL, якщо він знає алгоритм.

    python3 crosscheck-sign.py --lib <libuapki> [--openssl <openssl>] [--pkcs11 <назва модуля> --pin <ПІН>]
                               [--no-vendor-interface] [--verbose]

--no-vendor-interface: бібліотека PKCS #11 не має інтерфейсу з SIS_SignMulti - готове mu має бути відхилене.
Якщо токен не приймає ПІН, перевірка зупиняється одразу: повторних спроб немає.
"""
import argparse, base64, ctypes, datetime, hashlib, http.server, importlib, json, os, shutil, sys, tempfile, threading, time
from crosscheck import Ctx, OIDS, b64, rd, children, spki_of_csr
import pkikit as pk
Ca, pem, der, der_oid = (getattr(importlib.import_module("crosscheck-pq"), x) for x in ("Ca", "pem", "der", "der_oid"))

SHA256 = "2.16.840.1.101.3.4.2.1"
PSS = ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32"]
#  Назва, механізм і параметр ключа, алгоритм підпису (None - перший з алгоритмів ключа), як перевіряє OpenSSL:
#  None - не знає, "raw" - pkeyutl -rawin, список - параметри dgst
KEYS = [
    ("DSTU 4145", OIDS["dstu4145"], "1.2.804.2.1.1.1.1.3.1.1.2.6", [(None, None)]),
    ("ECDSA P-256", OIDS["ec"], OIDS["p256"], [("1.2.840.10045.4.3.2", ["-sha256"])]),
    ("RSA 2048", OIDS["rsa"], "2048", [("1.2.840.113549.1.1.11", ["-sha256"]), ("1.2.840.113549.1.1.10", ["-sha256"] + PSS)]),
    ("Ed25519", "1.3.101.112", None, [("1.3.101.112", "raw")]),
    ("ML-DSA-44", OIDS["mldsa44"], None, [(OIDS["mldsa44"], "raw")]),
    ("ML-DSA-65", OIDS["mldsa65"], None, [(OIDS["mldsa65"], "raw")]),
    ("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", None, [("2.16.840.1.101.3.4.3.21", "raw")]),
    ("SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", None, [("2.16.840.1.101.3.4.3.29", "raw")]),
    ("DSTU 9212 mode 1", "1.2.804.2.1.1.1.1.3.9.1", None, [("1.2.804.2.1.1.1.1.3.9.1", None)]),
    ("DSTU 9212 mode 3", "1.2.804.2.1.1.1.1.3.9.3", None, [("1.2.804.2.1.1.1.1.3.9.3", None)]),
]
SIGNS_MESSAGE = ("Ed25519", "ML-DSA", "SLH-DSA", "DSTU 9212")
#  Підписують лише саме повідомлення: ні геш, ні mu його не замінює
MESSAGE_ONLY = ("Ed25519", "SLH-DSA")
BIG = 50 * 1024 * 1024
TOKEN_EDDSA_MAX = 2042

class Content:
    """Ті самі дані трьома способами: у запиті, за адресою в пам'яті і у файлі (назва не лише з ASCII)."""
    def __init__(self, wd, name, data):
        self.name, self.data = name, data
        self.path = os.path.join(wd, "дані-%s.bin" % name)
        open(self.path, "wb").write(data)
        self.memory = ctypes.create_string_buffer(data, len(data) + 1)
    def by(self, way):
        if way == "file": return {"file": self.path}
        if way == "ptr": return {"ptr": "%0*X" % (2 * ctypes.sizeof(ctypes.c_void_p), ctypes.addressof(self.memory)), "size": len(self.data)}
        return {"bytes": b64(self.data)}

OTHER_WAY = {"bytes": "file", "file": "ptr", "ptr": "bytes"}

class Signer:
    """Вибраний ключ з одним алгоритмом підпису."""
    def __init__(self, c, wd, name, alg, ossl, spki):
        self.c, self.wd, self.name, self.alg, self.ossl, self.spki = c, wd, name, alg, ossl, spki
        self.pub = os.path.join(wd, "sign-pub.pem")
        open(self.pub, "w").write(pem("PUBLIC KEY", spki))
        if name[:6] in ("ML-DSA", "SLH-DS") and name[:6] not in c.ossl("list", "-signature-algorithms")[1]:
            self.ossl = None
            c.skip("%s: OpenSSL verifies" % name, "this OpenSSL has no such algorithm")
    def sign(self, docs, fmt="RAW", **params):
        e, s, r = self.c.call("SIGN", signParams=dict({"signatureFormat": fmt, "signAlgo": self.alg}, **params),
                              options={"ignoreCertStatus": True}, dataTbs=docs)
        return ("%d %s" % (e, s) if e != 0 else None), r.get("signatures", []), r.get("digestAlgo")
    def verifies(self, sig, content, way):
        given = content.by(way)
        if "bytes" in given: given = {"content": given["bytes"]}
        e, s, v = self.c.call("VERIFY", signature=dict(given, bytes=sig), signParams={"signAlgo": self.alg}, signerPubkey={"spki": b64(self.spki)})
        return e == 0 and v.get("statusSignature") == "VALID"
    def openssl_verifies(self, sig, content):
        f = os.path.join(self.wd, "sign.sig")
        open(f, "wb").write(base64.b64decode(sig))
        if self.ossl == "raw":
            return self.c.ossl("pkeyutl", "-verify", "-pubin", "-inkey", self.pub, "-rawin", "-in", content.path, "-sigfile", f)
        return self.c.ossl("dgst", *self.ossl, "-verify", self.pub, "-signature", f, content.path)
    def check(self, what, sig, content, way, wrong):
        """Підпис перевіряється з даними, наданими іншим способом, і не перевіряється з іншими даними."""
        #  VERIFY такого підпису бере дані лише з "content"
        way = "bytes" if self.name.startswith(MESSAGE_ONLY) else OTHER_WAY[way]
        self.c.chk("%s: %s verifies" % (self.name, what), self.verifies(sig, content, way))
        self.c.chk("%s: %s is rejected for other data" % (self.name, what), not self.verifies(sig, wrong, "bytes"))
        if self.ossl:
            rc, out = self.openssl_verifies(sig, content)
            if not content.data and "Could not allocate 0 bytes" in out:
                self.c.skip("%s: OpenSSL verifies %s" % (self.name, what), "pkeyutl of this OpenSSL does not read an empty file"); return
            self.c.chk("%s: OpenSSL verifies %s" % (self.name, what), rc == 0, out)
    def digest(self, content):
        """Готовий геш, а для алгоритму, що підписує саме повідомлення, - mu."""
        kw = {"hashAlgo": SHA256} if self.alg == "1.2.840.113549.1.1.10" else {"signAlgo": self.alg, "signerPubkey": {"spki": b64(self.spki)}}
        e, s, r = self.c.call("DIGEST", bytes=b64(content.data), **kw)
        return r.get("bytes") if e == 0 else None

def check_signer(sg, contents, eddsa_max, takes_mu):
    c, name = sg.c, sg.name
    small, other, empty, long_, big = contents
    message_only = name.startswith(MESSAGE_ONLY)
    signs_message = name.startswith(SIGNS_MESSAGE)

    #  Один документ кожним способом
    for content in (small, empty, long_, big):
        for way in ("bytes", "ptr", "file"):
            if content is big and way == "bytes": continue
            what = "RAW of %s data, %s" % (content.name, way)
            err, sigs, digest_algo = sg.sign([dict(content.by(way), id="d")])
            if eddsa_max and len(content.data) > eddsa_max:
                c.chk("%s: %s is refused" % (name, what), err is not None and not sigs); continue
            if not c.chk("%s: %s" % (name, what), err is None and len(sigs) == 1, err): continue
            sg.check(what, sigs[0]["bytes"], content, way, other)
            e, s, r = c.call("DIGEST", hashAlgo=digest_algo, file=content.path)
            c.chk("%s: %s, messageDigest is the hash by digestAlgo" % (name, what), e == 0 and r["bytes"] == sigs[0]["messageDigest"])

    #  Готовий геш або mu
    if message_only:
        ready = None
        c.chk("%s: the method DIGEST gives no message representative" % name, sg.digest(small) is None)
        if eddsa_max:
            err, sigs, _ = sg.sign([{"id": "d", "bytes": b64(bytes(64)), "isDigest": True}])
            c.chk("%s: a ready hash is refused, EdDSA has none" % name, err is not None and not sigs)
    else:
        ready = sg.digest(small)
        what = "RAW of a ready " + ("mu" if signs_message else "hash")
        err, sigs, _ = sg.sign([{"id": "d", "bytes": ready, "isDigest": True}])
        if signs_message and not takes_mu:
            c.chk("%s: %s is refused as an unsupported algorithm" % (name, what), err is not None and err.startswith("1047 ") and not sigs, err)
            ready = None
        elif c.chk("%s: %s" % (name, what), err is None and len(sigs) == 1, err):
            sg.check(what, sigs[0]["bytes"], small, "bytes", other)
            c.chk("%s: %s, messageDigest is what was given" % (name, what), sigs[0]["messageDigest"] == ready)
        for bad in (b64(base64.b64decode(sg.digest(small))[:-1]), ""):
            err, sigs, _ = sg.sign([{"id": "d", "bytes": bad, "isDigest": True}])
            c.chk("%s: %s of %d bytes is refused" % (name, what, len(base64.b64decode(bad))), err is not None and not sigs)

    #  Документи різних видів одним запитом: порядок і відповідність підписів
    order = [(other, "file", False), (small, "bytes", True), (empty, "file", False), (small, "ptr", False), (small, "bytes", True), (long_, "bytes", False), (other, "ptr", False)]
    docs = []
    for i, (content, way, is_digest) in enumerate(order):
        if is_digest and ready: docs.append((content, way, {"id": "doc-%d" % i, "bytes": ready, "isDigest": True}))
        elif not is_digest: docs.append((content, way, dict(content.by(way), id="doc-%d" % i)))
    err, sigs, _ = sg.sign([x[2] for x in docs])
    if c.chk("%s: %d documents of mixed kinds in one request" % (name, len(docs)), err is None and [x["id"] for x in sigs] == [x[2]["id"] for x in docs], err):
        for (content, way, doc), sig in zip(docs, sigs):
            sg.check("%s of the mixed request" % doc["id"], sig["bytes"], content, way, small if content is not small else other)

    #  Відмови: усе або нічого
    good = dict(small.by("bytes"), id="good")
    for what, doc in (("a file that does not exist", {"file": os.path.join(sg.wd, "немає.bin")}), ("a directory", {"file": sg.wd})):
        err, sigs, _ = sg.sign([good, dict(doc, id="bad")])
        c.chk("%s: %s is refused with a file error, nothing is signed" % (name, what), err is not None and err.split(" ")[0] in ("4128", "4129") and not sigs, err)
    err, sigs, _ = sg.sign([dict(small.by("file"), id="d", isDigest=True)])
    c.chk("%s: a ready hash is taken from \"bytes\" only" % name, err is not None and not sigs)

def check_cms(sg, contents):
    """П'ять документів одним запитом CMS і CAdES-BES, зовнішній підпис, дані кожним способом."""
    c, name = sg.c, sg.name
    small, other, empty, long_, big = contents
    docs = [(small, "bytes"), (other, "file"), (long_, "ptr"), (big, "file"), (small, "file")]
    for fmt in ("CMS", "CAdES-BES"):
        err, sigs, _ = sg.sign([dict(x.by(way), id=str(i)) for i, (x, way) in enumerate(docs)], fmt, includeCert=True)
        if not c.chk("%s: %s of 5 documents in one request" % (name, fmt), err is None and [x["id"] for x in sigs] == list("01234"), err): continue
        for i, ((content, way), sig) in enumerate(zip(docs, sigs)):
            for expected, x in ((True, content), (False, other if content is not other else small)):
                e, s, v = c.call("VERIFY", signature={"bytes": sig["bytes"], "file": x.path})
                st = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
                c.chk("%s: %s, document %d %s" % (name, fmt, i, "verifies" if expected else "is rejected for other data"), (st == "TOTAL-VALID") == expected, st)

def check_keys(c, wd, ca, contents, on_token, takes_mu):
    for name, mech, param, algs in KEYS:
        if on_token and name.startswith("SLH-DSA"): continue
        kw = {"mechanismId": mech, "label": "uapki test " + name}
        if param: kw["parameterId"] = param
        e, s, r = c.call("CREATE_KEY", **kw)
        if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): continue
        key_id = r["id"]
        try:
            e, s, sel = c.call("SELECT_KEY", id=key_id)
            e, s, r = c.call("GET_CSR", signAlgo=algs[0][0] or sel["signAlgo"][0])
            if not c.chk("%s: certificate request" % name, e == 0, "%d %s" % (e, s)): continue
            e, s, v = c.call("VERIFY_CSR", bytes=r["bytes"])
            c.chk("%s: the request verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s" % (e, s))
            spki = spki_of_csr(base64.b64decode(r["bytes"]))
            e, s, r = c.call("GET_CSR", signAlgo=algs[0][0] or sel["signAlgo"][0], ignoreProviderGetCsr=True)
            e, s, v = c.call("VERIFY_CSR", bytes=r.get("bytes", ""))
            c.chk("%s: the request made by the library itself verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s" % (e, s))
            ca.issue(spki, "crosscheck sign " + name, 0xC0, bytes.fromhex(key_id))
            c.call("SELECT_KEY", id=key_id)
            for alg, ossl in algs:
                alg = alg or sel["signAlgo"][0]
                if alg not in sel["signAlgo"]:
                    c.skip("%s, %s" % (name, alg), "the key has no such algorithm"); continue
                sg = Signer(c, wd, name + (", PSS" if ossl and PSS[0] in ossl else ""), alg, ossl, spki)
                check_signer(sg, contents, TOKEN_EDDSA_MAX if on_token and alg == "1.3.101.112" else None, takes_mu)
                check_cms(sg, contents)
        finally:
            e, s, _ = c.call("DELETE_KEY", id=key_id)
            c.chk("%s: delete" % name, e == 0, "%d %s" % (e, s))

PSS_OID, DATA = "1.2.840.113549.1.1.10", b"UAPKI cross-check"
CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_TIME = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.5"
SIGNING_CERTIFICATE_V2, SIG_POLICY_ID, REVOCATION_REFS = "1.2.840.113549.1.9.16.2.47", "1.2.840.113549.1.9.16.2.15", "1.2.840.113549.1.9.16.2.22"
POLICY, ERR_ATTRIBUTE, ERR_PARAMETER = "1.2.804.2.1.1.1.2.1", "4148 INVALID_ATTRIBUTE", "4101 INVALID_PARAMETER"

def signer_info(sig):
    """Перший SignerInfo: поля (кожне з заголовком) і підписані атрибути - {тип: [значення]}."""
    fields = [x[1] for x in children(children(children(children(children(sig)[1][1])[0][1])[-1][1])[0][1])]
    attrs = {}
    for _, a in children(fields[3]):
        attrs.setdefault(children(a)[0][1], []).extend(x[1] for x in children(children(a)[1][1]))
    return fields, attrs

def status(c, sig, **content):
    e, s, v = c.call("VERIFY", signature=dict(content, bytes=sig))
    return v["signatureInfos"][0] if e == 0 and v.get("signatureInfos") else {"status": "%d %s" % (e, s)}

def check_policy(c, wd, alg):
    """signature-policy-identifier: sigPolicyHash - геш-алгоритм підпису і нульовий геш його довжини (EN 319 122-1, 5.2.9.1)."""
    for digest, size in ((None, 32), ("2.16.840.1.101.3.4.2.3", 64)):
        params = {"signatureFormat": "CAdES-BES", "signAlgo": alg, "includeCert": True, "detachedData": False, "signaturePolicy": {"sigPolicyId": POLICY}}
        if digest: params["digestAlgo"] = digest
        e, s, r = c.call("SIGN", signParams=params, options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": b64(DATA)}])
        what = "a signature policy, the hash of %d bytes" % size
        if not c.chk("%s: signed" % what, e == 0, "%d %s" % (e, s)): continue
        sig = r["signatures"][0]["bytes"]
        fields, attrs = signer_info(base64.b64decode(sig))
        value = attrs.get(der_oid(SIG_POLICY_ID), [b""])[0]
        c.chk("%s: sigPolicyHash is the hash algorithm of the signature and zeros of its length" % what,
              value == der(0x30, der_oid(POLICY) + der(0x30, fields[2] + der(0x04, bytes(size)))), value.hex())
        open(os.path.join(wd, "policy.p7s"), "wb").write(base64.b64decode(sig))
        rc, out = c.ossl("asn1parse", "-inform", "DER", "-in", os.path.join(wd, "policy.p7s"))
        c.chk("%s: OpenSSL reads every object identifier" % what, rc == 0 and "BAD OBJECT" not in out, out[-300:])
        info = status(c, sig)
        c.chk("%s: TOTAL-VALID, VERIFY names the policy" % what, info.get("status") == "TOTAL-VALID" and info.get("signaturePolicy") == {"sigPolicyId": POLICY}, info)
    #  Підпис, у якому sigPolicyHash без ідентифікатора геш-алгоритму і без геша: такі вже є, VERIFY їх читає
    signer = pk.Cert("crosscheck sign policy")
    old = pk.seq(pk.oid(POLICY), pk.seq(pk.seq(pk.der(6)), pk.octets(b"")))
    fields, _ = pk.signer_info(signer, "1.2.840.113549.1.7.1", DATA, [pk.ess_cert_id(signer), pk.attr(SIG_POLICY_ID, old)])
    info = status(c, b64(pk.signed_data("1.2.840.113549.1.7.1", DATA, [signer.der], (), fields, ())))
    c.chk("a signature policy without the hash algorithm: VERIFY reads the signature", info.get("statusSignature") == "VALID" and info.get("signaturePolicy") == {"sigPolicyId": POLICY}, info)

def check_app_attributes(c, alg, cert_id):
    """Підписані атрибути застосунку: атрибут, що буває один раз (RFC 5652, 11.1 - 11.3; RFC 5035, 3 і 5; EN 319 122-1, 5.2.9.1),
    не повторюється - ні після атрибута бібліотеки, ні двічі від застосунку."""
    def sign(attrs, **params):
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": "CAdES-BES", "signAlgo": alg, "includeCert": True, "detachedData": False}, **params),
                         options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": b64(DATA), "signedAttributes": attrs}])
        return ("%d %s" % (e, s) if e != 0 else None), (r["signatures"][0]["bytes"] if e == 0 else None)
    time = {"type": SIGNING_TIME, "bytes": b64(pk.utime(0))}
    other = {"type": "1.2.3.4.5", "bytes": b64(pk.utf8("crosscheck"))}
    cert = {"type": SIGNING_CERTIFICATE_V2, "bytes": b64(pk.seq(pk.seq(pk.seq(pk.octets(bytes(32))))))}
    repeated = [("content-type", [{"type": CONTENT_TYPE, "bytes": b64(pk.oid("1.2.840.113549.1.7.1"))}], {}), ("message-digest", [{"type": MESSAGE_DIGEST, "bytes": b64(pk.octets(bytes(32)))}], {}),
                ("signing-time with includeTime", [time], {"includeTime": True}), ("signing-certificate-v2", [cert], {}), ("signing-time twice", [time, time], {}),
                ("signature-policy-identifier with signaturePolicy", [{"type": SIG_POLICY_ID, "bytes": b64(pk.seq(pk.oid(POLICY), pk.seq(pk.HASH["sha256"], pk.octets(bytes(32)))))}], {"signaturePolicy": {"sigPolicyId": POLICY}})]
    for what, attrs, params in repeated:
        err, sig = sign(attrs, **params)
        c.chk("an attribute of the application, %s: refused" % what, sig is None and err == ERR_ATTRIBUTE, err or "signed")
    for what, attrs in (("signing-time", [time]), ("another type twice", [other, other])):
        err, sig = sign(attrs)
        if c.chk("an attribute of the application, %s: signed" % what, sig is not None, err):
            info = status(c, sig)
            c.chk("an attribute of the application, %s: TOTAL-VALID" % what, info.get("status") == "TOTAL-VALID", info)
    e, s, _ = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": b64(bytes(32)), "certId": cert_id, "includeSigningCert": True,
                                               "signedAttributes": [{"type": MESSAGE_DIGEST, "bytes": b64(pk.octets(bytes(32)))}]})
    c.chk("an attribute of the application, message-digest in two passes: refused", "%d %s" % (e, s) == ERR_ATTRIBUTE, "%d %s" % (e, s))

def check_two_passes(c, name, alg, cert_id):
    """BUILD_CMS_2PASS кожним алгоритмом: підписані атрибути першого проходу підписує SIGN (RAW), другий прохід складає підпис."""
    raw = {"signatureFormat": "RAW", "signAlgo": alg}
    e, s, r = c.call("SIGN", signParams=dict(raw, signatureFormat="CAdES-BES", includeCert=True), options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": b64(DATA)}])
    if not c.chk("%s, two passes: the signature of SIGN" % name, e == 0, "%d %s" % (e, s)): return
    digest_algo = r["digestAlgo"]
    fields, _ = signer_info(base64.b64decode(r["signatures"][0]["bytes"]))
    algo_params = children(fields[4])[1][1] if len(children(fields[4])) > 1 else None
    e, s, r = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": digest_algo, "messageDigest": r["signatures"][0]["messageDigest"], "certId": cert_id, "includeSigningCert": True})
    if not c.chk("%s, two passes: step 1" % name, e == 0, "%d %s" % (e, s)): return
    tbs = r["step1"]["bytes"]
    if alg == PSS_OID: raw["digestAlgo"] = digest_algo
    e, s, r = c.call("SIGN", signParams=raw, dataTbs=[{"id": "d", "bytes": tbs}])
    if not c.chk("%s, two passes: the signed attributes are signed" % name, e == 0, "%d %s" % (e, s)): return
    step2 = {"bytes": tbs, "signatureFormat": "CAdES-BES", "signAlgo": alg, "signBytes": r["signatures"][0]["bytes"], "digestAlgo": digest_algo, "certId": cert_id,
             "contentBytes": b64(DATA), "includeCert": True, "options": {"ignoreCertStatus": True}}
    if alg == PSS_OID:
        e, s, _ = c.call("BUILD_CMS_2PASS", step2=step2)
        c.chk("%s, two passes: RSASSA-PSS without its parameters is refused" % name, "%d %s" % (e, s) == ERR_PARAMETER, "%d %s" % (e, s))
        e, s, _ = c.call("BUILD_CMS_2PASS", step2=dict(step2, signAlgoParams=""))
        c.chk("%s, two passes: RSASSA-PSS with empty parameters is refused" % name, "%d %s" % (e, s) == ERR_PARAMETER, "%d %s" % (e, s))
    if algo_params: step2["signAlgoParams"] = b64(algo_params)
    e, s, r = c.call("BUILD_CMS_2PASS", step2=step2)
    if c.chk("%s, two passes: step 2" % name, e == 0, "%d %s" % (e, s)):
        info = status(c, r["step2"]["bytes"])
        c.chk("%s, two passes: TOTAL-VALID" % name, info.get("status") == "TOTAL-VALID", info)

def check_pss_request(c, wd):
    """Запит на сертифікат з RSASSA-PSS: параметри алгоритму підпису є завжди (RFC 4055, 3.1); сіль - довжини геша."""
    sha256 = pk.seq(pk.oid(SHA256), pk.NULL)
    def pss(salt): return pk.seq(pk.der(0xa0, sha256), pk.der(0xa1, pk.seq(pk.oid("1.2.840.113549.1.1.8"), sha256)), pk.der(0xa2, pk.integer(salt)))
    def verifies(what, csr):
        e, s, v = c.call("VERIFY_CSR", bytes=b64(csr))
        c.chk("a request with RSASSA-PSS, %s: VERIFY_CSR" % what, e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
    f = os.path.join(wd, "pss.csr")
    for own in (False, True):
        for what, params in (("no parameters given", None), ("the salt of 32 bytes", pss(32))):
            what += ", the library itself" if own else ""
            e, s, r = c.call("GET_CSR", signAlgo=PSS_OID, ignoreProviderGetCsr=own, **({"signAlgoParams": b64(params)} if params else {}))
            if not c.chk("a request with RSASSA-PSS, %s" % what, e == 0, "%d %s" % (e, s)): continue
            csr = base64.b64decode(r["bytes"])
            c.chk("a request with RSASSA-PSS, %s: SHA-256, MGF1 with it, the salt of 32 bytes" % what, children(csr)[1][1] == pk.seq(pk.oid(PSS_OID), pss(32)), children(csr)[1][1].hex())
            verifies(what, csr)
            open(f, "wb").write(csr)
            rc, out = c.ossl("req", "-inform", "DER", "-in", f, "-verify", "-noout")
            c.chk("a request with RSASSA-PSS, %s: OpenSSL verifies" % what, rc == 0 and "verify OK" in out, out)
        for what, params in (("the salt of 0 bytes", pss(0)), ("the salt of 20 bytes", pss(20)), ("not RSASSA-PSS-params", pk.NULL)):
            e, s, r = c.call("GET_CSR", signAlgo=PSS_OID, ignoreProviderGetCsr=own, signAlgoParams=b64(params))
            c.chk("a request with RSASSA-PSS, %s%s: refused" % (what, ", the library itself" if own else ""), "%d %s" % (e, s) == ERR_PARAMETER and not r, "%d %s" % (e, s))
    key = os.path.join(wd, "pss.key")
    rc, out = c.ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
    if rc == 0: rc, out = c.ossl("req", "-new", "-key", key, "-subj", "/CN=crosscheck sign PSS", "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:32", "-outform", "DER", "-out", f)
    if c.chk("a request with RSASSA-PSS made by OpenSSL", rc == 0, out): verifies("made by OpenSSL", rd(f))
    for what, params in (("without the parameters", {}), ("with empty parameters", {"signAlgoParams": ""})):
        e, s, r = c.call("BUILD_CSR_2PASS", step2=dict({"bytes": b64(children(rd(f))[0][1]), "signAlgo": PSS_OID, "signBytes": b64(bytes(256))}, **params))
        c.chk("a request with RSASSA-PSS in two passes %s: refused" % what, "%d %s" % (e, s) == ERR_PARAMETER, "%d %s" % (e, s))

def check_created(c, wd, ca):
    for name, mech, param, algs in KEYS:
        kw = {"mechanismId": mech, "label": "uapki test " + name}
        if param: kw["parameterId"] = param
        e, s, r = c.call("CREATE_KEY", **kw)
        if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): continue
        key_id = r["id"]
        try:
            e, s, sel = c.call("SELECT_KEY", id=key_id)
            e, s, r = c.call("GET_CSR", signAlgo=algs[0][0] or sel["signAlgo"][0])
            if not c.chk("%s: certificate request" % name, e == 0, "%d %s" % (e, s)): continue
            #  Параметри алгоритму підпису запиту перевірка бере лише для RSASSA-PSS: з параметрами NULL запит перевіряється
            tbs, algo, value = (x[1] for x in children(base64.b64decode(r["bytes"])))
            e, s, v = c.call("VERIFY_CSR", bytes=b64(pk.seq(tbs, pk.seq(children(algo)[0][1], pk.NULL), value)))
            c.chk("%s: the request with the parameters NULL of the signature algorithm is verified" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
            _, _, cert_id = ca.issue(spki_of_csr(base64.b64decode(r["bytes"])), "crosscheck sign " + name, 0xC0, bytes.fromhex(key_id))
            c.call("SELECT_KEY", id=key_id)
            for alg, ossl in algs:
                check_two_passes(c, name + (", PSS" if alg == PSS_OID else ""), alg or sel["signAlgo"][0], cert_id)
            if name == "ECDSA P-256":
                check_policy(c, wd, algs[0][0])
                check_app_attributes(c, algs[0][0], cert_id)
            if name == "RSA 2048": check_pss_request(c, wd)
        finally:
            e, s, _ = c.call("DELETE_KEY", id=key_id)
            c.chk("%s: delete" % name, e == 0, "%d %s" % (e, s))

class Services:
    """Служба позначок часу і списки скасованих на 127.0.0.1 для сертифікатів, складених тут же (pkikit). Маркер складає
    token(запит) - його можна замінити."""
    TST_INFO = "1.2.840.113549.1.9.16.1.4"
    def __init__(self):
        me = self; self.crls, self.serial, self.token = {}, 7000, self.right_token
        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self, body):
                self.send_response(200 if body else 404); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
            def do_POST(self): self.answer(pk.seq(pk.seq(pk.integer(0)), me.token(self.rfile.read(int(self.headers["Content-Length"])))))
            def do_GET(self): self.answer(me.crls.get(self.path))
            def log_message(self, *a): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.root = pk.Cert("S-Root", kind="ca")
        self.ca = pk.Cert("S-CA", self.root, kind="ca", extra=[pk.CRLDP(self.url + "/root.crl")])
        self.tsa = pk.Cert("S-TSA", self.root, kind="tsa", extra=[pk.CRLDP(self.url + "/root.crl")])
        self.other = pk.Cert("S-TSA-2", self.root, kind="tsa", extra=[pk.CRLDP(self.url + "/root.crl")])
        self.stranger = pk.Cert("S-TSA-3", pk.Cert("S-Root-2", kind="ca"), kind="tsa")
        freshest = pk.ext("2.5.29.46", pk.seq(pk.seq(pk.der(0xa0, pk.der(0xa0, pk.der(0x86, (self.url + "/delta.crl").encode()))))))
        self.signer = pk.Cert("S-Signer", self.ca, extra=[pk.CRLDP(self.url + "/ca.crl"), freshest])
        self.full, self.delta = pk.Crl(self.ca, number=10, this=-0.5), pk.Crl(self.ca, number=11, this=-0.02, extra=[pk.ext("2.5.29.27", pk.integer(10), True)])
        self.crls = {"/root.crl": pk.Crl(self.root), "/ca.crl": self.full, "/delta.crl": self.delta}
    def tst_info(self, request, policy=None):
        """TSTInfo за запитом: той самий відбиток, політика (без неї - 1.2.3.4.1) і nonce"""
        items = pk.children(request); self.serial += 1
        asked = [x for x in items[2:] if x[0] == 0x06]; nonce = b"".join(x for x in items[2:] if x[0] == 0x02)
        now = datetime.datetime.now(pk.UTC)
        return pk.seq(pk.integer(1), pk.oid(policy) if policy else (asked[0] if asked else pk.oid("1.2.3.4.1")), items[1], pk.integer(self.serial), pk.gtime(now), nonce)
    def signed(self, info, *signers):
        infos = [pk.seq(*pk.signer_info(x, self.TST_INFO, info, [pk.ess_cert_id(x)])[0]) for x in signers]
        return [pk.integer(3), pk.sets(pk.HASH["sha256"]), pk.seq(pk.oid(self.TST_INFO), pk.der(0xa0, pk.octets(info))), pk.der(0xa0, *[x.der for x in signers]), pk.der(0x31, *infos)]
    def right_token(self, request): return pk.seq(pk.oid("1.2.840.113549.1.7.2"), pk.der(0xa0, pk.seq(*self.signed(self.tst_info(request), self.tsa))))
    def two_signers(self, request): return pk.seq(pk.oid("1.2.840.113549.1.7.2"), pk.der(0xa0, pk.seq(*self.signed(self.tst_info(request), self.tsa, self.other))))
    def other_policy(self, request): return pk.seq(pk.oid("1.2.840.113549.1.7.2"), pk.der(0xa0, pk.seq(*self.signed(self.tst_info(request, "1.2.3.4.99"), self.tsa))))
    def named(self, request, attrs):
        info = self.tst_info(request); fields, _ = pk.signer_info(self.tsa, self.TST_INFO, info, attrs)
        return pk.signed_data(self.TST_INFO, info, [self.tsa.der], (), fields, ())
    def no_cert_id(self, request): return self.named(request, [])
    def other_cert_id(self, request): return self.named(request, [pk.ess_cert_id(self.other)])
    def unknown_issuer(self, request): return pk.seq(pk.oid("1.2.840.113549.1.7.2"), pk.der(0xa0, pk.seq(*self.signed(self.tst_info(request), self.stranger))))
    def ber_token(self, request):
        """ContentInfo, [0] і SignedData з невизначеною довжиною"""
        indefinite = lambda tag, *items: bytes([tag, 0x80]) + b"".join(items) + b"\0\0"
        self.given = indefinite(0x30, *self.signed(self.tst_info(request), self.tsa))
        return indefinite(0x30, pk.oid("1.2.840.113549.1.7.2"), indefinite(0xa0, self.given))
    def key_file(self, c, wd):
        """Ключ підписувача у PKCS #12: складає OpenSSL"""
        p = lambda x: os.path.join(wd, "services-signer." + x); key = self.signer.key
        ec = pk.seq(pk.integer(1), pk.octets(key.d.to_bytes(32, "big")), pk.der(0xa0, pk.oid("1.2.840.10045.3.1.7")), pk.der(0xa1, pk.bits(key.pub)))
        open(p("key"), "w").write(pem("EC PRIVATE KEY", ec)); open(p("pem"), "w").write(pem("CERTIFICATE", self.signer.der))
        rc, out = c.ossl("pkcs12", "-export", "-inkey", p("key"), "-in", p("pem"), "-out", p("p12"), "-passout", "pass:testpassword")
        if rc != 0: raise RuntimeError("OpenSSL: " + out)
        return p("p12")

def check_services(c, wd):
    """Відповідь служби позначок часу: лише підпис служби (RFC 3161, 2.4.2), політика, яку просили (там само), ідентифікатор
    сертифіката служби (RFC 3161, 2.2). Маркер з невизначеними довжинами: його SignedData лежить у підписі тими октетами, які
    дала служба. CAdES-C: посилання на частковий і повний СВС (EN 319 122-1, A.1.2.1)."""
    sv = Services()
    c.call("CLOSE"); c.call("DEINIT")
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=False, validationByCrl=True, crlCache={"path": ""},
                     certCache={"path": "", "trustedCerts": [b64(sv.root.der)]}, tsp={"url": sv.url + "/tsa", "forced": True, "certReq": True, "policyId": "1.2.3.4.1"})
    if not c.chk("INIT with the services", e == 0, "%d %s" % (e, s)): return
    c.call("ADD_CERT", certificates=[b64(sv.ca.der)])
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=sv.key_file(c, wd), password="testpassword", mode="RO")
    if e == 0: e, s, _ = c.call("SELECT_KEY", id=c.call("KEYS")[2]["keys"][0]["id"])
    if not c.chk("the key of the signer", e == 0, "%d %s" % (e, s)): return
    def sign(fmt, token):
        sv.token = token
        e, s, r = c.call("SIGN", signParams={"signatureFormat": fmt, "includeCert": True, "includeTime": True, "detachedData": False}, dataTbs=[{"id": "d", "bytes": b64(DATA)}])
        return ("%d %s" % (e, s) if e != 0 else None), (r["signatures"][0]["bytes"] if e == 0 else None)
    for what, token, fmt, error in (("a right time-stamp", sv.right_token, "CAdES-T", None), ("a time-stamp with a second signer", sv.two_signers, "CAdES-T", "4145 INVALID_STRUCT"),
                                    ("a time-stamp of another policy", sv.other_policy, "CAdES-T", "4211 TSP_RESPONSE_NOT_EQUAL_REQUEST"),
                                    ("a time-stamp without the identifier of the certificate of the service", sv.no_cert_id, "CAdES-T", "4212 TSP_RESPONSE_INVALID"),
                                    ("a time-stamp that names another certificate", sv.other_cert_id, "CAdES-T", "4212 TSP_RESPONSE_INVALID"),
                                    ("a time-stamp of indefinite lengths", sv.ber_token, "CAdES-T", None), ("a time-stamp of indefinite lengths", sv.ber_token, "CAdES-B-LTA", None)):
        err, sig = sign(fmt, token)
        if error: c.chk("%s, %s: refused" % (what, fmt), sig is None and err == error, err or "signed")
        elif c.chk("%s, %s: signed" % (what, fmt), sig is not None, err):
            info = status(c, sig)
            c.chk("%s, %s: TOTAL-VALID" % (what, fmt), info.get("status") == "TOTAL-VALID" and not info.get("warnings"), info)
            if token == sv.ber_token and fmt == "CAdES-T": c.chk("%s, %s: the SignedData of the token has the octets the service gave" % (what, fmt), sv.given in base64.b64decode(sig))
    #  Видавець сертифіката служби невідомий: SIGN формату CAdES-T і AUGMENT_CMS до CAdES-T відмовляють однаково
    err, _ = sign("CAdES-T", sv.unknown_issuer)
    _, sig = sign("CAdES-BES", sv.unknown_issuer)
    e, s, _ = c.call("AUGMENT_CMS", signature={"bytes": sig}, signatureFormat="CAdES-T")
    c.chk("a time-stamp of a service whose issuer is not known: SIGN of CAdES-T and AUGMENT_CMS to CAdES-T refuse alike", err == "4164 CERT_ISSUER_NOT_FOUND" == "%d %s" % (e, s), "%s, %d %s" % (err, e, s))
    err, sig = sign("CAdES-C", sv.right_token)
    if c.chk("CAdES-C, the status by a delta CRL: signed", sig is not None, err):
        refs = next((x[1] for x in children(signer_info(base64.b64decode(sig))[0][6]) if der_oid(REVOCATION_REFS) in x[1]), b"")
        c.chk("CAdES-C, the status by a delta CRL: references to the delta CRL and to the full one", all(hashlib.sha256(x).digest() in refs for x in (sv.delta, sv.full)), refs.hex()[:300])
        info = status(c, sig)
        c.chk("CAdES-C, the status by a delta CRL: TOTAL-VALID", info.get("status") == "TOTAL-VALID", info)
    c.call("CLOSE"); c.call("DEINIT")
    sv.server.shutdown()

class Fresh:
    """Служба позначок часу, відповідач OCSP і СВС на 127.0.0.1 для сертифікатів pkikit; відповіді OCSP підписує сам ЦСК. Кожен
    запит записано: asked - що запитано, за порядком ("tsp", "ocsp <назва сертифіката>", "crl"); stamps - час кожної позначки;
    answers - (про що, thisUpdate, дані) кожної відповіді OCSP і кожного виданого СВС. Позначка видається на початку наступної
    секунди: її час пізніший за все, що видано до неї. Якими є дані про статус: age - за скільки секунд до запиту їх видано (0 -
    щойно; відповідач, що працює за СВС, дає thisUpdate цього СВС), число або перелік - для першого, другого... запиту про той самий
    сертифікат, або словник таких значень за назвою запиту (решта - 0); lasts - через скільки секунд nextUpdate відповіді OCSP (None - його немає); revoked - після скількох запитів про
    сертифікат підписувача відповідь - "скасовано" (None - ніколи); fraction - частка секунди (мс) у часі позначки, яка видається в цю мить секунди; at_once - позначка
    видається одразу, тож усі запити виклику можуть припасти на одну секунду; down - служби, які не відповідають ("ocsp", "crl"):
    з'єднання закривається без відповіді. sent - дані, видані на кожен запит з asked (None - для позначки і без відповіді);
    times - час кожного запиту."""
    TST_INFO = "1.2.840.113549.1.9.16.1.4"
    DOWN = object()
    def __init__(self):
        me = self; self.serial = 9000; self.reset()
        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self, body):
                if body is me.DOWN: self.close_connection = True; return
                self.send_response(200 if body else 404); self.send_header("Content-Length", str(len(body or b""))); self.end_headers(); self.wfile.write(body or b"")
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                self.answer(me.stamp(body) if self.path == "/tsa" else me.status(body))
            def do_GET(self): self.answer(me.crl() if self.path == "/root.crl" else None)
            def log_message(self, *a): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.root = pk.Cert("R-Root", kind="ca")
        self.signer = pk.Cert("R-Signer", self.root, extra=[pk.OCSP_URL(self.url + "/ocsp")])
        self.by_crl = pk.Cert("R-Signer-CRL", self.root, extra=[pk.CRLDP(self.url + "/root.crl")])
        self.tsa = pk.Cert("R-TSA", self.root, kind="tsa", extra=[pk.OCSP_URL(self.url + "/ocsp"), pk.CRLDP(self.url + "/root.crl")])
        #  Відповідач з власним сертифікатом без id-pkix-ocsp-nocheck (його статус дає СВС) і підписувач, про якого відповідає він
        self.responder = pk.Cert("R-Responder", self.root, kind="ocsp", extra=[pk.CRLDP(self.url + "/root.crl")])
        self.checked = pk.Cert("R-Signer-Checked", self.root, extra=[pk.OCSP_URL(self.url + "/ocsp")])
        #  Проміжний ЦСК, статус якого дає лише СВС кореня, і підписувач під ним (його статус - OCSP, відповіді підписує цей ЦСК)
        self.sub = pk.Cert("R-Sub", self.root, kind="ca", extra=[pk.CRLDP(self.url + "/root.crl")])
        self.under = pk.Cert("R-Signer-Sub", self.sub, extra=[pk.OCSP_URL(self.url + "/ocsp")])
        #  Підписувач, статус якого дають і OCSP, і СВС
        self.both = pk.Cert("R-Signer-Both", self.root, extra=[pk.OCSP_URL(self.url + "/ocsp"), pk.CRLDP(self.url + "/root.crl")])
    def reset(self, age=0, lasts=None, revoked=None, fraction=0, at_once=False, down=()):
        self.asked, self.stamps, self.answers, self.age, self.lasts, self.revoked, self.fraction = [], [], [], age, lasts, revoked, fraction
        self.sent, self.times, self.at_once, self.down = [], [], at_once, down
    def note(self, what, data=None):
        self.asked.append(what); self.sent.append(data); self.times.append(time.time())
    def issued(self, what):
        """(теперішній час, thisUpdate) для чергового запиту про це"""
        ages = self.age.get(what, 0) if isinstance(self.age, dict) else self.age
        ages = ages if isinstance(ages, list) else [ages]
        now = datetime.datetime.now(pk.UTC).replace(microsecond=0)
        return now, now - datetime.timedelta(seconds=ages[min(self.asked.count(what), len(ages)) - 1])
    def stamp(self, request):
        if not self.at_once: time.sleep(1.02 - time.time() % 1)
        if self.fraction: time.sleep(max(0.0, self.fraction / 1000 - time.time() % 1))
        now = datetime.datetime.now(pk.UTC).replace(microsecond=0) + datetime.timedelta(milliseconds=self.fraction)
        self.note("tsp"); self.stamps.append(now.timestamp()); self.serial += 1
        items = pk.children(request); asked = [x for x in items[2:] if x[0] == 0x06]; nonce = b"".join(x for x in items[2:] if x[0] == 0x02)
        gen_time = pk.der(0x18, (now.strftime("%Y%m%d%H%M%S") + (".%03d" % self.fraction).rstrip("0") * bool(self.fraction) + "Z").encode())
        info = pk.seq(pk.integer(1), asked[0] if asked else pk.oid("1.2.3.4.1"), items[1], pk.integer(self.serial), gen_time, nonce)
        fields, _ = pk.signer_info(self.tsa, self.TST_INFO, info, [pk.ess_cert_id(self.tsa)])
        return pk.seq(pk.seq(pk.integer(0)), pk.signed_data(self.TST_INFO, info, [self.tsa.der], (), fields, ()))
    def status(self, request):
        ident, nonce = pk.ocsp_request(request)
        cert = next(x for x in (self.signer, self.tsa, self.checked, self.under, self.both) if pk.integer(x.serial) == pk.children(ident)[3])
        self.note("ocsp " + cert.cn)
        if "ocsp" in self.down: return self.DOWN
        now, this = self.issued("ocsp " + cert.cn)
        is_revoked = cert is self.signer and self.revoked is not None and self.asked.count("ocsp " + cert.cn) > self.revoked
        basic = pk.basic_ocsp(self.responder if cert is self.checked else cert.issuer, cert, pk.revoked(now, 1) if is_revoked else pk.GOOD, this,
                              None if self.lasts is None else now + datetime.timedelta(seconds=self.lasts), (ident, nonce), produced=now)
        self.answers.append((cert.cn, this.timestamp(), basic)); self.sent[-1] = basic
        return pk.ocsp_response(basic)
    def crl(self):
        self.note("crl")
        if "crl" in self.down: return self.DOWN
        now, this = self.issued("crl")
        crl = pk.Crl(self.root, this=this, next=now + datetime.timedelta(days=1))
        self.answers.append(("crl", this.timestamp(), crl)); self.sent[-1] = crl
        return crl
    def key_file(self, c, wd, cert):
        """Ключ сертифіката у PKCS #12: складає OpenSSL"""
        p = lambda x: os.path.join(wd, "%s.%s" % (cert.cn, x)); key = cert.key
        ec = pk.seq(pk.integer(1), pk.octets(key.d.to_bytes(32, "big")), pk.der(0xa0, pk.oid("1.2.840.10045.3.1.7")), pk.der(0xa1, pk.bits(key.pub)))
        open(p("key"), "w").write(pem("EC PRIVATE KEY", ec)); open(p("pem"), "w").write(pem("CERTIFICATE", cert.der))
        rc, out = c.ossl("pkcs12", "-export", "-inkey", p("key"), "-in", p("pem"), "-out", p("p12"), "-passout", "pass:testpassword")
        if rc != 0: raise RuntimeError("OpenSSL: " + out)
        return p("p12")

FRESHNESS, PASSED = "revocationFreshnessChecker", ("TOTAL-PASSED", "PASSED", "TS-0-SIGNATURE")
ERR_UNKNOWN, ERR_REVOKED, ECDSA_SHA256 = "4166 CERT_STATUS_UNKNOWN", "4165 CERT_STATUS_REVOKED", "1.2.840.10045.4.3.2"
S, A, T, C = "ocsp R-Signer", "ocsp R-TSA", "tsp", "crl"
#  Запити без параметра: формат, чи статус підписувача за СВС, параметри, що запитано
QUIET = [("CMS", False, {}, [S]), ("CAdES-BES", False, {}, [S]), ("CAdES-T", False, {}, [S, T, A]), ("CAdES-C", True, {}, [C, T]), ("CAdES-XL", False, {}, [S, T, A]),
         ("CAdES-A", False, {}, [S, T, A, T]), ("CAdES-B-LT", False, {}, [S, T, A]), ("CAdES-B-LTA", False, {}, [S, T, A, T]), ("CAdES-B-LT", True, {}, [C, T, A]),
         ("CAdES-XL", False, {"docs": 2}, [S, T, A, T]), ("CAdES-B-LT", False, {"docs": 2}, [S, T, A, T]), ("CAdES-A", False, {"docs": 2}, [S, T, A, T, T, T]),
         ("CAdES-XL", False, {"includeContentTS": True}, [S, T, A, T])]
#  Значення revocationFreshness, які не приймаються: ціле число секунд від 0 до 86400 (24 години: ETSI TS 119 172-4, REQ-4.2-03 c) ii)
BAD_FRESHNESS = (-1, 86401, 1.5, "0", True, None, [0])

def check_freshness(c, wd, lib):
    """options.revocationFreshness методів SIGN і BUILD_CMS_2PASS (секунди, 0-86400; значення - як у полі revocationFreshness політики
    валідації): дані про статус сертифікатів свіжі на час позначки часу підпису, отриманої в цьому виклику (без неї - на час виклику).
    Більше нуля - відповідь OCSP без nextUpdate видано пізніше, ніж за стільки секунд до цього часу, а СВС і відповідь з nextUpdate
    на цей час чинні: такі дані заново не запитуються, решта - отримується з мережі один раз. 0 - бібліотека чекає початку наступної
    секунди (до секунди) і отримує статус кожного сертифіката з мережі; дані, видані до цієї секунди, не свіжі (ETSI EN 319 102-1,
    5.2.5.4, примітка 2). Якщо й отримані дані не свіжі - CERT_STATUS_UNKNOWN і підпису немає. Сертифікат відповідача OCSP без
    id-pkix-ocsp-nocheck: дані про його статус оцінюються так само. Підпис, зроблений з параметром, VERIFY (FULL-ETSI) з тим самим
    revocationFreshness приймає за даними самого підпису. Без параметра запити - ті самі, що й без нього були. AUGMENT_CMS, який сам
    додає позначку часу підпису, рахує свій параметр від часу цієї позначки. INIT: ocsp.cacheTime і ocsp.maxFreshness - секунди."""
    sv = Fresh()
    certs = lambda: {x.cn: sv.key_file(c, wd, x) for x in (sv.signer, sv.by_crl, sv.checked, sv.under, sv.both)}
    keys = certs()
    #  Копія бібліотеки без мережі: перевіряє лише за даними самого підпису
    path = os.path.join(wd, "offline" + os.path.splitext(lib)[1]); shutil.copy(lib, path); offline = Ctx(path, c.openssl, False)
    offline.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(sv.root.der)]})
    def start(by_crl=False, init=None, cert=None, **state):
        """Бібліотека без кешів, вибрано ключ підписувача (by_crl - того, чий статус дає СВС; cert - цього); служби - у заданому стані"""
        c.call("CLOSE"); c.call("DEINIT")
        e, s, r = c.call("INIT", **dict({"cmProviders": {"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, "offline": False, "crlCache": {"path": ""},
                         "certCache": {"path": "", "trustedCerts": [b64(sv.root.der)]}, "tsp": {"url": sv.url + "/tsa", "forced": True, "certReq": True}}, **(init or {})))
        if e == 0 and cert is sv.under: e, s, _ = c.call("ADD_CERT", certificates=[b64(sv.sub.der)])
        if e == 0: e, s, _ = c.call("OPEN", provider="PKCS12", storage=keys[(cert or (sv.by_crl if by_crl else sv.signer)).cn], password="testpassword", mode="RO")
        if e == 0: e, s, _ = c.call("SELECT_KEY", id=c.call("KEYS")[2]["keys"][0]["id"])
        if e != 0: raise RuntimeError("the library with the services: %d %s" % (e, s))
        sv.reset(**state)
        return r
    def sign(fmt, freshness=None, docs=1, options=None, **params):
        options = dict(options or {}, **({} if freshness is None else {"revocationFreshness": freshness}))
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": fmt, "signAlgo": ECDSA_SHA256, "includeCert": True, "includeTime": True, "detachedData": False}, **params),
                         options=options, dataTbs=[{"id": str(i), "bytes": b64(DATA + b" %d" % i)} for i in range(docs)])
        return ("%d %s" % (e, s) if e != 0 else None), [base64.b64decode(x["bytes"]) for x in r.get("signatures", [])]
    def two_passes(fmt, freshness=None, **options):
        """Підпис у два проходи: підписані атрибути підписує SIGN (RAW); параметр - у options другого проходу"""
        e, s, r = c.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "signAlgo": ECDSA_SHA256}, options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": b64(DATA)}])
        cert_id = r["signerCertId"]
        tbs = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": b64(hashlib.sha256(DATA).digest()), "certId": cert_id, "includeSigningCert": True, "includeTime": True})[2]["step1"]["bytes"]
        raw = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": ECDSA_SHA256}, dataTbs=[{"id": "d", "bytes": tbs}])[2]["signatures"][0]["bytes"]
        sv.reset(sv.age, sv.lasts, sv.revoked, at_once=sv.at_once)
        e, s, r = c.call("BUILD_CMS_2PASS", step2={"bytes": tbs, "signatureFormat": fmt, "signAlgo": ECDSA_SHA256, "signBytes": raw, "digestAlgo": SHA256, "certId": cert_id, "contentBytes": b64(DATA),
                                                   "includeCert": True, "options": dict(options, **({} if freshness is None else {"revocationFreshness": freshness}))})
        return ("%d %s" % (e, s) if e != 0 else None), [base64.b64decode(x) for x in [r.get("step2", {}).get("bytes")] if x]
    def augment(sig, **options):
        """AUGMENT_CMS до CAdES-B-LT: помилка, доповнений підпис"""
        e, s, r = c.call("AUGMENT_CMS", signature={"bytes": b64(sig)}, signatureFormat="CAdES-B-LT", **({"options": options} if options else {}))
        return ("%d %s" % (e, s) if e != 0 else None), base64.b64decode(r.get("bytes", ""))
    def validated(sig, freshness, by=offline):
        """FULL-ETSI за політикою з цим revocationFreshness: результат, результат обмеження revocationFreshnessChecker, чим доведено час підпису"""
        if by is offline: by.call("REMOVE_CERT"); by.call("REMOVE_CRL")
        e, s, r = by.call("VERIFY", signature={"bytes": b64(sig)}, options={"validationType": "FULL-ETSI", "validationPolicy": {"revocationFreshness": freshness}})
        report = (r.get("signatureValidationReports") or [{}])[0]
        constraints = report.get("validationConstraintsEvaluationReport", {}).get("validationConstraints", [])
        return (report.get("signatureValidationStatus", {}).get("mainIndication", "%d %s" % (e, s)),
                next((x.get("validationStatus", {}).get("mainIndication") for x in constraints if x["validationConstraintIdentifier"] == FRESHNESS), None),
                report.get("validationTimeInfo", {}).get("bestSignatureTime", {}).get("poeObject"))
    def held(sig):
        """Дані про статус, які є в підписі: (про що, thisUpdate)"""
        return [(what, this) for what, this, data in sv.answers if data in sig]
    def after_stamp(what): return T in sv.asked and what in sv.asked[sv.asked.index(T):]
    def before_stamp(sig, i=0):
        """Запити до позначки часу i, дані яких є в підписі"""
        at = [j for j, x in enumerate(sv.asked) if x == T][i]
        return [sv.asked[j] for j in range(at) if sv.sent[j] is not None and sv.sent[j] in sig]
    def late(what, since=None):
        """Останній запит про це надійшов не раніше за час since (без нього - першої позначки часу), а якщо цей час має частку секунди - коли почалась наступна секунда"""
        at = sv.stamps[0] if since is None else since
        return max([t for x, t in zip(sv.asked, sv.times) if x == what] or [0]) >= (at if at == int(at) else int(at) + 1)
    def second():
        """Початок секунди: запити наступного виклику припадуть на одну секунду"""
        time.sleep(1.05 - time.time() % 1)
    name = lambda fmt, by_crl, kw={}: fmt + (", the status by a CRL" if by_crl else "") + "".join(", %s %s" % x for x in kw.items())

    #  Без параметра: ті самі запити в тому самому порядку
    for fmt, by_crl, kw, asked in QUIET:
        start(by_crl); err, sigs = sign(fmt, **kw)
        c.chk("no freshness, %s: the requests %s" % (name(fmt, by_crl, kw), asked), err is None and sv.asked == asked, "%s %s" % (err, sv.asked))
    start(); err, sigs = two_passes("CAdES-XL")
    c.chk("no freshness, CAdES-XL in two passes: the requests", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked))
    start(); err, sigs = sign("CAdES-BES"); sv.reset()
    err, sig = augment(sigs[0])
    c.chk("no freshness, AUGMENT_CMS to CAdES-B-LT: the requests", err is None and sv.asked == [T, A], "%s %s" % (err, sv.asked))

    #  0, дані видаються щойно: статус отримано після початку секунди, наступної за позначкою, у підписі - дані, видані після її часу
    in_signature = {"CAdES-XL": True, "CAdES-A": True, "CAdES-B-LT": True, "CAdES-B-LTA": True}
    for fmt, by_crl in (("CAdES-T", False), ("CAdES-C", True), ("CAdES-XL", False), ("CAdES-A", False), ("CAdES-B-LT", False), ("CAdES-B-LTA", False), ("CAdES-B-LT", True)):
        n = "freshness 0, " + name(fmt, by_crl)
        start(by_crl); err, sigs = sign(fmt, 0)
        if not c.chk(n + ": signed", err is None and len(sigs) == 1, err): continue
        c.chk(n + ": the status of the signer is asked after the time-stamp", after_stamp(C if by_crl else S), sv.asked)
        c.chk(n + ": the status of the signer is asked after the time-stamp, with a fraction of a second in its time - when the next second begins", late(C if by_crl else S), "%s %s %s" % (sv.stamps, sv.asked, sv.times))
        if in_signature.get(fmt):
            got = held(sigs[0])
            c.chk(n + ": the status data of the signer and of the TSA in the signature is issued not before the time-stamp",
                  {x for x, _ in got} == {C if by_crl else "R-Signer", "R-TSA"} and all(t >= sv.stamps[0] for _, t in got), "%s %s" % (sv.stamps, got))
        #  Без даних у підписі та з архівною позначкою (статус її служби до підпису не входить) перевіряє бібліотека з мережею
        by = offline if fmt in ("CAdES-XL", "CAdES-B-LT") else c
        c.chk(n + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0, by) == PASSED, validated(sigs[0], 0, by))
    #  Те, від чого параметр захищає: дані, отримані до позначки, VERIFY з revocationFreshness 0 свіжими не вважає
    start(); err, sigs = sign("CAdES-XL")
    c.chk("no freshness, CAdES-XL: the data obtained before the time-stamp is not fresh for VERIFY with revocationFreshness 0", err is None and validated(sigs[0], 0)[:2] != PASSED[:2], validated(sigs[0], 0) if sigs else err)

    #  0, дані видано до позначки (відповідач, що працює за СВС, дає thisUpdate цього СВС): помилка, підпису немає
    for fmt, by_crl, state in (("CAdES-T", False, {}), ("CAdES-XL", False, {}), ("CAdES-XL", False, {"lasts": 3600}), ("CAdES-A", False, {}), ("CAdES-B-LT", False, {}), ("CAdES-C", True, {}), ("CAdES-B-LT", True, {})):
        n = "freshness 0, %s, the data is issued 300 s before the request%s" % (name(fmt, by_crl), ", with nextUpdate" if state else "")
        start(by_crl, age=300, **state); err, sigs = sign(fmt, 0)
        c.chk(n + ": CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
        c.chk(n + ": the data is asked again after the time-stamp", after_stamp(C if by_crl else S), sv.asked)
        start(by_crl, age=300, **state); err, sigs = sign(fmt)
        c.chk(n + ": signed without the parameter", err is None and len(sigs) == 1, err)

    #  Більше нуля (120 с): відповідь без nextUpdate у межах - без нового запиту; старіша - отримується заново, один раз; і заново
    #  отримана старіша - помилка
    start(age=30); err, sigs = sign("CAdES-XL", 120)
    if c.chk("freshness 120, the response is issued 30 s before: signed without a new request", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked)):
        c.chk("freshness 120, the response is issued 30 s before: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(age=[300, 0]); err, sigs = sign("CAdES-XL", 120)
    if c.chk("freshness 120, the responses of the cache are issued 300 s before: each is asked again once, signed", err is None and sv.asked == [S, T, A, S, A], "%s %s" % (err, sv.asked)):
        got = held(sigs[0])
        c.chk("freshness 120, the responses of the cache are issued 300 s before: the responses in the signature are the ones obtained again", len(got) == 2 and all(t >= sv.stamps[0] for _, t in got), got)
        c.chk("freshness 120, the responses of the cache are issued 300 s before: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(age={S: [300, 0]}); err, sigs = sign("CAdES-XL", 120)
    c.chk("freshness 120, only the response about the signer is issued 300 s before: one new request, about the signer", err is None and len(sigs) == 1 and sv.asked == [S, T, A, S], "%s %s" % (err, sv.asked))
    start(age=300); err, sigs = sign("CAdES-XL", 120)
    c.chk("freshness 120, the response obtained again is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, A, S], "%s %s" % (err, sv.asked))
    start(age=300); err, sigs = sign("CAdES-XL")
    c.chk("no freshness, the response is issued 300 s before: its data is not accepted by VERIFY with revocationFreshness 120", err is None and validated(sigs[0], 120)[0] != PASSED[0], validated(sigs[0], 120) if sigs else err)
    #  Відповідь з nextUpdate чинна на час позначки: за правилом перевірки свіжа, скільки б секунд тому її не видано, - заново не запитується
    start(age=300, lasts=3600); err, sigs = sign("CAdES-XL", 120)
    if c.chk("freshness 120, the responses are issued 300 s before and have nextUpdate: signed without a new request", err is None and len(sigs) == 1 and sv.asked == [S, T, A], "%s %s" % (err, sv.asked)):
        c.chk("freshness 120, the responses are issued 300 s before and have nextUpdate: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    #  СВС свіжий до свого nextUpdate, скільки б секунд тому його не видано, - заново не завантажується
    start(True, age=30); err, sigs = sign("CAdES-C", 120)
    c.chk("freshness 120, the CRL is issued 30 s before: signed without a new request", err is None and sv.asked == [C, T], "%s %s" % (err, sv.asked))
    start(True, age=300, lasts=3600); err, sigs = sign("CAdES-B-LT", 120)
    if c.chk("freshness 120, the CRL is issued 300 s before and is in force: signed without a new request", err is None and sv.asked == [C, T, A], "%s %s" % (err, sv.asked)):
        c.chk("freshness 120, the CRL is issued 300 s before and is in force: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(True, age=300); err, sigs = sign("CAdES-C", 120)
    c.chk("freshness 120, CAdES-C, the CRL is issued 300 s before and is in force: signed without a new request", err is None and sv.asked == [C, T], "%s %s" % (err, sv.asked))
    start(True, age={C: 300}); err, sigs = sign("CAdES-B-LT", 120, 3)
    c.chk("freshness 120, CAdES-B-LT of 3 documents, the CRL is issued 300 s before and is in force: downloaded once", err is None and len(sigs) == 3 and sv.asked.count(C) == 1, "%s %s" % (err, sv.asked))
    start(age=300, lasts=3600); err, sigs = sign("CAdES-XL", 120, 3)
    c.chk("freshness 120, CAdES-XL of 3 documents, the responses are issued 300 s before and have nextUpdate: no new request", err is None and sv.asked == [S, T, A, T, T], "%s %s" % (err, sv.asked))
    #  Ланцюжок з проміжним ЦСК, статус якого дає лише СВС: старіша відповідь про підписувача запитується заново, чинний СВС - ні.
    #  З 0 такий ланцюжок підпису не дає, доки СВС не видано після позначки
    U = "ocsp R-Signer-Sub"
    start(cert=sv.under, age={U: [300, 0], C: 300}); err, sigs = sign("CAdES-T", 120)
    c.chk("freshness 120, the response about the signer is issued 300 s before, the CRL about its CA is in force: the response is asked again, the CRL is not downloaded again",
          err is None and len(sigs) == 1 and sv.asked == [U, C, T, A, U], "%s %s" % (err, sv.asked))
    start(cert=sv.under, age={C: 300}); err, sigs = sign("CAdES-T", 0)
    c.chk("freshness 0, the CRL about the CA of the signer is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs and sv.asked.count(C) == 2, "%s %s" % (err, sv.asked))
    #  Те, що за правилом свіже, заново не отримується - підпис є й тоді, коли служба не відповідає
    for freshness, age in ((120, 300), (7200, 10800)):
        for by_crl, what, state in ((True, "CRL", {"age": age}), (False, "response with nextUpdate", {"age": age, "lasts": 3600})):
            start(by_crl, **state); sign("CAdES-BES"); sv.reset(down=("ocsp", "crl"), **state)
            err, sigs = sign("CAdES-BES", freshness)
            c.chk("freshness %d, CAdES-BES, the %s of the cache is issued %d s before and is in force, the services do not respond: signed without a request" % (freshness, what, age),
                  err is None and len(sigs) == 1 and sv.asked == [], "%s %s" % (err, sv.asked))
    start(True, age=300); sign("CAdES-C"); sv.reset(age=300, down=("crl",)); err, sigs = sign("CAdES-C", 120)
    c.chk("freshness 120, CAdES-C, the CRL of the cache is issued 300 s before and is in force, its server does not respond: signed, only the time-stamp is asked for",
          err is None and len(sigs) == 1 and sv.asked == [T], "%s %s" % (err, sv.asked))
    for freshness in (7200, 86400):
        start(); err, sigs = sign("CAdES-XL", freshness)
        c.chk("freshness %d: signed" % freshness, err is None and len(sigs) == 1, err)

    #  Сертифікат скасовано між перевіркою до підпису і перевіркою після позначки
    for fmt in ("CAdES-T", "CAdES-XL", "CAdES-B-LT"):
        start(revoked=1); err, sigs = sign(fmt, 0)
        c.chk("freshness 0, %s, the certificate is revoked after the check before the signature: CERT_STATUS_REVOKED, no signature" % fmt, err == ERR_REVOKED and not sigs and after_stamp(S), "%s %s" % (err, sv.asked))
    start(revoked=1); err, sigs = sign("CAdES-XL")
    c.chk("no freshness, the certificate is revoked after the check before the signature: signed, the status is asked once", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked))

    #  Кілька документів одним запитом: дані кожного підпису свіжі на час його позначки
    for fmt, docs in (("CAdES-XL", 3), ("CAdES-B-LT", 2)):
        start(); err, sigs = sign(fmt, 0, docs)
        if not c.chk("freshness 0, %s of %d documents: signed" % (fmt, docs), err is None and len(sigs) == docs, err): continue
        stamps = [i for i, x in enumerate(sv.asked) if x == T] + [len(sv.asked)]
        c.chk("freshness 0, %s of %d documents: the status of the signer is asked after every time-stamp" % (fmt, docs), all(S in sv.asked[a:b] for a, b in zip(stamps, stamps[1:])), sv.asked)
        for i, sig in enumerate(sigs):
            got = held(sig)
            c.chk("freshness 0, %s of %d documents, signature %d: the status data is issued not before its time-stamp" % (fmt, docs, i),
                  {x for x, _ in got} == {"R-Signer", "R-TSA"} and all(t >= sv.stamps[i] for _, t in got), "%s %s" % (sv.stamps[i], got))
            c.chk("freshness 0, %s of %d documents, signature %d: VERIFY with revocationFreshness 0" % (fmt, docs, i), validated(sig, 0) == PASSED, validated(sig, 0))

    #  Позначка часу даних: статус її служби теж свіжий на час позначки підпису
    start(); err, sigs = sign("CAdES-XL", 0, includeContentTS=True)
    if c.chk("freshness 0, CAdES-XL with a content time-stamp: signed", err is None and len(sigs) == 1 and len(sv.stamps) == 2, err):
        got = held(sigs[0])
        c.chk("freshness 0, CAdES-XL with a content time-stamp: the status data is issued not before the signature time-stamp", len(got) >= 2 and all(t >= sv.stamps[1] for _, t in got), "%s %s" % (sv.stamps, got))
        c.chk("freshness 0, CAdES-XL with a content time-stamp: VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))

    #  Два проходи: параметр - у options другого проходу
    for fmt in ("CAdES-XL", "CAdES-B-LT"):
        start(); err, sigs = two_passes(fmt, 0)
        if c.chk("freshness 0, %s in two passes: signed, the status is asked after the time-stamp" % fmt, err is None and len(sigs) == 1 and after_stamp(S), "%s %s" % (err, sv.asked)):
            got = held(sigs[0])
            c.chk("freshness 0, %s in two passes: the status data is issued not before the time-stamp" % fmt, {x for x, _ in got} == {"R-Signer", "R-TSA"} and all(t >= sv.stamps[0] for _, t in got), got)
            c.chk("freshness 0, %s in two passes: VERIFY with revocationFreshness 0" % fmt, validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
        start(age=300); err, sigs = two_passes(fmt, 0)
        c.chk("freshness 0, %s in two passes, the data is issued 300 s before: CERT_STATUS_UNKNOWN, no signature" % fmt, err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
    start(revoked=1); err, sigs = two_passes("CAdES-XL", 0)
    c.chk("freshness 0, CAdES-XL in two passes, the certificate is revoked after the check before the time-stamp: CERT_STATUS_REVOKED", err == ERR_REVOKED and not sigs, err)
    start(age={S: [300, 0]}); err, sigs = two_passes("CAdES-XL", 120)
    c.chk("freshness 120, CAdES-XL in two passes, the response about the signer is issued 300 s before: one new request", err is None and len(sigs) == 1 and sv.asked == [S, T, A, S], "%s %s" % (err, sv.asked))

    #  Без позначки часу підпису параметр нічого не робить: статус перед підписом визначається, як без нього, - з кешем
    for fmt in ("CMS", "CAdES-BES"):
        start(); sign(fmt); sv.reset()
        for freshness in (0, 120):
            err, sigs = sign(fmt, freshness)
            c.chk("freshness %d, %s: no signature time-stamp, the response of the cache is used as without the parameter" % (freshness, fmt), err is None and len(sigs) == 1 and sv.asked == [], "%s %s" % (err, sv.asked))
        start(age=300); err, sigs = sign(fmt, 0)
        c.chk("freshness 0, %s, the first call, the response is issued 300 s before: signed as without the parameter, one request" % fmt, err is None and len(sigs) == 1 and sv.asked == [S], "%s %s" % (err, sv.asked))

    #  Параметр не того виду або не з його меж (SIGN, другий прохід, AUGMENT_CMS); разом з підписом без статусу сертифіката
    start(); err, sigs = sign("CAdES-BES"); plain = sigs[0]
    for bad in BAD_FRESHNESS:
        start(); err, sigs = sign("CAdES-XL", options={"revocationFreshness": bad})
        c.chk("revocationFreshness %s: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))
        start(); err, sigs = two_passes("CAdES-XL", revocationFreshness=bad)
        c.chk("revocationFreshness %s in two passes: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))
        start(); err, sig = augment(plain, revocationFreshness=bad)
        c.chk("AUGMENT_CMS, revocationFreshness %s: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not sig and sv.asked == [], "%s %s" % (err, sv.asked))
    start(); err, sig = augment(plain, revocationFreshness=86400)
    c.chk("AUGMENT_CMS, revocationFreshness 86400: augmented", err is None and len(sig) > len(plain), err)
    start(); err, sigs = two_passes("CAdES-XL", 86400)
    c.chk("revocationFreshness 86400 in two passes: signed", err is None and len(sigs) == 1, err)
    for what, fmt, options, params in (("ignoreCertStatus", "CAdES-T", {"ignoreCertStatus": True}, {}), ("a signature without the certificate (RAW)", "RAW", {}, {}),
                                       ("a signature without the certificate (CMS)", "CMS", {}, {"includeCert": False})):
        start(); err, sigs = sign(fmt, 0, options=options, **params)
        c.chk("revocationFreshness with %s: INVALID_PARAMETER" % what, err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))
    start(); err, sigs = two_passes("CAdES-T", 0, ignoreCertStatus=True)
    c.chk("revocationFreshness with ignoreCertStatus in two passes: INVALID_PARAMETER", err == ERR_PARAMETER and not sigs, err)

    #  Без мережі, CAdES-BES (позначки часу немає): параметр нічого не робить, чинний СВС кешу придатний
    for freshness, age, signed in ((None, 300, True), (120, 30, True), (120, 300, True), (7200, 10800, True), (0, 30, True)):
        start(True, init={"offline": True}); c.call("ADD_CRL", bytes=b64(pk.Crl(sv.root, this=datetime.datetime.now(pk.UTC) - datetime.timedelta(seconds=age))))
        err, sigs = sign("CAdES-BES", freshness)
        c.chk("offline, freshness %s, the CRL of the cache is issued %d s before: %s" % (freshness, age, "signed" if signed else "CRL_EXPIRED, no signature"),
              (err is None and len(sigs) == 1) if signed else (err == "4180 CRL_EXPIRED" and not sigs), err)

    #  AUGMENT_CMS сам додає позначку часу підпису: параметр рахується від її часу
    start(); err, sigs = sign("CAdES-BES"); sv.reset()
    err, sig = augment(sigs[0], revocationFreshness=0)
    if c.chk("AUGMENT_CMS adds the time-stamp, freshness 0: the status of the signer is asked after the time-stamp", err is None and after_stamp(S), "%s %s" % (err, sv.asked)):
        got = held(sig)
        c.chk("AUGMENT_CMS adds the time-stamp, freshness 0: the status data is issued not before the time-stamp", {x for x, _ in got} == {"R-Signer", "R-TSA"} and all(t >= sv.stamps[0] for _, t in got), "%s %s" % (sv.stamps, got))
        c.chk("AUGMENT_CMS adds the time-stamp, freshness 0: VERIFY with revocationFreshness 0", validated(sig, 0) == PASSED, validated(sig, 0))
    start(age=300); err, sigs = sign("CAdES-BES"); sv.reset(300)
    err, sig = augment(sigs[0], revocationFreshness=0)
    c.chk("AUGMENT_CMS adds the time-stamp, freshness 0, the data is issued 300 s before: asked again, augmented with what is obtained", err is None and after_stamp(S) and sig, "%s %s" % (err, sv.asked))
    #  Без параметра AUGMENT_CMS бере дані кешів, видані за останні 7200 с; з параметром 120 старішу відповідь кешу запитує заново
    start(age=300); err, sigs = sign("CAdES-T"); sv.reset(300)
    err, sig = augment(sigs[0])
    c.chk("AUGMENT_CMS without the parameter, the response of the cache about the signer is issued 300 s before: it is not asked again", err is None and S not in sv.asked, "%s %s" % (err, sv.asked))
    sv.reset(300); err, sig = augment(sigs[0], revocationFreshness=120)
    c.chk("AUGMENT_CMS, freshness 120, the response of the cache about the signer is issued 300 s before: it is asked again", err is None and sv.asked.count(S) == 1, "%s %s" % (err, sv.asked))

    #  Позначка видається одразу, усі запити до неї - в одній секунді: з 0 статус отримується після позначки. Час позначки без
    #  частки секунди бібліотека не чекає (відповідь тієї самої секунди видано не раніше за позначку); з часткою - чекає початку
    #  наступної секунди
    for fmt, fraction in (("CAdES-T", 0), ("CAdES-XL", 0), ("CAdES-B-LT", 0), ("CAdES-XL", 417), ("CAdES-B-LT", 417)):
        n = "freshness 0, %s, the time-stamp is given at once%s" % (fmt, ", its time has a fraction of a second" if fraction else "")
        start(at_once=True, fraction=fraction); second(); err, sigs = sign(fmt, 0)
        if not c.chk(n + ": signed", err is None and len(sigs) == 1, err): continue
        c.chk(n + ": the status of the signer and of the TSA is asked after the time-stamp", sv.asked == [S, T, A, S, A], sv.asked)
        c.chk(n + ": the status is asked after the time-stamp, with a fraction of a second in its time - when the next second begins", late(S) and late(A), "%s %s %s" % (sv.stamps, sv.asked, sv.times))
        if fmt != "CAdES-T":
            c.chk(n + ": the status data in the signature is obtained after the time-stamp", len(held(sigs[0])) == 2 and not before_stamp(sigs[0]), "%s %s" % (held(sigs[0]), before_stamp(sigs[0])))
            c.chk(n + ": the status data in the signature is issued not before the time-stamp", all(t >= sv.stamps[0] for _, t in held(sigs[0])), "%s %s" % (sv.stamps, held(sigs[0])))
            c.chk(n + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    start(at_once=True); second(); err, sigs = sign("CAdES-XL", 0, 3)
    if c.chk("freshness 0, CAdES-XL of 3 documents, the time-stamps are given at once: the status is asked after every time-stamp",
             err is None and len(sigs) == 3 and sv.asked == [S, T, A, S, A, T, S, A, T, S, A], "%s %s" % (err, sv.asked)):
        c.chk("freshness 0, CAdES-XL of 3 documents, the time-stamps are given at once: the status data of every signature is obtained after its time-stamp",
              not any(before_stamp(sig, i) for i, sig in enumerate(sigs)), [before_stamp(sig, i) for i, sig in enumerate(sigs)])
    start(at_once=True); second(); err, sigs = two_passes("CAdES-XL", 0)
    c.chk("freshness 0, CAdES-XL in two passes, the time-stamp is given at once: the status of the signer and of the TSA is asked after the time-stamp",
          err is None and len(sigs) == 1 and sv.asked == [S, T, A, S, A], "%s %s" % (err, sv.asked))
    start(at_once=True); second(); err, sigs = sign("CAdES-BES"); sv.reset(at_once=True)
    err, sig = augment(sigs[0], revocationFreshness=0)
    c.chk("AUGMENT_CMS adds the time-stamp given at once, freshness 0: the status of the signer is asked after the time-stamp", err is None and after_stamp(S), "%s %s" % (err, sv.asked))

    #  Відповідач з власним сертифікатом без id-pkix-ocsp-nocheck: статус цього сертифіката дає СВС, і дані про нього оцінюються так
    #  само, як VERIFY: з 0 цей СВС має бути виданий після позначки
    start(cert=sv.checked); err, sigs = sign("CAdES-B-LT", 0)
    if c.chk("freshness 0, CAdES-B-LT, the certificate of the responder is checked by a CRL: signed", err is None and len(sigs) == 1, err):
        c.chk("freshness 0, CAdES-B-LT, the certificate of the responder is checked by a CRL: the CRL is downloaded after the time-stamp", after_stamp(C), sv.asked)
        c.chk("freshness 0, CAdES-B-LT, the certificate of the responder is checked by a CRL: VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    start(cert=sv.checked, age={C: 300}); err, sigs = sign("CAdES-B-LT", 0)
    c.chk("freshness 0, CAdES-B-LT, the CRL about the certificate of the responder is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
    start(cert=sv.checked, age={C: 300}); err, sigs = sign("CAdES-B-LT")
    c.chk("no freshness, CAdES-B-LT, the CRL about the certificate of the responder is issued 300 s before: signed", err is None and len(sigs) == 1, err)
    for fmt in ("CAdES-T", "CAdES-XL"):
        n = "%s, the certificate of the responder is checked by a CRL" % fmt
        start(cert=sv.checked); err, sigs = sign(fmt, 0)
        if c.chk("freshness 0, %s: signed, the CRL is downloaded after the time-stamp, with a fraction of a second in its time - when the next second begins" % n, err is None and len(sigs) == 1 and after_stamp(C) and late(C), "%s %s" % (err, sv.asked)):
            c.chk("freshness 0, %s: VERIFY with revocationFreshness 0" % n, validated(sigs[0], 0, c) == PASSED, validated(sigs[0], 0, c))
        start(cert=sv.checked, age={C: 300}); err, sigs = sign(fmt, 0)
        c.chk("freshness 0, %s issued 300 s before: CERT_STATUS_UNKNOWN, no signature" % n, err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
        start(cert=sv.checked, age={C: 300}); err, sigs = sign(fmt, 120)
        c.chk("freshness 120, %s issued 300 s before and in force: signed, the CRL is downloaded once" % n, err is None and len(sigs) == 1 and sv.asked.count(C) == 1, "%s %s" % (err, sv.asked))
        start(cert=sv.checked, age={C: 300}); err, sigs = sign(fmt)
        c.chk("no freshness, %s: signed, the CRL is not asked for" % n, err is None and len(sigs) == 1 and C not in sv.asked, "%s %s" % (err, sv.asked))

    #  CAdES-B-LT: свіжими мають бути й дані, які бере лише перевірка підпису перед доповненням: з validationByCrl статус підписувача
    #  вона визначає за СВС, а підписання - за OCSP
    by_crls = {"validationByCrl": True}
    start(cert=sv.both, init=by_crls, age={C: 300}); err, sigs = sign("CAdES-B-LT", 0)
    c.chk("freshness 0, CAdES-B-LT, validationByCrl, the CRL is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
    start(cert=sv.both, init=by_crls, age={C: 300}); err, sigs = sign("CAdES-B-LT", 120)
    c.chk("freshness 120, CAdES-B-LT, validationByCrl, the CRL is issued 300 s before and is in force: signed", err is None and len(sigs) == 1, err)

    #  Служби не відповідають, CAdES-BES (позначки часу немає): параметр нічого не робить, підпис - з даними кешу
    for by_crl in (False, True):
        start(by_crl); sign("CAdES-BES"); sv.server.shutdown(); sv.server.server_close(); time.sleep(1.02 - time.time() % 1)
        n = "the %s does not respond, CAdES-BES" % ("server of the CRL" if by_crl else "OCSP responder")
        for freshness in (0, 120):
            err, sigs = sign("CAdES-BES", freshness)
            c.chk("%s, freshness %d: signed with the data of the cache" % (n, freshness), err is None and len(sigs) == 1, err)
        sv = Fresh(); keys = certs()

    #  Час позначки без частки секунди: статус запитується одразу, у ту саму секунду
    start(at_once=True); second(); err, sigs = sign("CAdES-XL", 0)
    c.chk("freshness 0, CAdES-XL, the time of the time-stamp has no fraction of a second: signed without a wait",
          err is None and len(sigs) == 1 and sv.asked == [S, T, A, S, A] and max(sv.times) < sv.stamps[0] + 1, "%s %s %s %s" % (err, sv.asked, sv.stamps, sv.times))
    #  Годинники служби позначок і відповідача можуть розходитись на секунду кожен (Закон 2155-VIII, ст. 26, ч. 2; Вимоги, затверджені
    #  постановою КМУ № 764 від 28.06.2024, п. 45): відповідь, видану раніше за позначку не більш як на 2 с, з 0 бібліотека запитує
    #  заново через секунду, щонайбільше двічі; старішу - ні
    for behind, asked in ((1, [S, T, A, S, S, A]), (2, [S, T, A, S, S, S, A])):
        start(age=behind, at_once=True); second(); err, sigs = sign("CAdES-XL", 0)
        if c.chk("freshness 0, CAdES-XL, the clock of the responder is %d s behind: signed, the response is asked again a second later" % behind,
                 err is None and len(sigs) == 1 and sv.asked == asked, "%s %s" % (err, sv.asked)):
            c.chk("freshness 0, CAdES-XL, the clock of the responder is %d s behind: VERIFY with revocationFreshness 0" % behind, validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    start(age=3, at_once=True); second(); err, sigs = sign("CAdES-XL", 0)
    c.chk("freshness 0, CAdES-XL, the clock of the responder is 3 s behind: CERT_STATUS_UNKNOWN, no signature, the response is not asked again",
          err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, A, S], "%s %s" % (err, sv.asked))
    start(age={S: [1, 1, 2, 3]}, at_once=True); second(); err, sigs = sign("CAdES-XL", 0)
    c.chk("freshness 0, CAdES-XL, the responses stay a second older than the time-stamp: CERT_STATUS_UNKNOWN after two repeated requests",
          err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, A, S, S, S], "%s %s" % (err, sv.asked))

    #  Годинник відповідача попереду на 5 с: відповідь, отриману до позначки, видано ніби після неї, та з 0 статус однаково
    #  отримується з мережі після позначки, а не з кешу
    for fmt, asked in (("CAdES-XL", [S, T, A, S, A]),):
        start(age=-5); err, sigs = sign(fmt, 0)
        c.chk("freshness 0, %s, the clock of the responder is 5 s ahead: signed, the status is asked again from the network %s" % (fmt, asked),
              err is None and len(sigs) == 1 and sv.asked == asked, "%s %s" % (err, sv.asked))

    #  INIT: ocsp.cacheTime і ocsp.maxFreshness - секунди, у параметрах і в результаті
    r = start()
    c.chk("INIT: ocsp.cacheTime and ocsp.maxFreshness are 1800 and 7200 seconds by default", (r.get("ocsp", {}).get("cacheTime"), r.get("ocsp", {}).get("maxFreshness")) == (1800, 7200), r.get("ocsp"))
    r = start(init={"ocsp": {"cacheTime": 2, "maxFreshness": 60}})
    c.chk("INIT: ocsp.cacheTime 2 and ocsp.maxFreshness 60 are returned", (r.get("ocsp", {}).get("cacheTime"), r.get("ocsp", {}).get("maxFreshness")) == (2, 60), r.get("ocsp"))
    start(init={"ocsp": {"cacheTime": 2}}); second(); sign("CMS"); err, sigs = sign("CMS")
    c.chk("INIT ocsp.cacheTime 2: a response is taken from the cache in the next call", err is None and sv.asked == [S], "%s %s" % (err, sv.asked))
    time.sleep(3.1); err, sigs = sign("CMS")
    c.chk("INIT ocsp.cacheTime 2: a response is asked again after 3 seconds", err is None and sv.asked == [S, S], "%s %s" % (err, sv.asked))
    start(); second(); sign("CMS"); time.sleep(3.1); err, sigs = sign("CMS")
    c.chk("INIT without ocsp.cacheTime: a response is taken from the cache after 3 seconds", err is None and sv.asked == [S], "%s %s" % (err, sv.asked))
    start(init={"ocsp": {"maxFreshness": 60}}, age=300); err, sigs = sign("CMS")
    c.chk("INIT ocsp.maxFreshness 60: a response issued 300 s before is refused", err == "4198 OCSP_RESPONSE_INVALID" and not sigs, err)
    start(init={"ocsp": {"maxFreshness": 600}}, age=300); err, sigs = sign("CMS")
    c.chk("INIT ocsp.maxFreshness 600: a response issued 300 s before is used", err is None and len(sigs) == 1, err)
    c.call("CLOSE"); c.call("DEINIT"); offline.call("DEINIT")
    sv.server.shutdown()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--pkcs11")
    ap.add_argument("--pin")
    ap.add_argument("--no-vendor-interface", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    c = Ctx(args.lib, args.openssl, args.verbose)
    print("OpenSSL:", c.ossl("version")[1])
    providers = [{"lib": "cm-pkcs12"}]
    if args.pkcs11: providers.append({"lib": "cm-pkcs11", "config": {"modules": [{"name": args.pkcs11}]}})
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": providers}, offline=True)
    if e != 0:
        print("INIT:", e, s); return 2
    #  Копію бібліотеки, яку завантажено, Windows не дає видалити
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as wd:
        ca = Ca(c, wd)
        contents = [Content(wd, name, data) for name, data in (("small", b"UAPKI cross-check"), ("other", b"other data"), ("empty", b""),
                                                              ("long", os.urandom(TOKEN_EDDSA_MAX)), ("big", os.urandom(BIG)))]
        print("=== F. file keys")
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "sign.p12"), password="testpassword", mode="CREATE")
        if c.chk("create a storage", e == 0, "%d %s" % (e, s)):
            check_keys(c, wd, ca, contents, False, True)
            c.call("CLOSE")
        if args.pkcs11 and args.pin:
            print("=== T. keys on a token")
            e, s, r = c.call("STORAGES", provider="PKCS11")
            storages = r.get("storages", [])
            if c.chk("a token is present", e == 0 and len(storages) > 0, "%d %s" % (e, s)):
                print("token: %s, firmware %s" % (storages[0].get("model"), storages[0].get("firmwareVersion")))
                e, s, _ = c.call("OPEN", provider="PKCS11", storage=storages[0]["id"], password=args.pin, mode="RW")
                if c.chk("the token is opened with the PIN (no second attempt)", e == 0, "%d %s" % (e, s)):
                    before = sorted(x["id"] for x in c.call("KEYS")[2].get("keys", []))
                    check_keys(c, wd, ca, contents, True, not args.no_vendor_interface)
                    after = sorted(x["id"] for x in c.call("KEYS")[2].get("keys", []))
                    c.chk("the token has the keys it had before", after == before, "%d -> %d" % (len(before), len(after)))
                    c.call("CLOSE")
        else:
            c.skip("T. keys on a token", "no --pkcs11 and --pin")
        print("=== P. what is written")
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "written.p12"), password="testpassword", mode="CREATE")
        if c.chk("create a storage", e == 0, "%d %s" % (e, s)):
            check_created(c, wd, ca)
            c.call("CLOSE")
        print("=== S. services")
        check_services(c, wd)
        print("=== R. freshness of the status data")
        check_freshness(c, wd, args.lib)
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
