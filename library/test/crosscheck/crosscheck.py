#!/usr/bin/env python3
"""
Наскрізна перевірка бібліотеки uapki та звірка з OpenSSL.

  A. Ключі, створені бібліотекою (усі алгоритми файлового сховища): запит на сертифікат, підпис кожним
     алгоритмом ключа, перевірка, відмова для зміненого повідомлення; запит перевіряє OpenSSL.
  B. Ключі й сертифікати, створені OpenSSL: ланцюжок сертифікатів, підпис CMS від OpenSSL, читання ключа з
     PKCS #12, підпис CMS бібліотекою, який перевіряє OpenSSL.
  C. SM2: підписи в обидва боки.
  D. Перенесення ключів: експорт без шифрування і з паролем (режими загортання ключа), імпорт в інше
     сховище, відмова для неправильного пароля і для застарілих шифрів, сумісність з OpenSSL.
  E. SLH-DSA: приклад ключа з RFC 9909, геш-функція для вмісту CMS за RFC 9814.
  F. PKCS #12 від OpenSSL з однією ітерацією: MacData.iterations за замовчуванням 1 (RFC 7292, розділ 4), сховище
     відкривається; те, що бібліотека пише в нього (зміна пароля, новий ключ), має 10000 ітерацій, як нове сховище.

    python3 crosscheck.py --lib <libuapki> [--openssl <openssl>] [--verbose]

Те, чого не вміє встановлений OpenSSL (ML-DSA, SLH-DSA і підписи CMS з Ed25519 - з версії 3.5, перевірка підписів CMS з SM2 -
з версії 4.0), пропускається з позначкою SKIP і причиною. Повна перевірка - з OpenSSL 4.0 і новішим.
Код завершення 0, якщо жодна перевірка не дала FAIL.
"""
import argparse, base64, ctypes, hashlib, json, os, re, subprocess, sys, tempfile

OIDS = {
    "dstu4145": "1.2.804.2.1.1.1.1.3.1.1", "ec": "1.2.840.10045.2.1", "rsa": "1.2.840.113549.1.1.1", "sm2": "1.0.14888.3.0.14",
    "mldsa44": "2.16.840.1.101.3.4.3.17", "mldsa65": "2.16.840.1.101.3.4.3.18", "mldsa87": "2.16.840.1.101.3.4.3.19",
    "p256": "1.2.840.10045.3.1.7", "p384": "1.3.132.0.34", "p521": "1.3.132.0.35", "sm2p256": "1.2.156.10197.1.301",
    "sm2sm3": "1.2.156.10197.1.501",
    "kalyna128kw": "1.2.804.2.1.1.1.1.1.3.10.1", "kalyna256kw": "1.2.804.2.1.1.1.1.1.3.10.2", "kalyna512kw": "1.2.804.2.1.1.1.1.1.3.10.3",
    "aes128kwp": "2.16.840.1.101.3.4.1.8", "aes192kwp": "2.16.840.1.101.3.4.1.28", "aes256kwp": "2.16.840.1.101.3.4.1.48",
    "kalyna256cbc": "1.2.804.2.1.1.1.1.1.3.5.2", "aes256cbc": "2.16.840.1.101.3.4.1.42",
    "gost28147cfb": "1.2.804.2.1.1.1.1.1.1.3", "tdescbc": "1.2.840.113549.3.7", "hmacsha1": "1.2.840.113549.2.7",
}
#  SLH-DSA (FIPS 205, RFC 9909): ідентифікатори наборів параметрів ідуть підряд
SLHDSA = [("SLH-DSA-%s-%s" % (h, s), "2.16.840.1.101.3.4.3.%d" % (20 + 6 * i + j))
          for i, h in enumerate(("SHA2", "SHAKE")) for j, s in enumerate(("128s", "128f", "192s", "192f", "256s", "256f"))]
OWN_KEYS = [
    ("DSTU 4145 M257", OIDS["dstu4145"], "1.2.804.2.1.1.1.1.3.1.1.2.6", None),
    ("ECDSA P-256", OIDS["ec"], OIDS["p256"], "ec"), ("ECDSA P-384", OIDS["ec"], OIDS["p384"], "ec"), ("ECDSA P-521", OIDS["ec"], OIDS["p521"], "ec"),
    ("RSA 2048", OIDS["rsa"], "2048", "rsa"),
    ("ML-DSA-44", OIDS["mldsa44"], None, "mldsa"), ("ML-DSA-65", OIDS["mldsa65"], None, "mldsa"), ("ML-DSA-87", OIDS["mldsa87"], None, "mldsa"),
    ("DSTU 9212 mode 1", "1.2.804.2.1.1.1.1.3.9.1", None, None), ("DSTU 9212 mode 2", "1.2.804.2.1.1.1.1.3.9.2", None, None),
    ("DSTU 9212 mode 3", "1.2.804.2.1.1.1.1.3.9.3", None, None), ("DSTU 9212 mode 4", "1.2.804.2.1.1.1.1.3.9.4", None, None),
    ("SM2", OIDS["sm2"], OIDS["sm2p256"], "sm2"),
    ("Ed25519", "1.3.101.112", None, "ed"), ("Ed448", "1.3.101.113", None, "ed"),
] + [(name, oid, None, "slhdsa") for name, oid in SLHDSA]
OPENSSL_KEYS = [
    ("RSA 2048, SHA-256", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "sha256", "rsa"),
    ("ECDSA P-256, SHA-256", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "sha256", "ec"),
    ("ECDSA P-384, SHA3-384", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "sha3-384", "ec"),
    ("ECDSA P-521, SHA-512", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"], "sha512", "ec"),
    ("ML-DSA-44", ["-algorithm", "ML-DSA-44"], None, "mldsa"), ("ML-DSA-65", ["-algorithm", "ML-DSA-65"], None, "mldsa"), ("ML-DSA-87", ["-algorithm", "ML-DSA-87"], None, "mldsa"),
    ("SM2, SM3", ["-algorithm", "SM2"], "sm3", "sm2"),
    ("Ed25519", ["-algorithm", "ED25519"], None, "ed"), ("Ed448", ["-algorithm", "ED448"], None, "ed"),
] + [(name, ["-algorithm", name], None, "slhdsa") for name, _ in SLHDSA]

class Ctx:
    def __init__(self, lib, openssl, verbose):
        self.lib = ctypes.CDLL(lib)
        self.lib.process.restype = ctypes.c_void_p
        self.lib.process.argtypes = [ctypes.c_char_p]
        self.lib.json_free.argtypes = [ctypes.c_void_p]
        self.openssl = openssl
        self.verbose = verbose
        self.passed = self.failed = self.skipped = 0
        self.version = tuple(int(x) for x in re.search(r"(\d+)\.(\d+)", self.ossl("version")[1]).groups())
    def call(self, method, **params):
        req = {"method": method}
        if params: req["parameters"] = params
        p = self.lib.process(json.dumps(req).encode())
        s = ctypes.string_at(p).decode()
        self.lib.json_free(p)
        j = json.loads(s)
        return j["errorCode"], j.get("error", ""), j.get("result", {})
    def ossl(self, *args):
        p = subprocess.run([self.openssl] + list(args), capture_output=True, text=True)
        return p.returncode, (p.stdout + p.stderr).strip()
    def chk(self, name, cond, detail=""):
        if cond:
            self.passed += 1
            if self.verbose: print("ok    " + name)
        else:
            self.failed += 1
            print("FAIL  " + name + ((" - " + str(detail)[:300]) if detail else ""))
        return bool(cond)
    def skip(self, name, why):
        self.skipped += 1
        print("SKIP  " + name + " - " + why)

def b64(data): return base64.b64encode(data).decode()
def rd(path): return open(path, "rb").read()

def tlv(d, i):
    l = d[i + 1]; h = 2
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(d[i + 2:i + 2 + n], "big"); h = 2 + n
    return i + h, l

def spki_of_csr(csr):
    i, _ = tlv(csr, 0); i, _ = tlv(csr, i)
    for _ in range(2):
        j, l = tlv(csr, i); i = j + l
    j, l = tlv(csr, i)
    return csr[i:j + l]

def children(d):
    i, l = tlv(d, 0); end = i + l; out = []
    while i < end:
        j, l = tlv(d, i); out.append((d[j:j + l], d[i:j + l])); i = j + l
    return out

DATA = b"UAPKI cross-check"
D = b64(DATA)

def sm2_id(c, option):
    """Ідентифікатор підписувача SM2, який бере бібліотека. Для OpenSSL він типовий з версії 4.0, старіші без явного
    параметра беруть порожній."""
    return [] if c.version >= (4, 0) else [option, "distid:1234567812345678"]

def no_cms_verify(c, kind):
    """Чому цей OpenSSL не може перевірити підпис CMS; None - може."""
    if kind == "ed" and c.version < (3, 5): return "OpenSSL before 3.5 has no CMS signatures without a separate digest"
    if kind == "sm2" and c.version < (4, 0): return "OpenSSL before 4.0 takes an empty SM2 identifier here, cms -verify has no option to give it"
    return None

def raw_sign_verify(c, name, alg, spki):
    e, s, r = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": alg}, dataTbs=[{"id": "d", "bytes": D}])
    if not c.chk("%s: sign %s" % (name, alg), e == 0, "%d %s" % (e, s)): return None
    sig = r["signatures"][0]["bytes"]
    e, s, v = c.call("VERIFY", signature={"bytes": sig, "content": D}, signParams={"signAlgo": alg}, signerPubkey={"spki": b64(spki)})
    c.chk("%s: verify %s" % (name, alg), e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
    e, s, v = c.call("VERIFY", signature={"bytes": sig, "content": b64(DATA + b"x")}, signParams={"signAlgo": alg}, signerPubkey={"spki": b64(spki)})
    c.chk("%s: another message is rejected, %s" % (name, alg), not (e == 0 and v.get("statusSignature") == "VALID"))
    return sig

def has(c, kind):
    if kind in ("mldsa", "slhdsa"): return {"mldsa": "ML-DSA", "slhdsa": "SLH-DSA"}[kind] in c.ossl("list", "-signature-algorithms")[1]
    if kind == "sm2": return c.ossl("genpkey", "-algorithm", "SM2", "-out", os.devnull)[0] == 0
    return True

def part_a(c, wd):
    print("=== A. keys made by the library")
    store = os.path.join(wd, "own.p12")
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=store, password="testpassword", mode="CREATE")
    if not c.chk("create a storage", e == 0, "%d %s" % (e, s)): return {}
    keys = {}
    for name, mech, param, okind in OWN_KEYS:
        kw = {"mechanismId": mech, "label": name}
        if param: kw["parameterId"] = param
        e, s, r = c.call("CREATE_KEY", **kw)
        if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): continue
        e, s, sel = c.call("SELECT_KEY", id=r["id"])
        algs = sel.get("signAlgo", [])
        c.chk("%s: has signature algorithms" % name, e == 0 and len(algs) > 0)
        e, s, r = c.call("GET_CSR")
        if not c.chk("%s: certificate request" % name, e == 0, "%d %s" % (e, s)): continue
        csr = base64.b64decode(r["bytes"]); spki = spki_of_csr(csr)
        e, s, v = c.call("VERIFY_CSR", bytes=r["bytes"])
        c.chk("%s: the request verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s" % (e, s))
        if okind:
            if has(c, okind):
                open(os.path.join(wd, "own.csr"), "wb").write(csr)
                rc, out = c.ossl("req", "-inform", "DER", "-in", os.path.join(wd, "own.csr"), "-verify", "-noout", *(sm2_id(c, "-vfyopt") if okind == "sm2" else []))
                #  OpenSSL 3.0 завершується з кодом 0 і тоді, коли підпис неправильний
                c.chk("%s: OpenSSL verifies the request" % name, rc == 0 and "verify OK" in out, out)
            else:
                c.skip("%s: OpenSSL verifies the request" % name, "this OpenSSL has no such algorithm")
        for alg in algs:
            raw_sign_verify(c, name, alg, spki)
        keys[name] = (algs[0] if algs else None, spki)
    c.call("CLOSE")
    return keys

def part_b(c, wd):
    print("=== B. keys and certificates made by OpenSSL")
    for k, (name, genargs, md, kind) in enumerate(OPENSSL_KEYS):
        if not has(c, kind):
            c.skip(name, "this OpenSSL has no such algorithm"); continue
        p = lambda f: os.path.join(wd, "o%d-%s" % (k, f))
        dg = ["-" + md] if md else []
        sid = lambda option: sm2_id(c, option) if kind == "sm2" else []
        steps = [
            ["genpkey"] + genargs + ["-out", p("ca.key")], ["genpkey"] + genargs + ["-out", p("leaf.key")],
            ["req", "-x509", "-key", p("ca.key"), "-subj", "/CN=crosscheck CA %d" % k, "-days", "5"] + dg + sid("-sigopt") + ["-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p("ca.pem")],
            ["req", "-new", "-key", p("leaf.key"), "-subj", "/CN=crosscheck leaf %d" % k] + dg + sid("-sigopt") + ["-out", p("leaf.csr")],
        ]
        #  З ідентифікатором ключа суб'єкта, як у справжніх сертифікатах: за ним CMS називає підписувача
        open(p("ext.cnf"), "w").write("keyUsage=critical,digitalSignature,nonRepudiation\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
        steps += [
            ["x509", "-req", "-in", p("leaf.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"), "-CAcreateserial", "-days", "5"] + dg + sid("-sigopt") + sid("-vfyopt") + ["-extfile", p("ext.cnf"), "-out", p("leaf.pem")],
            ["x509", "-in", p("ca.pem"), "-outform", "DER", "-out", p("ca.der")], ["x509", "-in", p("leaf.pem"), "-outform", "DER", "-out", p("leaf.der")],
        ]
        err = None
        for st in steps:
            rc, out = c.ossl(*st)
            if rc != 0: err = out; break
        if err:
            #  OpenSSL itself can not make this certificate (an old version without the digest for this key)
            c.skip(name, "OpenSSL: " + err.splitlines()[-1][:120]); continue
        c.call("ADD_CERT", certificates=[b64(rd(p("ca.der"))), b64(rd(p("leaf.der")))])
        for who in ("ca", "leaf"):
            e, s, v = c.call("VERIFY_CERT", bytes=b64(rd(p(who + ".der"))))
            c.chk("%s: the signature of the %s certificate" % (name, who), e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
        open(p("data.txt"), "wb").write(DATA)
        rc, out = c.ossl("cms", "-sign", "-binary", "-nodetach", *(["-md", md] if md else []), "-in", p("data.txt"), "-signer", p("leaf.pem"), "-inkey", p("leaf.key"), *sid("-keyopt"), "-outform", "DER", "-out", p("o.p7s"))
        if rc == 0:
            e, s, v = c.call("VERIFY", signature={"bytes": b64(rd(p("o.p7s")))})
            st = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
            c.chk("%s: CMS made by OpenSSL verifies" % name, st == "TOTAL-VALID", st)
        else:
            c.skip("%s: CMS made by OpenSSL" % name, "OpenSSL: " + out.splitlines()[-1][:120])
        rc, out = c.ossl("pkcs12", "-export", "-inkey", p("leaf.key"), "-in", p("leaf.pem"), "-out", p("leaf.p12"), "-passout", "pass:testpassword")
        if rc != 0:
            c.skip("%s: PKCS #12 made by OpenSSL" % name, "OpenSSL: " + out.splitlines()[-1][:120]); continue
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=p("leaf.p12"), password="testpassword")
        if c.chk("%s: PKCS #12 made by OpenSSL opens" % name, e == 0, "%d %s" % (e, s)):
            ks = c.call("KEYS")[2].get("keys", [])
            if c.chk("%s: its key is seen" % name, len(ks) == 1, len(ks)):
                e, s, sel = c.call("SELECT_KEY", id=ks[0]["id"]); algs = sel.get("signAlgo", [])
                c.call("ADD_CERT", certificates=[b64(rd(p("leaf.der")))])
                for fmt in ("CMS", "CAdES-BES"):
                    e, s, r = c.call("SIGN", signParams={"signatureFormat": fmt, "detachedData": False, "includeCert": True, "includeTime": True, **({"signAlgo": algs[0]} if algs else {})},
                                     options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": D}])
                    if not c.chk("%s: sign %s with that key" % (name, fmt), e == 0, "%d %s" % (e, s)): continue
                    sig = r["signatures"][0]["bytes"]
                    e, s, v = c.call("VERIFY", signature={"bytes": sig})
                    st = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
                    c.chk("%s: that %s verifies" % (name, fmt), st == "TOTAL-VALID", st)
                    why = no_cms_verify(c, kind)
                    #  RFC 8419, 3.1: Ed448 називає геш як id-shake256-len з довжиною 512, а OpenSSL цього запису не читає
                    if name == "Ed448": why = "OpenSSL does not read id-shake256-len (RFC 8419, 3.1)"
                    if why:
                        c.skip("%s: OpenSSL verifies that %s" % (name, fmt), why); continue
                    open(p("u.p7s"), "wb").write(base64.b64decode(sig))
                    rc, out = c.ossl("cms", "-verify", "-inform", "DER", "-in", p("u.p7s"), "-CAfile", p("ca.pem"), "-purpose", "any", "-out", os.devnull)
                    c.chk("%s: OpenSSL verifies that %s" % (name, fmt), rc == 0, out)
            c.call("CLOSE")

def part_c(c, wd):
    print("=== C. SM2 signatures both ways")
    if not has(c, "sm2"):
        c.skip("SM2", "this OpenSSL has no SM2"); return
    p = lambda f: os.path.join(wd, "sm2-" + f)
    c.ossl("genpkey", "-algorithm", "SM2", "-out", p("key.pem")); c.ossl("pkey", "-in", p("key.pem"), "-pubout", "-out", p("pub.pem"))
    c.ossl("pkey", "-in", p("key.pem"), "-pubout", "-outform", "DER", "-out", p("pub.der"))
    spki = rd(p("pub.der")); ok = bad = 0
    for i in range(20):
        msg = (b"message %d " % i) * (i + 1); open(p("m.bin"), "wb").write(msg)
        rc, out = c.ossl("pkeyutl", "-sign", "-inkey", p("key.pem"), "-rawin", "-digest", "sm3", *sm2_id(c, "-pkeyopt"), "-in", p("m.bin"), "-out", p("m.sig"))
        if rc != 0:
            c.skip("SM2: OpenSSL signs", "OpenSSL: " + out.splitlines()[-1][:120]); return
        e, s, v = c.call("VERIFY", signature={"bytes": b64(rd(p("m.sig"))), "content": b64(msg)}, signParams={"signAlgo": OIDS["sm2sm3"]}, signerPubkey={"spki": b64(spki)})
        ok += (e == 0 and v.get("statusSignature") == "VALID")
        e, s, v = c.call("VERIFY", signature={"bytes": b64(rd(p("m.sig"))), "content": b64(msg + b"x")}, signParams={"signAlgo": OIDS["sm2sm3"]}, signerPubkey={"spki": b64(spki)})
        bad += (e == 0 and v.get("statusSignature") == "VALID")
    c.chk("SM2: 20 signatures of OpenSSL verify", ok == 20, ok)
    c.chk("SM2: none of them verifies for another message", bad == 0, bad)
    store = p("u.p12")
    c.call("OPEN", provider="PKCS12", storage=store, password="testpassword", mode="CREATE")
    e, s, r = c.call("CREATE_KEY", mechanismId=OIDS["sm2"], parameterId=OIDS["sm2p256"])
    if c.chk("SM2: create a key", e == 0, "%d %s" % (e, s)):
        c.call("SELECT_KEY", id=r["id"])
        csr = base64.b64decode(c.call("GET_CSR")[2]["bytes"]); open(p("u.spki"), "wb").write(spki_of_csr(csr))
        c.ossl("pkey", "-pubin", "-inform", "DER", "-in", p("u.spki"), "-out", p("u.pub"))
        ok = 0
        for i in range(20):
            msg = (b"message %d " % i) * (i + 1); open(p("m.bin"), "wb").write(msg)
            e, s, r = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": OIDS["sm2sm3"]}, dataTbs=[{"id": "d", "bytes": b64(msg)}])
            if e != 0: continue
            open(p("u.sig"), "wb").write(base64.b64decode(r["signatures"][0]["bytes"]))
            ok += c.ossl("pkeyutl", "-verify", "-pubin", "-inkey", p("u.pub"), "-rawin", "-digest", "sm3", *sm2_id(c, "-pkeyopt"), "-in", p("m.bin"), "-sigfile", p("u.sig"))[0] == 0
        c.chk("SM2: OpenSSL verifies 20 signatures of the library", ok == 20, ok)
    c.call("CLOSE")

def import_and_sign(c, wd, p8, password, alg, spki):
    dst = os.path.join(wd, "dst.p12")
    if os.path.exists(dst): os.remove(dst)
    c.call("OPEN", provider="PKCS12", storage=dst, password="otherpassword", mode="CREATE")
    kw = {"bytes": p8, "label": "imported"}
    if password is not None: kw["password"] = password
    e, s, r = c.call("IMPORT_KEY", **kw)
    if e != 0:
        c.call("CLOSE"); return "import %d %s" % (e, s)
    c.call("SELECT_KEY", id=r["id"])
    e, s, sg = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": alg}, dataTbs=[{"id": "d", "bytes": D}])
    res = "sign %d %s" % (e, s)
    if e == 0:
        e, s, v = c.call("VERIFY", signature={"bytes": sg["signatures"][0]["bytes"], "content": D}, signParams={"signAlgo": alg}, signerPubkey={"spki": b64(spki)})
        res = "ok" if (e == 0 and v.get("statusSignature") == "VALID") else "verify %d %s" % (e, s)
    c.call("CLOSE")
    return res

def part_d(c, wd, keys):
    print("=== D. key transfer")
    store = os.path.join(wd, "own.p12")
    def select(label):
        c.call("OPEN", provider="PKCS12", storage=store, password="testpassword")
        k = next(x for x in c.call("KEYS")[2]["keys"] if x.get("label") == label)
        c.call("SELECT_KEY", id=k["id"])
    ciphers = [None, "kalyna128kw", "kalyna256kw", "kalyna512kw", "aes128kwp", "aes192kwp", "aes256kwp", "kalyna256cbc", "aes256cbc"]
    for name in ("DSTU 4145 M257", "ECDSA P-384", "RSA 2048", "ML-DSA-65", "SLH-DSA-SHA2-128f", "DSTU 9212 mode 1", "SM2"):
        if name not in keys: continue
        alg, spki = keys[name]
        select(name)
        exps = [(None, None, c.call("EXPORT_KEY"))] + [(ci or "default", "export-pass", c.call("EXPORT_KEY", password="export-pass", **({"cipher": OIDS[ci]} if ci else {}))) for ci in ciphers]
        c.call("CLOSE")
        for ci, pw, (e, s, r) in exps:
            what = "%s: export %s" % (name, ("with a password, " + ci) if pw else "not encrypted")
            #  Режим KW ДСТУ 7624 - для даних, не коротших за блок (15.1)
            if ci == "kalyna512kw" and len(base64.b64decode(exps[0][2][2]["bytes"])) < 64:
                c.chk(what + " is refused: shorter than the block", e == 27, "%d %s" % (e, s)); continue
            if not c.chk(what, e == 0, "%d %s" % (e, s)): continue
            c.chk(what + " -> import into another storage, sign", import_and_sign(c, wd, r["bytes"], pw, alg, spki) == "ok")
    if "ECDSA P-384" in keys:
        alg, spki = keys["ECDSA P-384"]
        select("ECDSA P-384")
        for ci in ("gost28147cfb", "tdescbc"):
            e, s, _ = c.call("EXPORT_KEY", password="p", cipher=OIDS[ci]); c.chk("export with %s is refused" % ci, e != 0)
        e, s, _ = c.call("EXPORT_KEY", password="p", kdf=OIDS["hmacsha1"]); c.chk("export with PBKDF2 on SHA-1 is refused", e != 0)
        e, s, _ = c.call("EXPORT_KEY", password="p", iterations=10); c.chk("export with 10 iterations is refused", e != 0)
        plain = base64.b64decode(c.call("EXPORT_KEY")[2]["bytes"])
        enc = {ci: c.call("EXPORT_KEY", password="right", **({"cipher": OIDS[ci]} if ci else {}))[2] for ci in (None, "kalyna256kw", "aes256cbc")}
        c.call("CLOSE")
        for ci in (None, "kalyna256kw"):
            nm = ci or "default (AES-256 KWP)"
            c.chk("%s: a wrong password is refused" % nm, import_and_sign(c, wd, enc[ci]["bytes"], "wrong", alg, spki) != "ok")
            c.chk("%s: no password is refused" % nm, import_and_sign(c, wd, enc[ci]["bytes"], None, alg, spki) != "ok")
            bad = bytearray(base64.b64decode(enc[ci]["bytes"])); bad[-5] ^= 1
            c.chk("%s: a changed container is refused" % nm, import_and_sign(c, wd, b64(bytes(bad)), "right", alg, spki) != "ok")
        p = lambda f: os.path.join(wd, "p8-" + f)
        open(p("cbc.der"), "wb").write(base64.b64decode(enc["aes256cbc"]["bytes"]))
        rc, out = c.ossl("pkcs8", "-inform", "DER", "-in", p("cbc.der"), "-passin", "pass:right", "-out", p("cbc.pem"))
        rc2, out2 = c.ossl("pkey", "-in", p("cbc.pem"), "-pubout", "-outform", "DER", "-out", p("cbc.pub")) if rc == 0 else (1, "")
        c.chk("OpenSSL reads the export with AES-256-CBC, the public key is the same", rc == 0 and rc2 == 0 and rd(p("cbc.pub")) == spki, out + out2)
        d = base64.b64decode(enc[None]["bytes"]); top = children(d); pbes2 = children(children(top[0][1])[1][1]); kp = children(children(pbes2[0][1])[1][1])
        key = hashlib.pbkdf2_hmac("sha256", b"right", kp[0][0], int.from_bytes(kp[1][0], "big"), 32)
        open(p("kwp.ct"), "wb").write(top[1][0])
        #  A65959A6 - стале початкове значення KWP з RFC 5649; OpenSSL 3.0 вимагає назвати його явно
        rc, out = c.ossl("enc", "-d", "-id-aes256-wrap-pad", "-K", key.hex(), "-iv", "A65959A6", "-in", p("kwp.ct"), "-out", p("kwp.plain"))
        if rc == 0 or "wrap" not in c.ossl("enc", "-list")[1]:
            c.chk("OpenSSL unwraps the default export (PBKDF2-HMAC-SHA-256, AES-256 KWP) to the same key", rc == 0 and rd(p("kwp.plain")) == plain, out) if rc == 0 else c.skip("OpenSSL unwraps the default export", "this OpenSSL has no id-aes256-wrap-pad")
        else:
            c.chk("OpenSSL unwraps the default export (PBKDF2-HMAC-SHA-256, AES-256 KWP) to the same key", False, out)
        open(p("plain.der"), "wb").write(plain)
        for nm, args in (("AES-256-CBC, HMAC-SHA-256", ["-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256"]), ("3DES", ["-v2", "des3"])):
            rc, out = c.ossl("pkcs8", "-topk8", "-inform", "DER", "-in", p("plain.der"), "-outform", "DER", "-out", p("ossl.p8"), "-passout", "pass:ossl-pass", *args)
            if rc != 0:
                c.skip("PKCS #8 encrypted by OpenSSL (%s)" % nm, "OpenSSL: " + out.splitlines()[-1][:120]); continue
            c.chk("PKCS #8 encrypted by OpenSSL (%s) is imported" % nm, import_and_sign(c, wd, b64(rd(p("ossl.p8"))), "ossl-pass", alg, spki) == "ok")

#  RFC 9909, додаток C: особистий ключ SLH-DSA-SHA2-128s і його відкритий ключ
RFC9909_KEY = "MFICAQAwCwYJYIZIAWUDBAMUBECiJjvKRYYINlIxYASVI9YhZ3+tkNUetgZ6Mn4NHmSlASuBCex3fKpOHwJMz8+Ul9mRgFCSgPQlavKwevgCibSU"
RFC9909_SPKI = "MDAwCwYJYIZIAWUDBAMUAyEAK4EJ7Hd8qk4fAkzPz5SX2ZGAUJKA9CVq8rB6+AKJtJQ="

def part_e(c, wd, keys):
    print("=== E. SLH-DSA: the example of RFC 9909, the hash of the content by RFC 9814")
    alg = dict(SLHDSA)["SLH-DSA-SHA2-128s"]
    res = import_and_sign(c, wd, RFC9909_KEY, None, alg, base64.b64decode(RFC9909_SPKI))
    c.chk("RFC 9909, appendix C: the private key is imported, its signature verifies by the public key", res == "ok", res)
    #  Відкритий ключ - кінець особистого (FIPS 205, 9.1); ключ, у якому вони не відповідають один одному, непридатний
    bad = bytearray(base64.b64decode(RFC9909_KEY)); bad[-1] ^= 1
    res = import_and_sign(c, wd, b64(bytes(bad)), None, alg, base64.b64decode(RFC9909_SPKI))
    c.chk("a private key with another public key inside is refused", res != "ok")

    store = os.path.join(wd, "own.p12")
    sha256, sha512, shake128, shake256 = ("2.16.840.1.101.3.4.2.%d" % n for n in (1, 3, 11, 12))
    for name, alg in SLHDSA:
        if name not in keys: continue
        c.call("OPEN", provider="PKCS12", storage=store, password="testpassword")
        k = next(x for x in c.call("KEYS")[2]["keys"] if x.get("label") == name)
        c.call("SELECT_KEY", id=k["id"])
        def cms(**kw):
            return c.call("SIGN", signParams=dict({"signatureFormat": "CMS", "signAlgo": alg, "includeCert": False, "sidUseKeyId": True}, **kw), dataTbs=[{"id": "d", "bytes": D}])
        shake, short = "SHAKE" in name, "-128" in name
        expected = (shake128 if short else shake256) if shake else (sha256 if short else sha512)
        e, s, r = cms()
        c.chk("%s: the content is hashed with the hash function of the parameter set" % name, e == 0 and r.get("digestAlgo") == expected, "%d %s %s" % (e, s, r.get("digestAlgo")))
        e, s, r = cms(digestAlgo=sha256)
        c.chk("%s: SHA-256 for the content is %s" % (name, "taken" if short else "refused, it is too short"), (e == 0) == short, "%d %s" % (e, s))
        c.call("CLOSE")

def part_f(c, wd):
    print("=== F. PKCS #12 of OpenSSL with few iterations")
    #  RFC 7292, 4: MacData.iterations is DEFAULT 1 - OpenSSL does not write the value 1. What the library writes
    #  to such a storage has no fewer iterations than its own new storage (10000)
    p = lambda f: os.path.join(wd, "f-" + f)
    def iterations(path, password):
        """The MAC, the encrypted contents and the key bags: the iteration counts of each kind"""
        rc, out = c.ossl("pkcs12", "-info", "-in", path, "-passin", "pass:" + password, "-noout")
        kinds = {"MAC": [], "PKCS7 Encrypted data": [], "Shrouded Keybag": []}
        for line in out.splitlines():
            m = re.match(r"(MAC|PKCS7 Encrypted data|Shrouded Keybag): .*Iteration (\d+)", line)
            if m: kinds[m.group(1)].append(int(m.group(2)))
        return [sorted(kinds[x]) for x in ("MAC", "PKCS7 Encrypted data", "Shrouded Keybag")]
    for step in (["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p("leaf.key")],
                 ["req", "-x509", "-key", p("leaf.key"), "-subj", "/CN=crosscheck few iterations", "-days", "5", "-out", p("leaf.pem")]):
        rc, out = c.ossl(*step)
        if rc != 0: c.skip("PKCS #12 with few iterations", "OpenSSL: " + out.splitlines()[-1][:120]); return
    for name, option in (("no iterations of the MAC", ["-nomaciter"]), ("one iteration everywhere", ["-iter", "1"])):
        for action in ("a new password", "a new key"):
            what = "%s, %s" % (name, action)
            rc, out = c.ossl("pkcs12", "-export", "-inkey", p("leaf.key"), "-in", p("leaf.pem"), "-out", p("few.p12"), "-passout", "pass:testpassword", *option)
            if rc != 0 or iterations(p("few.p12"), "testpassword")[0] != [1]: c.skip(what, "OpenSSL did not make such a file"); continue
            e, s, _ = c.call("OPEN", provider="PKCS12", storage=p("few.p12"), password="testpassword", mode="RW")
            if not c.chk("%s: the storage opens" % what, e == 0, "%d %s" % (e, s)): continue
            if action == "a new password":
                e, s, _ = c.call("CHANGE_PASSWORD", newPassword="otherpassword")
            else:
                e, s, _ = c.call("CREATE_KEY", mechanismId="1.2.840.10045.2.1", parameterId="1.2.840.10045.3.1.7", label="new")
            c.chk("%s: done" % what, e == 0, "%d %s" % (e, s)); c.call("CLOSE")
            mac, contents, bags = iterations(p("few.p12"), "otherpassword" if action == "a new password" else "testpassword")
            #  The key bag that was in the file is not rewritten when a key is added
            ok = mac == [10000] and contents == [10000] and (bags == [10000] if action == "a new password" else (len(bags) == 2 and bags[1] == 10000))
            c.chk("%s: what is written has 10000 iterations" % what, ok, "MAC %s, contents %s, key bags %s" % (mac, contents, bags))
            e, s, _ = c.call("OPEN", provider="PKCS12", storage=p("few.p12"), password="otherpassword" if action == "a new password" else "testpassword")
            n = len(c.call("KEYS")[2].get("keys", [])); c.call("CLOSE")
            c.chk("%s: the storage opens again with its keys" % what, e == 0 and n == (1 if action == "a new password" else 2), "%d %s, keys: %d" % (e, s, n))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    c = Ctx(args.lib, args.openssl, args.verbose)
    print("OpenSSL:", c.ossl("version")[1])
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True)
    if e != 0:
        print("INIT:", e, s); return 2
    with tempfile.TemporaryDirectory() as wd:
        keys = part_a(c, wd)
        part_b(c, wd)
        part_c(c, wd)
        part_d(c, wd, keys)
        part_e(c, wd, keys)
        part_f(c, wd)
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
