#!/usr/bin/env python3
"""
Стан сертифікатів для всіх алгоритмів: дані тестового ЦСК (data/pki), бібліотека і OpenSSL.

  A. OpenSSL і VERIFY_CERT визначають стан кожного сертифіката за списками скасованих.
  B. Підпис: чинним сертифікатом - є і чинний; скасованим, простроченим, ще не чинним, призупиненим, від скасованого
     ЦСК, без списку скасованих - відмова з точною помилкою в кожному форматі. З ignoreCertStatus підпис є, але VERIFY
     його не приймає.
  C. Шифрування для чинного сертифіката і розшифрування ключем одержувача.
  D. Готові підписи (data/pki/signatures): стан той, що в переліку.
  E. Без мережі сертифікатом, у якому є адреса OCSP: доступні всі формати без позначок часу, методом SIGN і у два
     проходи; стан - за списком скасованих, без списку - лише з ignoreCertStatus.
  F. Значення підпису XAdES алгоритмів, які підписують самі дані (EdDSA, ML-DSA, SLH-DSA), перевіряє OpenSSL.
  G. Невдалий самотест (копія бібліотеки зі зміненим контрольним значенням SHA-1): поки його не пройдено наново, усі методи,
     крім VERSION, SELF_TEST, INIT і DEINIT, повертають SELF_TEST_FAIL; INIT з skipSelfTest зі стану помилки не виводить.

    python3 crosscheck-pki.py --lib <libuapki> [--openssl <openssl>] [--pki <каталог>] [--verbose]

Мережа не потрібна: позначки часу ставить місцева служба pki/tsa.py. Сертифікати в цих перевірках чинні за строком,
тому відмова доходить до стану сертифіката, а не зупиняється на простроченому.
"""
import argparse, base64, hashlib, json, os, re, subprocess, sys, tempfile
from xml.etree import ElementTree
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.append(os.path.join(HERE, "..", "pki"))
from crosscheck import Ctx, b64
import tsa

#  Помилка підпису за станом сертифіката і стан підпису, зробленого попри неї
REFUSED = {
    "REVOKED": ("CERT_STATUS_REVOKED", "TOTAL-FAILED"), "REVOKED_IN_DELTA": ("CERT_STATUS_REVOKED", "TOTAL-FAILED"),
    "ON_HOLD": ("CERT_STATUS_REVOKED", "INDETERMINATE"), "ISSUER_REVOKED": ("CERT_STATUS_REVOKED", "TOTAL-FAILED"),
    "EXPIRED": ("CERT_VALIDITY_NOT_AFTER_ERROR", "INDETERMINATE"), "NOT_YET_VALID": ("CERT_VALIDITY_NOT_BEFORE_ERROR", "TOTAL-FAILED"),
    "NO_CRL": ("CRL_NOT_FOUND", "INDETERMINATE"),
}
OPENSSL_ERROR = {"REVOKED": "certificate revoked", "ON_HOLD": "certificate revoked", "ISSUER_REVOKED": "certificate revoked", "EXPIRED": "certificate has expired",
    "NOT_YET_VALID": "certificate is not yet valid", "NO_CRL": "unable to get certificate CRL"}
SHA1, SHA256, KUPYNA256, DSTU4145 = "1.3.14.3.2.26", "2.16.840.1.101.3.4.2.1", "1.2.804.2.1.1.1.1.2.2.1", "1.2.804.2.1.1.1.1.3.6.1.1"
DATA, XML = b"UAPKI cross-check", b"<a/>"

class Check:
    def __init__(self, c, pki, url, crls=True):
        self.c, self.pki = c, pki
        with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: self.index = json.load(f)
        self.certs = {x["name"]: x for x in self.index["certificates"]}
        e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=not url, crlCache={"path": ""},
                         certCache={"path": "", "trustedCerts": [b64(self.read("certs/root.cer"))]}, **({"tsp": {"url": url + "/tsa", "forced": True, "certReq": True}} if url else {}))
        if e != 0: raise RuntimeError("INIT: %d %s" % (e, s))
        for x in self.index["certificates"]:
            e, s, r = c.call("ADD_CERT", certificates=[b64(self.read(x["cert"]))])
            if e != 0 or r["added"][0]["certId"] != x["certId"]: raise RuntimeError("ADD_CERT %s: %d %s" % (x["name"], e, s))
        for x in self.index["crls"] if crls else []:
            e, s, _ = c.call("ADD_CRL", bytes=b64(self.read(x["crl"])))
            if e != 0: raise RuntimeError("ADD_CRL %s: %d %s" % (x["crl"], e, s))
    def read(self, file):
        with open(os.path.join(self.pki, file), "rb") as f: return f.read()
    def open(self, x):
        self.c.call("CLOSE")
        e, s, r = self.c.call("OPEN", provider="PKCS12", storage=os.path.join(self.pki, x["key"]), password=self.index["password"], mode="RO")
        if e == 0: e, s, r = self.c.call("SELECT_KEY", id=x["keyId"])
        self.c.chk("%s: the key has its certificate" % x["name"], e == 0 and r.get("certId") == x["certId"], "%d %s" % (e, s))
    def sign(self, fmt, ignore=False, include_cert=True):
        params = {"signatureFormat": fmt, "includeCert": include_cert}
        if fmt[0] == "C": params["detachedData"] = False
        e, s, r = self.c.call("SIGN", signParams=params, options={"ignoreCertStatus": ignore}, dataTbs=[{"id": "0", "bytes": b64(XML if fmt[0] == "X" else DATA)}])
        return s, r["signatures"][0]["bytes"] if e == 0 else None
    def status(self, signature, content=None):
        sig = {"bytes": signature}
        if content: sig["content"] = b64(content)
        e, s, r = self.c.call("VERIFY", signature=sig, options={"validationType": "FULL"})
        return r["signatureInfos"][0]["status"] if e == 0 else "%d %s" % (e, s)

def openssl_status(k, wd):
    """OpenSSL не знає алгоритмів ДСТУ: сертифікати ЦСК з ключем ДСТУ 4145 перевіряє лише бібліотека."""
    c, pem = k.c, lambda n: os.path.join(wd, n + ".pem")
    for x in k.index["certificates"]: c.ossl("x509", "-inform", "DER", "-in", os.path.join(k.pki, x["cert"]), "-out", pem(x["name"]))
    for x in k.index["crls"]: c.ossl("crl", "-inform", "DER", "-in", os.path.join(k.pki, x["crl"]), "-out", pem(os.path.basename(x["crl"])))
    for x in k.index["certificates"]:
        if x["name"] in ("root", "ca-dstu", "ca-pq") or x["issuer"] == "ca-dstu": continue
        if x["issuer"] == "ca-pq" and c.version < (3, 5):
            c.skip("%s: OpenSSL" % x["name"], "OpenSSL before 3.5 has no ML-DSA"); continue
        if x["name"].startswith("sm2") and c.ossl("ecparam", "-name", "SM2", "-noout")[0] != 0:
            c.skip("%s: OpenSSL" % x["name"], "this OpenSSL has no SM2"); continue
        crls = [pem(n + ".crl") for n in {"root", x["issuer"]} if os.path.exists(pem(n + ".crl"))]
        a = ["verify", "-crl_check_all", "-CAfile", pem("root")]
        for f in crls: a += ["-CRLfile", f]
        if x["issuer"] != "root": a += ["-untrusted", pem(x["issuer"])]
        rc, out = c.ossl(*a, pem(x["name"]))
        c.chk("%s: %s by OpenSSL" % (x["name"], x["state"]), rc == 0 if x["state"] == "VALID" else (rc != 0 and OPENSSL_ERROR[x["state"]] in out), out)

def certificate_status(k):
    for x in k.index["certificates"]:
        if x["name"] == "root": continue
        e, s, r = k.c.call("VERIFY_CERT", bytes=b64(k.read(x["cert"])), validationType="CRL", checkTrustedRoot=True)
        by_crl = r.get("validateByCRL", {})
        if x["state"] == "NO_CRL": ok = s == "CRL_NOT_FOUND"
        elif "revocationTime" in x:
            ok = e == 0 and by_crl.get("status") == "REVOKED" and by_crl.get("revocationTime") == x["revocationTime"]
            ok = ok and by_crl.get("revocationReason") == x["revocationReason"]
        else: ok = e == 0 and by_crl.get("status") == "GOOD"
        k.c.chk("%s: %s by the CRL" % (x["name"], x["state"]), ok, "%d %s %s" % (e, s, by_crl))

def signing(k, online):
    c = k.c
    for x in k.index["certificates"]:
        if x["keyUsage"] != "signature": continue
        #  Адреса OCSP цих сертифікатів недоступна: у мережі їхній стан не визначається
        if online and x["name"].startswith("full"):
            k.open(x); s, _ = k.sign("CAdES-T")
            c.chk("%s: an OCSP responder that does not answer refuses the signature" % x["name"], s == "CONNECTION_ERROR", s)
            continue
        k.open(x)
        formats = ["CAdES-T", "CAdES-B-LT", "XAdES-B-T"] if online else ["CMS", "CAdES-BES", "XAdES-B-B"]
        for fmt in formats:
            what = "%s, %s" % (x["name"], fmt)
            s, signature = k.sign(fmt)
            if x["state"] != "VALID":
                error, status = REFUSED[x["state"]]
                if online and x["state"] == "NO_CRL": error = "CRL_NOT_DOWNLOADED"
                c.chk("%s: %s is refused" % (what, x["state"]), s == error, s or "signed")
                s, signature = k.sign(fmt, True)
                if fmt == "CAdES-B-LT": c.chk("%s: ignoreCertStatus does not help" % what, s == error, s or "signed")
                elif s == "UNSUPPORTED_ALG": pass
                elif c.chk("%s: signed with ignoreCertStatus" % what, signature, s):
                    c.chk("%s: VERIFY gives %s" % (what, status), k.status(signature) == status, k.status(signature))
            elif s == "UNSUPPORTED_ALG" and fmt[0] == "X": c.skip(what, "no algorithm identifier for XML")
            elif c.chk("%s: signed" % what, signature, s): c.chk("%s: TOTAL-VALID" % what, k.status(signature) == "TOTAL-VALID", k.status(signature))
        if online: continue
        #  Другий прохід BUILD_CMS_2PASS перевіряє стан так само, як SIGN
        if x["mechanismId"] == "1.2.840.10045.2.1":
            e, s, r = c.call("BUILD_CMS_2PASS", step1={"digestAlgo": SHA256, "messageDigest": b64(hashlib.sha256(DATA).digest()), "certId": x["certId"], "includeSigningCert": True})
            tbs = r["step1"]["bytes"]
            _, _, r = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": "1.2.840.10045.4.3.2"}, dataTbs=[{"id": "0", "bytes": tbs}])
            e, s, r = c.call("BUILD_CMS_2PASS", step2={"bytes": tbs, "signatureFormat": "CAdES-BES", "signAlgo": "1.2.840.10045.4.3.2", "signBytes": r["signatures"][0]["bytes"],
                             "digestAlgo": SHA256, "certId": x["certId"], "contentBytes": b64(DATA), "includeCert": True})
            c.chk("%s, BUILD_CMS_2PASS: %s" % (x["name"], x["state"]), s == ("" if x["state"] == "VALID" else REFUSED[x["state"]][0]), s or "signed")

def encryption(k):
    for x in k.index["certificates"]:
        if x["keyUsage"] not in ("keyAgreement", "keyEncipherment") or x["state"] != "VALID": continue
        e, s, r = k.c.call("ENCRYPT", content={"bytes": b64(DATA)}, recipientInfos=[{"certId": x["certId"]}])
        if not k.c.chk("%s: encrypted" % x["name"], e == 0, "%d %s" % (e, s)): continue
        k.open(x)
        e, s, r = k.c.call("DECRYPT", bytes=r["bytes"])
        k.c.chk("%s: decrypted" % x["name"], e == 0 and base64.b64decode(r["content"]["bytes"]) == DATA, "%d %s" % (e, s))

def xades_values(k, wd):
    """SignedInfo у канонічному вигляді (Exclusive XML Canonicalization), підпис перевіряє ключ сертифіката."""
    c, path = k.c, lambda n: os.path.join(wd, n)
    for x in k.index["certificates"]:
        if x["state"] != "VALID" or not x["name"].startswith(("ed25519", "ed448", "ml-dsa", "slh-dsa")): continue
        if x["issuer"] == "ca-pq" and c.version < (3, 5):
            c.skip("%s: XAdES by OpenSSL" % x["name"], "OpenSSL before 3.5 has no ML-DSA and SLH-DSA"); continue
        k.open(x)
        s, signature = k.sign("XAdES-B-B")
        if not c.chk("%s: XAdES-B-B is signed" % x["name"], signature, s): continue
        text = base64.b64decode(signature).decode()
        info = text[text.index("<ds:SignedInfo>"):text.index("</ds:SignedInfo>") + len("</ds:SignedInfo>")]
        info = ElementTree.canonicalize(info.replace("<ds:SignedInfo>", '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">', 1))
        value = base64.b64decode(re.search("<ds:SignatureValue[^>]*>([^<]+)<", text).group(1))
        for name, data in (("info", info.encode()), ("value", value), ("cer", k.read(x["cert"]))):
            with open(path(name), "wb") as f: f.write(data)
        rc, pem = c.ossl("x509", "-inform", "DER", "-in", path("cer"), "-pubkey", "-noout", "-out", path("key"))
        rc, out = c.ossl("pkeyutl", "-verify", "-pubin", "-inkey", path("key"), "-rawin", "-in", path("info"), "-sigfile", path("value"))
        c.chk("%s: the value of XAdES-B-B by OpenSSL" % x["name"], rc == 0, out)

def samples(k):
    for x in json.loads(k.read("signatures/index.json")):
        status = k.status(b64(k.read(x["file"])), k.read(x["content"]) if "content" in x else None)
        k.c.chk("%s: %s" % (x["file"], x["status"]), status == x["status"], status)
        if "content" in x:
            status = k.status(b64(k.read(x["file"])), b"other data")
            k.c.chk("%s: other data give TOTAL-FAILED" % x["file"], status == "TOTAL-FAILED", status)

def offline(k, crls):
    """Ключ ДСТУ 4145 із сертифікатом "full": у ньому є адреса OCSP, але без мережі потрібен лише список скасованих."""
    c, x = k.c, k.certs["full"]
    k.open(x)
    def built(what, method, step1, step2):
        """Підпис у два проходи: перший дає дані, які підписує ключ."""
        e, s, r = c.call(method, step1=dict(step1, certId=x["certId"]))
        if not c.chk("%s: step 1" % what, e == 0, "%d %s" % (e, s)): return s, None
        r = r["step1"]
        tbs = r.get("signedInfo", r["bytes"])
        value = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": DSTU4145}, dataTbs=[{"id": "0", "bytes": tbs}])[2]["signatures"][0]["bytes"]
        e, s, r = c.call(method, step2=dict(step2, bytes=r["bytes"], signBytes=value, **({"signatureId": r["signatureId"]} if "signatureId" in r else {})))
        return s, r["step2"]["bytes"] if e == 0 else None
    digest = c.call("DIGEST", hashAlgo=KUPYNA256, bytes=b64(DATA))[2]["bytes"]
    def cms(fmt, ignore):
        step1 = {"digestAlgo": KUPYNA256, "messageDigest": digest, "includeSigningCert": fmt != "CMS"}
        return built(fmt + " in two passes", "BUILD_CMS_2PASS", step1, {"signatureFormat": fmt, "signAlgo": DSTU4145, "digestAlgo": KUPYNA256, "certId": x["certId"],
                     "contentBytes": b64(DATA), "includeCert": True, "options": {"ignoreCertStatus": ignore}})
    def xades(ignore):
        return built("XAdES-B-B in two passes", "BUILD_XADES_2PASS", {"signAlgo": DSTU4145, "references": [{"bytes": b64(XML)}]},
                     {"signatureFormat": "XAdES-B-B", "options": {"ignoreCertStatus": ignore}})
    ways = [(fmt, lambda ignore, fmt=fmt: k.sign(fmt, ignore)) for fmt in ("CMS", "CAdES-BES", "XAdES-B-B")]
    ways += [(fmt + " in two passes", lambda ignore, fmt=fmt: cms(fmt, ignore)) for fmt in ("CMS", "CAdES-BES")] + [("XAdES-B-B in two passes", xades)]
    where = "offline" if crls else "offline without CRLs"
    for what, make in ways:
        s, signature = make(False)
        if crls:
            if c.chk("%s, %s: signed" % (where, what), signature, s): c.chk("%s, %s: TOTAL-VALID" % (where, what), k.status(signature) == "TOTAL-VALID", k.status(signature))
        else:
            c.chk("%s, %s: CRL_NOT_FOUND" % (where, what), s == "CRL_NOT_FOUND", s or "signed")
            s, signature = make(True)
            c.chk("%s, %s: signed with ignoreCertStatus" % (where, what), signature, s)
    s, signature = k.sign("CMS", include_cert=False)
    c.chk("%s, CMS without the certificate: signed" % where, signature, s)
    s, signature = k.sign("RAW")
    if c.chk("%s, RAW: signed" % where, signature, s):
        r = c.call("VERIFY", signature={"bytes": signature, "content": b64(DATA)}, signParams={"signAlgo": DSTU4145}, signerPubkey={"certId": x["certId"]})[2]
        c.chk("%s, RAW: VALID" % where, r.get("statusSignature") == "VALID", r)
    for fmt in ("CAdES-T", "CAdES-B-LT", "CAdES-B-LTA", "XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA"):
        s, _ = k.sign(fmt)
        c.chk("%s, %s: a time-stamp needs the network" % (where, fmt), s == "OFFLINE_MODE", s or "signed")

def self_test_child(lib, openssl, pki, how):
    """Дочірній процес частини G: копія бібліотеки, у якій змінено контрольне значення самотесту SHA-1. Друкує "loaded",
    щойно копію завантажено, і JSON: назва виклику - його помилка ("" - без помилки).
    how = "init": INIT виконує всі самотести; "lazy": INIT з skipSelfTest, самотест SHA-1 виконується перед першим
    використанням алгоритму."""
    c = Ctx(lib, openssl, False)
    print("loaded", flush=True)
    with open(os.path.join(pki, "index.json"), encoding="utf-8") as f: index = json.load(f)
    certs = {x["name"]: x for x in index["certificates"]}
    def read(file):
        with open(os.path.join(pki, file), "rb") as f: return f.read()
    signer, recipient = certs["dstu4145-m257"], certs["dstu4145-encryption"]
    params = dict(cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, crlCache={"path": ""},
                  certCache={"path": "", "trustedCerts": [b64(read("certs/root.cer"))]})
    out = {}
    def methods(when, verify=True):
        out[when + ": DIGEST SHA-256"] = c.call("DIGEST", hashAlgo=SHA256, bytes=b64(DATA))[1]
        out[when + ": RANDOM_BYTES"] = c.call("RANDOM_BYTES", length=16)[1]
        out[when + ": SIGN"] = c.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "includeCert": True}, options={"ignoreCertStatus": True},
                                      dataTbs=[{"id": "0", "bytes": b64(DATA)}])[1]
        out[when + ": ENCRYPT"] = c.call("ENCRYPT", content={"bytes": b64(DATA)}, recipientInfos=[{"certId": recipient["certId"]}])[1]
        #  VERIFY сам користується SHA-1 (ідентифікатори ключів): до невдалого самотесту його не викликають
        if verify: out[when + ": VERIFY"] = c.call("VERIFY", signature={"bytes": b64(read("signatures/dstu4145-m257-cades-bes.p7s"))}, options={"validationType": "FULL"})[1]
    def state(when):
        e, s, r = c.call("SELF_TEST", run=False)
        out[when + ": SELF_TEST"] = s
        out[when + ": the self-test of SHA1"] = next(x["state"] for x in r["algorithms"] if x["name"] == "SHA1")
        out[when + ": VERSION"] = c.call("VERSION")[1]
    if how == "init":
        out["INIT"] = c.call("INIT", **params)[1]
        methods("after INIT"); state("after INIT")
        out["INIT with skipSelfTest"] = c.call("INIT", skipSelfTest=True, **params)[1]
        methods("after INIT with skipSelfTest")
        out["SELF_TEST with run"] = c.call("SELF_TEST")[1]
        methods("after SELF_TEST")
    else:
        out["INIT with skipSelfTest"] = c.call("INIT", skipSelfTest=True, **params)[1]
        for name in ("ca-dstu", signer["name"], recipient["name"]): c.call("ADD_CERT", certificates=[b64(read(certs[name]["cert"]))])
        c.call("OPEN", provider="PKCS12", storage=os.path.join(pki, signer["key"]), password=index["password"], mode="RO")
        c.call("SELECT_KEY", id=signer["keyId"])
        methods("before SHA-1", False)
        out["DIGEST SHA-1"] = c.call("DIGEST", hashAlgo=SHA1, bytes=b64(DATA))[1]
        methods("after SHA-1"); state("after SHA-1")
        out["DEINIT"] = c.call("DEINIT")[1]
        out["INIT with skipSelfTest after DEINIT"] = c.call("INIT", skipSelfTest=True, **params)[1]
        methods("after DEINIT")
    print(json.dumps(out))

def self_test_error(c, lib, pki, wd):
    """Невдалий самотест блокує бібліотеку (ТЗ, 3.13): у копії бібліотеки змінено контрольне значення самотесту SHA-1
    (uapkic/src/self-test/sha1.inc). Копія працює в окремому процесі: ця бібліотека вже завантажена."""
    known = bytes.fromhex("A9993E364706816ABA3E25717850C26C9CD0D89D")
    with open(lib, "rb") as f: data = f.read()
    if data.count(known) != 1:
        c.skip("a failed self-test", "the known answer of SHA-1 is not in this file"); return
    copy = os.path.join(wd, os.path.basename(lib))
    with open(copy, "wb") as f: f.write(data.replace(known, known[:-1] + b"\x9C"))
    if sys.platform == "darwin": subprocess.run(["codesign", "-f", "-s", "-", copy], capture_output=True)
    fail, methods = "SELF_TEST_FAIL", ("DIGEST SHA-256", "RANDOM_BYTES", "SIGN", "ENCRYPT", "VERIFY")
    expected = {
        "init": [("INIT", fail)] + [("after INIT: " + m, fail) for m in methods] +
                [("after INIT: SELF_TEST", fail), ("after INIT: the self-test of SHA1", "FAILED"), ("after INIT: VERSION", ""), ("INIT with skipSelfTest", fail)] +
                [("after INIT with skipSelfTest: " + m, fail) for m in methods] + [("SELF_TEST with run", fail)] + [("after SELF_TEST: " + m, fail) for m in methods],
        "lazy": [("INIT with skipSelfTest", "")] + [("before SHA-1: " + m, "") for m in methods[:-1]] + [("DIGEST SHA-1", fail)] + [("after SHA-1: " + m, fail) for m in methods] +
                [("after SHA-1: SELF_TEST", fail), ("after SHA-1: the self-test of SHA1", "FAILED"), ("after SHA-1: VERSION", ""), ("DEINIT", ""),
                 ("INIT with skipSelfTest after DEINIT", fail)] + [("after DEINIT: " + m, fail) for m in methods],
    }
    for how, name in (("init", "a failed self-test at INIT"), ("lazy", "a failed self-test before the first use of the algorithm")):
        code = "import importlib, sys; importlib.import_module('crosscheck-pki').self_test_child(*sys.argv[1:])"
        p = subprocess.run([sys.executable, "-B", "-c", code, copy, c.openssl, pki, how], capture_output=True, text=True, cwd=HERE)
        lines = p.stdout.splitlines()
        if lines[:1] != ["loaded"]:
            c.skip(name, "the changed copy of the library is not loaded"); continue
        if not c.chk("%s: the process with the changed copy ends without an error" % name, p.returncode == 0 and len(lines) == 2, "exit %d %s" % (p.returncode, p.stderr[-300:])): continue
        out = json.loads(lines[1])
        for call, error in expected[how]:
            c.chk("%s: %s - %s" % (name, call, error or "no error"), out.get(call) == error, out.get(call))

def main():
    p = argparse.ArgumentParser(description="Statuses of certificates of all the algorithms")
    p.add_argument("--lib", required=True); p.add_argument("--openssl", default="openssl"); p.add_argument("--pki", default=tsa.PKI); p.add_argument("--verbose", action="store_true")
    a = p.parse_args()
    c = Ctx(a.lib, a.openssl, a.verbose)
    k = Check(c, a.pki, None)
    with tempfile.TemporaryDirectory() as wd: openssl_status(k, wd); xades_values(k, wd)
    certificate_status(k); signing(k, False); encryption(k); samples(k); offline(k, True)
    c.call("CLOSE"); c.call("DEINIT")
    offline(Check(c, a.pki, None, False), False)
    c.call("CLOSE"); c.call("DEINIT")
    process, url = tsa.start(a.lib, a.pki)
    signing(Check(c, a.pki, url), True)
    process.stdin.close(); process.wait(10)
    with tempfile.TemporaryDirectory() as wd: self_test_error(c, a.lib, a.pki, wd)
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    sys.exit(1 if c.failed else 0)

if __name__ == "__main__": main()
