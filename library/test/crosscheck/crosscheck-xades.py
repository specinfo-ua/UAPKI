#!/usr/bin/env python3
"""
Звірка XAdES (ETSI EN 319 132-1) з EU DSS.

  A. Підписи DSS перевіряє бібліотека: алгоритми, упаковки, рівні й додаткові властивості; після зміни даних
     підпис має бути відхилений.
  B. Підписи бібліотеки (SIGN) перевіряє DSS: усі алгоритми ключів, упаковки ENVELOPED, ENVELOPING і DETACHED, рівні
     від XAdES-B-B до XAdES-B-LTA, мітка часу даних, політика підпису, кілька об'єктів, назви файлів, види даних.
  C. Доповнення: підписи DSS доповнює бібліотека (AUGMENT_XADES), підписи бібліотеки - DSS.
  D. Підпис у два проходи (BUILD_XADES_2PASS).
  E. Кілька підписів одного документа.
  F. Ключ ДСТУ 4145: DSS його не знає, перевіряє сама бібліотека.
  G. Відмови.
  H. Служба міток часу не дає своїх сертифікатів, стан сертифікатів - лише за списками скасованих.
  I. Межа кількості підписів у документі XML, документи з дрібних елементів, коментарі та інструкції обробки всередині
     значень, упаковка ENVELOPED для документа, який сам є підписом, enveloped-signature для елемента самого підпису.
  J. Довірчі списки: параметр InclusiveNamespaces PrefixList у підписі списку, конструкції XML, яких читач списків не
     приймає, межа кількості вузлів, записи історії з однаковим часом.
  K. Стан сертифіката служби міток часу дає відповідач OCSP з власним сертифікатом: рівень, названий під час перевірки, -
     той, що створено.
  L. Свіжість даних про статус сертифікатів (options.revocationFreshness методу SIGN і другого проходу BUILD_XADES_2PASS,
     секунди): служба позначок часу, відповідач OCSP і СВС на 127.0.0.1 записують кожен запит; підпис перевіряє VERIFY
     (FULL-ETSI) з тим самим значенням у політиці.

Підписи рівнів XAdES-B-LT і XAdES-B-LTA перевіряються ще й без мережі, бібліотекою і DSS: усі потрібні дані мають бути в
самому підписі, відомий лише кореневий сертифікат.

    python3 crosscheck-xades.py --lib <libuapki> [--dss <dss-check>] [--port <порт>] [--keep <каталог>] [--verbose]

--dss: програма з каталогу dss (gradle installDist). Ключі, сертифікати, OCSP, списки скасованих сертифікатів і мітки
часу - місцеві, їх дає та сама програма на порту --port; мережа не потрібна.
"""
import argparse, base64, hashlib, json, os, re, shutil, subprocess, sys, tempfile
from crosscheck import Ctx, b64, rd, spki_of_csr
from pkikit import (Cert, E, NS, NOW, EXC_C14N, ENVELOPED, SIGNED_PROPERTIES, XadesOf, additional, cert_reference, certs_info, criteria,
                    digest_value, key_usage, qualifications, qualify, reference, service, trust_list)

LEVELS = ["XAdES-B-B", "XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA"]
PACKAGINGS = ["ENVELOPED", "ENVELOPING", "DETACHED"]
SHA256, SHA384, SHA512, SHA3_256, SHA3_512 = ("2.16.840.1.101.3.4.2.%d" % x for x in (1, 2, 3, 8, 10))
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
PSS = "1.2.840.113549.1.1.10"
#  Назва, файл ключа, алгоритм підпису, алгоритм гешування даних (None - за алгоритмом підпису)
KEYS = [
    ("RSA SHA-256", "rsa2048", "1.2.840.113549.1.1.11", None), ("RSA SHA-512", "rsa3072", "1.2.840.113549.1.1.13", None),
    ("RSA PSS SHA-256", "rsa2048", PSS, None), ("RSA PSS SHA-512", "rsa3072", PSS, SHA512),
    ("ECDSA P-256 SHA-256", "p256", ECDSA_SHA256, None), ("ECDSA P-384 SHA-384", "p384", "1.2.840.10045.4.3.3", None),
    ("ECDSA P-521 SHA-512", "p521", "1.2.840.10045.4.3.4", None), ("ECDSA P-256 SHA3-256", "p256", "2.16.840.1.101.3.4.3.10", None),
    ("ECDSA P-256 SHA-256, data SHA3-512", "p256", ECDSA_SHA256, SHA3_512),
    ("Ed25519", "ed25519", "1.3.101.112", None), ("Ed448", "ed448", "1.3.101.113", None),
]
XML = ('<?xml version="1.0" encoding="UTF-8"?>\n<!-- коментар --><doc xmlns="urn:a" xmlns:b="urn:b" b:x="1">\n'
       ' <b:i>Текст</b:i>\n</doc>\n').encode()
BINARY = bytes(range(256)) * 5

class Dss:
    """Програма dss-check: одна команда - один рядок відповіді JSON."""
    def __init__(self, exe, pki, port):
        subprocess.run([exe, "pki", pki, str(port)], check=True)
        self.log = open(os.path.join(pki, "dss.log"), "w")
        self.p = subprocess.Popen([exe, "run", pki, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True, encoding="utf-8")
        if self.p.stdout.readline().strip() != "ready": raise RuntimeError("dss-check does not start")
    def call(self, *args):
        self.p.stdin.write("\t".join(args) + "\n"); self.p.stdin.flush()
        for line in self.p.stdout:
            if line.startswith("= "): return json.loads(line[2:])
        raise RuntimeError("dss-check stopped")
    def close(self):
        self.p.stdin.close(); self.p.wait(30); self.log.close()

class Check:
    def __init__(self, c, dss, wd, port):
        self.c, self.dss, self.wd, self.pki, self.port = c, dss, wd, os.path.join(wd, "pki"), port
        self.count = 0
        self.offline = self.library("offline", offline=True)
    def library(self, name, **params):
        """Окрема копія бібліотеки зі своїми сховищами і параметрами INIT; назва "" - основна."""
        c = self.c
        if name:
            path = os.path.join(self.wd, name + os.path.splitext(self.c.path)[1])
            shutil.copy(self.c.path, path)
            c = Ctx(path, self.c.openssl, False)
        e, s, _ = c.call("INIT", **dict({
            "cmProviders": {"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, "offline": False,
            "certCache": {"path": "", "trustedCerts": [b64(rd(os.path.join(self.pki, "root.cer")))]}, "crlCache": {"path": "", "useDeltaCrl": False},
            "tsp": {"url": "http://127.0.0.1:%d/tsa" % self.port, "forced": True, "certReq": True}}, **params))
        if e != 0: raise RuntimeError("INIT: %d %s" % (e, s))
        return c
    def path(self, name): return os.path.join(self.wd, name)
    def file(self, data, suffix=".xml"):
        self.count += 1
        f = self.path("%04d%s" % (self.count, suffix))
        open(f, "wb").write(data)
        return f
    def key(self, name):
        self.c.call("CLOSE")
        e, s, _ = self.c.call("OPEN", provider="PKCS12", storage=os.path.join(self.pki, name + ".p12"), password="testpassword", mode="RO")
        if e != 0: raise RuntimeError("OPEN %s: %d %s" % (name, e, s))
        e, s, r = self.c.call("SELECT_KEY", id=self.c.call("KEYS")[2]["keys"][0]["id"])
        if e != 0: raise RuntimeError("SELECT_KEY %s: %d %s" % (name, e, s))
        return r

    #  Дані поза документом: [(назва, вміст)]
    def dss_result(self, xml, data=(), command="validate"):
        return self.dss.call(command, self.file(xml), *["%s=%s" % (n, self.file(d, ".bin")) for n, d in data])
    def is_long_term(self, levels): return all(x in LEVELS[2:] for x in levels)
    def dss_valid(self, name, xml, levels, data=()):
        """levels - рівень кожного підпису документа."""
        r = self.dss_result(xml, data, "validate-offline" if self.is_long_term(levels) else "validate")
        sigs = r.get("signatures", [])
        ok = len(sigs) == len(levels)
        for s, level in zip(sorted(sigs, key=lambda x: x["format"]), sorted(levels)):
            #  EdDSA немає серед алгоритмів, дозволених політикою DSS; криптографічна перевірка підпису успішна
            only_policy = s["subIndication"] == "CRYPTO_CONSTRAINTS_FAILURE_NO_POE" and "EdDSA" in s["errors"][0]
            ok = ok and (s["indication"] == "TOTAL_PASSED" and not s["errors"] and not s["warnings"] or only_policy)
            ok = ok and s["intact"] and s["structure"] and s["format"] == level.replace("XAdES-B-", "XAdES-BASELINE-")
            ok = ok and all(d["found"] and d["intact"] for d in s["digests"]) and all(t["found"] and t["intact"] and t["signature"] for t in s["timestamps"])
        return self.c.chk(name + ": DSS", ok, json.dumps(r, ensure_ascii=False))
    def verify(self, xml, data=(), by="references", c=None):
        sig = {"bytes": b64(xml)}
        if data and by == "references": sig["references"] = [{"uri": n, "bytes": b64(d)} for n, d in data]
        elif data: sig["content"] = b64(data[0][1])
        if c:
            #  Тимчасові сертифікати й списки з попередніх підписів
            c.call("REMOVE_CERT"); c.call("REMOVE_CRL")
        return (c or self.c).call("VERIFY", signature=sig, options={"validationType": "FULL"})
    def own_valid(self, name, xml, levels, data=(), by="references"):
        e, s, r = self.verify(xml, data, by, self.offline if self.is_long_term(levels) else None)
        infos = r.get("signatureInfos", [])
        ok = e == 0 and sorted(x["signatureFormat"] for x in infos) == sorted(levels) and all(x["status"] == "TOTAL-VALID" for x in infos)
        return self.c.chk(name + ": UAPKI", ok, "%d %s %s" % (e, s, [(x["status"], x["signatureFormat"]) for x in infos]))
    def is_refused(self, xml, data=(), by="references"):
        e, _, r = self.verify(xml, data, by)
        return e != 0 or any(x["status"] != "TOTAL-VALID" for x in r["signatureInfos"])
    def valid(self, name, xml, levels, data=()):
        a = self.dss_valid(name, xml, levels, data)
        return self.own_valid(name, xml, levels, data) and a
    def sign(self, docs, level, alg=ECDSA_SHA256, options=None, **params):
        e, s, r = self.c.call("SIGN", signParams=dict({"signatureFormat": level, "signAlgo": alg}, **params), dataTbs=docs, options=options or {})
        return e, s, [base64.b64decode(x["bytes"]) for x in r.get("signatures", [])], r
    def augment(self, xml, level, data=(), **params):
        sig = {"bytes": b64(xml)}
        if data: sig["references"] = [{"uri": n, "bytes": b64(d)} for n, d in data]
        e, s, r = self.c.call("AUGMENT_XADES", signatureFormat=level, signature=sig, **params)
        return e, s, base64.b64decode(r.get("bytes", ""))

def doc_of(packaging):
    """(dataTbs[], дані поза документом)"""
    if packaging == "ENVELOPED": return {"id": "d", "bytes": b64(XML)}, []
    if packaging == "ENVELOPING": return {"id": "d", "bytes": b64(BINARY)}, []
    return {"id": "d", "bytes": b64(BINARY), "uri": "data.bin"}, [("data.bin", BINARY)]

def level_of(row): return "XAdES-B-" + re.split("[-_]", row["level"])[-1]

def part_a(k):
    rows = k.dss.call("sign", k.path("dss"))
    for r in rows:
        if "skip" in r:
            k.c.skip("A. %s" % r["name"], "DSS: " + r["skip"][:100]); continue
        xml, data = rd(r["file"]), [("", rd(r["data"]))] if r["data"] else []
        k.own_valid("A. %s" % r["name"], xml, [level_of(r)] * r["count"], data, "content")
        if data:
            k.c.chk("A. %s: changed data are refused" % r["name"], k.is_refused(xml, [("", data[0][1] + b"!")], "content"))
        #  Змінюється одна цифра кожного геша з SignedInfo і самого підпису
        info = re.search(rb"<ds:SignedInfo.*?</ds:SignatureValue>", xml, re.S)
        for i, m in enumerate(re.finditer(rb"<ds:(DigestValue|SignatureValue)[^>]*>\s*([A-Za-z0-9+/])", info.group())):
            at = info.start() + m.end() - 1
            bad = xml[:at] + (b"A" if xml[at:at + 1] != b"A" else b"B") + xml[at + 1:]
            k.c.chk("A. %s: a changed value %d is refused" % (r["name"], i), k.is_refused(bad, data, "content"))
    return [r for r in rows if "skip" not in r]

def part_b(k):
    for name, key, alg, digest in KEYS:
        k.key(key)
        for packaging in PACKAGINGS:
            doc, data = doc_of(packaging)
            for level in LEVELS:
                n = "B. %s, %s, %s" % (name, packaging, level)
                e, s, sigs, r = k.sign([doc], level, alg, packaging=packaging, **({"digestAlgo": digest} if digest else {}))
                if k.c.chk(n, e == 0, "%d %s" % (e, s)): k.valid(n, sigs[0], [level], data)
    k.key("p256")
    policy = {"sigPolicyId": "1.2.804.2.1.1.1.2.1", "digestAlgo": SHA256, "digestValue": b64(bytes(range(32)))}
    variants = [("content time-stamp", {"includeContentTS": True}), ("signature policy", {"signaturePolicy": policy}),
                ("SHA-512 digests", {"digestAlgo": SHA512}), ("the transform enveloped-signature", {"envelopedSignatureTransform": True})]
    for name, params in variants:
        for packaging in PACKAGINGS:
            doc, data = doc_of(packaging)
            for level in ("XAdES-B-B", "XAdES-B-LTA"):
                n = "B. %s, %s, %s" % (name, packaging, level)
                e, s, sigs, r = k.sign([doc], level, packaging=packaging, **params)
                if not k.c.chk(n, e == 0, "%d %s" % (e, s)): continue
                if "signaturePolicy" in params:
                    #  Документа політики DSS не має: перевіряються лише підпис і структура
                    r = k.dss_result(sigs[0], data)["signatures"][0]
                    k.c.chk(n + ": DSS", r["intact"] and r["structure"] and all(d["intact"] for d in r["digests"]), r)
                    k.own_valid(n, sigs[0], [level], data)
                else:
                    k.valid(n, sigs[0], [level], data)
    #  Кілька об'єктів одним підписом, назви файлів, один об'єкт без назви
    objects = [("Договір № 1 (копія).pdf", b"%PDF-1.4 first"), ("a/b c%20d.txt", b"second"), ("https://example.com/x?y=1&z=2", b""), ("100%.bin", BINARY)]
    for level in LEVELS:
        doc = {"references": [{"uri": n, "bytes": b64(d), "mimeType": "application/pdf"} for n, d in objects]}
        e, s, sigs, _ = k.sign([doc], level, packaging="DETACHED")
        n = "B. several detached objects, %s" % level
        if k.c.chk(n, e == 0, "%d %s" % (e, s)):
            k.own_valid(n, sigs[0], [level], objects)
            k.c.chk(n + ": one object is changed", k.is_refused(sigs[0], objects[:-1] + [(objects[-1][0], b"other")]))
            k.c.chk(n + ": one object is absent", k.is_refused(sigs[0], objects[:-1]))
        e, s, sigs, _ = k.sign([doc], level, packaging="ENVELOPING")
        n = "B. several enveloped objects, %s" % level
        if k.c.chk(n, e == 0, "%d %s" % (e, s)): k.valid(n, sigs[0], [level])
        e, s, sigs, _ = k.sign([{"bytes": b64(BINARY)}], level, packaging="DETACHED")
        n = "B. a detached object without a name, %s" % level
        if k.c.chk(n, e == 0, "%d %s" % (e, s)): k.own_valid(n, sigs[0], [level], [("", BINARY)], "content")
    for level in LEVELS[:2]:
        e, s, sigs, _ = k.sign([{"bytes": b64(hashlib.sha256(BINARY).digest()), "isDigest": True, "uri": "data.bin"}], level, packaging="DETACHED")
        n = "B. the digest of a detached object, %s" % level
        if k.c.chk(n, e == 0, "%d %s" % (e, s)): k.valid(n, sigs[0], [level], [("data.bin", BINARY)])
    #  Види документів XML
    documents = [
        ("an empty root", b"<doc/>"), ("an empty root with attributes", b'<d:doc xmlns:d="urn:d" a="1" />'), ("CR LF", b"<doc>\r\n<a>1</a>\r\n</doc>\r\n"),
        ("a byte order mark", b"\xef\xbb\xbf<doc>1</doc>"), ("the prefix ds is another namespace", b'<doc xmlns:ds="urn:ds" xmlns:xades="urn:x"><ds:a/></doc>'),
        ("a processing instruction and CDATA", b'<?xml-stylesheet href="a.xsl"?><doc><![CDATA[<a>&]]>&amp;&#13;</doc><?end?>'),
        ("the default namespace is of XML Signature", b'<doc xmlns="http://www.w3.org/2000/09/xmldsig#"><Object/></doc>'),
        ("xml:base, xml:lang", b'<doc xml:base="http://a/" xml:lang="uk"><a xml:space="preserve"> </a></doc>'),
    ]
    for name, xml in documents:
        for params in ({}, {"envelopedSignatureTransform": True}):
            for level in ("XAdES-B-B", "XAdES-B-LTA"):
                n = "B. %s, %s%s" % (name, level, ", enveloped-signature" if params else "")
                e, s, sigs, _ = k.sign([{"bytes": b64(xml)}], level, **params)
                if k.c.chk(n, e == 0, "%d %s" % (e, s)): k.valid(n, sigs[0], [level])
    #  Кілька документів одним запитом
    docs = [{"id": str(i), "bytes": b64(b"<doc>%d</doc>" % i)} for i in range(10)]
    e, s, sigs, r = k.sign(docs, "XAdES-B-T")
    if k.c.chk("B. ten documents", e == 0 and [x["id"] for x in r["signatures"]] == [x["id"] for x in docs], "%d %s" % (e, s)):
        for i, x in enumerate(sigs): k.c.chk("B. document %d" % i, b"<doc>%d<ds:" % i in x and k.verify(x)[0] == 0)

def part_c(k, rows):
    for r in rows:
        level = level_of(r)
        xml, data = rd(r["file"]), [("data.bin", rd(r["data"]))] if r["data"] else []
        for target in LEVELS[1:]:
            if LEVELS.index(target) < LEVELS.index(level) or (target == level and level != "XAdES-B-LTA"): continue
            n = "C. DSS %s -> UAPKI %s" % (r["name"], target)
            e, s, x = k.augment(xml, target, data)
            if not k.c.chk(n, e == 0, "%d %s" % (e, s)): continue
            k.own_valid(n, x, [target] * r["count"], data)
            #  DSS показує засвідчувальний підпис окремо, UAPKI його не розглядає
            k.dss_valid(n, x, [target] * r["count"] + (["XAdES-B-B"] if r["name"] == "countersignature" else []), data)
    k.key("p256")
    for packaging in PACKAGINGS:
        doc, data = doc_of(packaging)
        for i, level in enumerate(LEVELS):
            for params in ({}, {"includeContentTS": True}):
                x = k.sign([doc], level, packaging=packaging, **params)[2][0]
                f, out = k.file(x), k.file(b"")
                names = ["%s=%s" % (n, k.file(d, ".bin")) for n, d in data]
                for target in LEVELS[i + 1:] or [level]:
                    n = "C. UAPKI %s %s%s -> DSS %s" % (packaging, level, " with a content time-stamp" if params else "", target)
                    r = k.dss.call("extend", f, out, target.replace("XAdES-B-", "XAdES-BASELINE-"), *names)
                    if k.c.chk(n, "error" not in r, r): k.valid(n, rd(out), [target], data)
                #  Крок за кроком, потім ще дві архівні мітки
                for target in LEVELS[i + 1:] + ["XAdES-B-LTA"] * 2:
                    n = "C. UAPKI %s %s%s step by step: %s" % (packaging, level, " with a content time-stamp" if params else "", target)
                    e, s, x = k.augment(x, target, data)
                    if not k.c.chk(n, e == 0, "%d %s" % (e, s)): break
                    k.valid(n, x, [target], data)

def part_d(k):
    for name, key, alg, digest in KEYS:
        info = k.key(key)
        for packaging in PACKAGINGS:
            doc, data = doc_of(packaging)
            for level in LEVELS:
                n = "D. %s, %s, %s" % (name, packaging, level)
                step1 = dict({"certId": info["certId"], "signAlgo": alg, "packaging": packaging}, **{x: doc[x] for x in doc if x != "id"})
                if digest: step1["digestAlgo"] = digest
                e, s, r = k.c.call("BUILD_XADES_2PASS", step1=step1)
                if not k.c.chk(n + ": step 1", e == 0, "%d %s" % (e, s)): continue
                r = r["step1"]
                raw = {"signatureFormat": "RAW", "signAlgo": alg}
                if digest and alg == PSS: raw["digestAlgo"] = digest
                e, s, v = k.c.call("SIGN", signParams=raw, dataTbs=[{"id": "d", "bytes": r["signedInfo"]}])
                step2 = {"signatureFormat": level, "bytes": r["bytes"], "signatureId": r["signatureId"], "signBytes": v["signatures"][0]["bytes"]}
                if data: step2["references"] = [{"uri": x, "bytes": b64(d)} for x, d in data]
                e, s, v = k.c.call("BUILD_XADES_2PASS", step2=step2)
                if k.c.chk(n + ": step 2", e == 0, "%d %s" % (e, s)): k.valid(n, base64.b64decode(v["step2"]["bytes"]), [level], data)
                bad = bytearray(base64.b64decode(step2["signBytes"])); bad[-1] ^= 1
                e, s, _ = k.c.call("BUILD_XADES_2PASS", step2=dict(step2, signBytes=b64(bytes(bad))))
                k.c.chk(n + ": a wrong signature value", e != 0)

def part_e(k):
    for first in LEVELS:
        for second in LEVELS:
            n = "E. two signatures, %s and %s" % (first, second)
            k.key("p256"); x = k.sign([{"bytes": b64(XML)}], first)[2][0]
            k.key("rsa2048"); e, s, sigs, _ = k.sign([{"bytes": b64(x)}], second, "1.2.840.113549.1.1.11")
            if not k.c.chk(n, e == 0, "%d %s" % (e, s)): continue
            k.valid(n, sigs[0], [first, second])
            for i, levels in ((0, ["XAdES-B-LTA", second]), (1, [first, "XAdES-B-LTA"])):
                e, s, y = k.augment(sigs[0], "XAdES-B-LTA", signerInfoIndex=i)
                if k.c.chk("%s, signature %d is augmented" % (n, i), e == 0, "%d %s" % (e, s)): k.valid("%s, signature %d is augmented" % (n, i), y, levels)
    #  Перший підпис не допускає змін документа
    k.key("p256"); x = k.sign([{"bytes": b64(XML)}], "XAdES-B-B", envelopedSignatureTransform=True)[2][0]
    e, s, _, _ = k.sign([{"bytes": b64(x)}], "XAdES-B-B")
    k.c.chk("E. a signature is not added when it breaks another one", s == "NOT_ALLOWED", "%d %s" % (e, s))
    #  Другий підпис охоплює перший: перший після цього не доповнюється
    x = k.sign([{"bytes": b64(XML)}], "XAdES-B-B")[2][0]
    e, s, sigs, _ = k.sign([{"bytes": b64(x)}], "XAdES-B-B", envelopedSignatureTransform=True)
    if k.c.chk("E. a signature over a signed document", e == 0, "%d %s" % (e, s)):
        k.valid("E. a signature over a signed document", sigs[0], ["XAdES-B-B", "XAdES-B-B"])
        e, s, _ = k.augment(sigs[0], "XAdES-B-T", signerInfoIndex=0)
        k.c.chk("E. a covered signature is not augmented", s == "NOT_ALLOWED", "%d %s" % (e, s))
        e, s, y = k.augment(sigs[0], "XAdES-B-T", signerInfoIndex=1)
        if k.c.chk("E. the last signature is augmented", e == 0, "%d %s" % (e, s)): k.valid("E. the last signature is augmented", y, ["XAdES-B-B", "XAdES-B-T"])

def part_f(k):
    c = k.c
    c.call("CLOSE")
    storage = k.path("dstu.p12")
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=storage, password="testpassword", mode="CREATE")
    if not c.chk("F. a storage", e == 0, "%d %s" % (e, s)): return
    for curve, name in (("1.2.804.2.1.1.1.1.3.1.1.2.6", "M257"), ("1.2.804.2.1.1.1.1.3.1.1.2.9", "M431")):
        e, s, r = c.call("CREATE_KEY", mechanismId="1.2.804.2.1.1.1.1.3.1.1", parameterId=curve, label=name)
        if not c.chk("F. a key, %s" % name, e == 0, "%d %s" % (e, s)): continue
        key_id = r["id"]
        e, s, r = c.call("GET_CSR")
        spki, cert = k.path(name + ".spki"), k.path(name + ".cer")
        open(spki, "wb").write(spki_of_csr(base64.b64decode(r["bytes"])))
        k.dss.call("issue", spki, key_id, "Signer DSTU " + name, cert)
        e, s, r = c.call("ADD_CERT", certificates=[b64(rd(os.path.join(k.pki, "ca.cer"))), b64(rd(cert))])
        e, s, r = c.call("SELECT_KEY", id=key_id)
        if not c.chk("F. the certificate of the key, %s" % name, e == 0 and r.get("certId"), "%d %s %s" % (e, s, r)): continue
        for alg in r["signAlgo"]:
            for packaging in PACKAGINGS:
                doc, data = doc_of(packaging)
                for level in LEVELS:
                    n = "F. DSTU 4145 %s, %s, %s, %s" % (name, alg, packaging, level)
                    e, s, sigs, _ = k.sign([doc], level, alg, packaging=packaging)
                    if not c.chk(n, e == 0, "%d %s" % (e, s)): continue
                    k.own_valid(n, sigs[0], [level], data)
                    bad = {"ENVELOPED": ("Текст".encode(), "текст".encode()), "ENVELOPING": (b64(BINARY)[:20].encode(), b64(BINARY)[:19].encode() + b"A"), "DETACHED": (b"", b"")}[packaging]
                    c.chk(n + ": changed data are refused", k.is_refused(sigs[0].replace(*bad), [(x, d + b"!") for x, d in data]))
    c.call("CLOSE")

def part_g(k):
    def refused(name, result, error=None):
        k.c.chk("G. " + name, result[0] != 0 and (error is None or result[1] == error), result[:2])
    k.key("p256")
    x = {"bytes": b64(XML)}
    refused("SHA-1 of the data", k.sign([x], "XAdES-B-B", digestAlgo="1.3.14.3.2.26"), "UNSUPPORTED_ALG")
    refused("SHA-1 of the signature", k.sign([x], "XAdES-B-B", "1.2.840.10045.4.1"), "UNSUPPORTED_ALG")
    refused("an unknown packaging", k.sign([x], "XAdES-B-B", packaging="OTHER"), "INVALID_PARAMETER")
    refused("no data", k.sign([{"id": "1"}], "XAdES-B-B"))
    refused("ENVELOPED: not XML", k.sign([{"bytes": b64(BINARY)}], "XAdES-B-B"), "INVALID_STRUCT")
    refused("ENVELOPED: only a digest", k.sign([{"bytes": b64(bytes(32)), "isDigest": True}], "XAdES-B-B"))
    refused("DETACHED: a digest of another size", k.sign([{"bytes": b64(bytes(31)), "isDigest": True, "uri": "a"}], "XAdES-B-B", packaging="DETACHED"), "INVALID_HASH_SIZE")
    refused("DETACHED: two objects without names", k.sign([{"references": [{"bytes": "AA=="}, {"bytes": "AQ=="}]}], "XAdES-B-B", packaging="DETACHED"))
    refused("a policy without its digest", k.sign([x], "XAdES-B-B", signaturePolicy={"sigPolicyId": "1.2.3"}), "INVALID_PARAMETER")
    refused("DTD", k.sign([{"bytes": b64(b'<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>')}], "XAdES-B-B"))
    signed = k.sign([x], "XAdES-B-B")[2][0]
    refused("AUGMENT_XADES: a changed document", k.augment(signed.replace("Текст".encode(), "текст".encode()), "XAdES-B-T"))
    refused("AUGMENT_XADES: an unknown level", k.augment(signed, "XAdES-B-B"))
    refused("AUGMENT_XADES: no such signature", k.augment(signed, "XAdES-B-T", signerInfoIndex=1))
    refused("AUGMENT_XADES: no signatures", k.augment(XML, "XAdES-B-T"))
    k.key("revoked")
    refused("a revoked certificate", k.sign([x], "XAdES-B-B"), "CERT_STATUS_REVOKED")
    e, s, sigs, _ = k.sign([x], "XAdES-B-T", options={"ignoreCertStatus": True})
    if k.c.chk("G. a revoked certificate, the status is not checked", e == 0, "%d %s" % (e, s)):
        refused("AUGMENT_XADES: a revoked certificate", k.augment(sigs[0], "XAdES-B-LT"))

def part_h(k):
    """Сертифікати служби міток часу - у сховищі, у мітках їх немає."""
    main = k.c
    store = [b64(rd(os.path.join(k.pki, x + ".cer"))) for x in ("tsa", "ca")]
    for name, params in (("the TSA certificate is not in the token", {}), ("only CRL", {"validationByCrl": True})):
        k.c = k.library("h-" + name.replace(" ", "-"), tsp={"url": "http://127.0.0.1:%d/tsa" % k.port, "forced": True, "certReq": False}, **params)
        k.c.chk, k.c.failed = main.chk, 0
        k.c.call("ADD_CERT", certificates=store)
        k.key("p256")
        for packaging in PACKAGINGS:
            doc, data = doc_of(packaging)
            for has_content_ts in (False, True):
                n = "H. %s, %s%s" % (name, packaging, ", a content time-stamp" if has_content_ts else "")
                for level in LEVELS[2:]:
                    e, s, sigs, _ = k.sign([doc], level, packaging=packaging, includeContentTS=has_content_ts)
                    if not main.chk("%s, %s" % (n, level), e == 0, "%d %s" % (e, s)): continue
                    k.valid("%s, %s" % (n, level), sigs[0], [level], data)
                    #  Зайвих даних немає: без кожної властивості без мережі не перевіряється підпис або мітка часу (тоді вона не використовується)
                    for m in re.finditer(rb"<(xades141:TimeStampValidationData|xades:CertificateValues|xades:RevocationValues)[ >].*?</\1>", sigs[0], re.S):
                        e, s, r = k.verify(sigs[0][:m.start()] + sigs[0][m.end():], data, c=k.offline)
                        main.chk("%s, %s: without %s" % (n, level, m.group(1).decode()), e != 0 or r["signatureInfos"][0]["status"] != "TOTAL-VALID" or any("NOT USED" in w for w in r["signatureInfos"][0].get("warnings", [])))
                x = sigs[0]
                for i in range(2):
                    e, s, x = k.augment(x, "XAdES-B-LTA", data)
                    if main.chk("%s, archive time-stamp %d" % (n, i + 2), e == 0, "%d %s" % (e, s)): k.valid("%s, archive time-stamp %d" % (n, i + 2), x, ["XAdES-B-LTA"], data)
        k.c = main

def part_i(k):
    """Межі документа, значення з коментарями, документ-підпис в упаковці ENVELOPED."""
    c = k.c
    refused = lambda x: k.verify(x)[1] == "NOT_SUPPORTED"
    k.key("p256")
    #  Підписів у документі - не більше 1000 і ще одного на кожні 1024 октети; засвідчувальні підписи не рахуються
    def empty(n, more=b""): return b'<r xmlns:ds="%s" xmlns:xades="%s">' % (NS["ds"].encode(), NS["xades"].encode()) + b"<ds:Signature/>" * n + more + b"</r>"
    n = 1000
    while n + 1 <= 1000 + len(empty(n + 1)) // 1024: n += 1
    c.chk("I. %d signatures in a document are read" % n, not refused(empty(n)))
    c.chk("I. %d signatures in a document are not supported" % (n + 1), refused(empty(n + 1)))
    c.chk("I. 10000 signatures in a document are not supported", refused(empty(10000)))
    c.chk("I. countersignatures are not counted", not refused(empty(1, b"<xades:CounterSignature><ds:Signature/></xades:CounterSignature>" * 2000)))
    e, s, _, _ = k.sign([{"bytes": b64(empty(3000))}], "XAdES-B-B")
    c.chk("I. a document with 3000 signatures is not signed", s == "NOT_SUPPORTED", "%d %s" % (e, s))

    #  Кількість вузлів дерева документа, що підписується, не обмежена: документи з дрібних елементів
    rows = b"<doc>\n" + b"".join(b' <row n="%d"><v>%d</v></row>\n' % (i, i) for i in range(50000)) + b"</doc>\n"
    e, s, sigs, _ = k.sign([{"bytes": b64(rows)}], "XAdES-B-B")
    if c.chk("I. a document of 50000 rows", e == 0, "%d %s" % (e, s)): k.own_valid("I. a document of 50000 rows", sigs[0], ["XAdES-B-B"])
    dense = b"<data>" + (b"<row>" + b"".join(b"<v>%d.%d</v>" % (10 + i, i) for i in range(10)) + b"</row>") * 80000 + b"</data>"
    e, s, sigs, _ = k.sign([{"bytes": b64(dense)}], "XAdES-B-B")
    if c.chk("I. a document of 80000 rows of ten cells (1680001 nodes)", e == 0, "%d %s" % (e, s)): k.own_valid("I. a document of 80000 rows of ten cells (1680001 nodes)", sigs[0], ["XAdES-B-B"])

    #  Коментар чи інструкція обробки всередині значення: значення - його текст (XML Schema Part 1, 3.1.4). Канонічний
    #  вигляд без коментарів їх не містить, а інструкцію обробки зберігає, тому вона - лише там, де ніщо її не охоплює
    for level in ("XAdES-B-B", "XAdES-B-LTA"):
        x = k.sign([{"bytes": b64(XML)}], level)[2][0]
        def inside(tag, what):
            at = x.index(b">", x.index(b"<" + tag)) + 5
            return x[:at] + what + x[at:]
        tags = [b"ds:SignatureValue", b"ds:DigestValue", b"ds:X509Certificate", b"xades:SigningTime", b"xades:EncapsulatedTimeStamp",
                b"xades:EncapsulatedX509Certificate", b"xades:EncapsulatedCRLValue", b"xades:EncapsulatedOCSPValue"]
        for tag in [t for t in tags if b"<" + t in x]:
            #  DSS не знаходить СВС, у значенні якого є коментар
            valid = k.own_valid if tag == b"xades:EncapsulatedCRLValue" else k.valid
            valid("I. a comment inside %s, %s" % (tag.decode(), level), inside(tag, b"<!-- c -->"), [level])
        if level == "XAdES-B-B":
            for tag in tags[0], tags[2]:
                k.valid("I. a processing instruction inside %s" % tag.decode(), inside(tag, b"<?pi x?>"), [level])
            c.chk("I. an element inside ds:SignatureValue is refused", k.is_refused(inside(tags[0], b"<x/>")))
            at = x.index(b">", x.index(b"<ds:SignatureValue")) + 1
            bad = x[:at] + (b"A" if x[at:at + 1] != b"A" else b"B") + b"<!-- c -->" + x[at + 1:]
            c.chk("I. a changed value with a comment is refused", k.is_refused(bad))

    #  Документ, корінь якого - ds:Signature: елемент ds:Signature не має дочірнього ds:Signature (XML Signature, 4.2)
    inner = k.sign([{"bytes": b64(BINARY)}], "XAdES-B-B", packaging="ENVELOPING")[2][0]
    for name, params in (("", {}), (", enveloped-signature", {"envelopedSignatureTransform": True})):
        e, s, _, _ = k.sign([{"bytes": b64(inner)}], "XAdES-B-B", **params)
        c.chk("I. ENVELOPED: the document is a signature%s" % name, s == "INVALID_PARAMETER", "%d %s" % (e, s))
    info = k.key("p256")
    e, s, _ = c.call("BUILD_XADES_2PASS", step1={"certId": info["certId"], "signAlgo": ECDSA_SHA256, "bytes": b64(inner)})
    c.chk("I. ENVELOPED: the document is a signature, two passes", s == "INVALID_PARAMETER", "%d %s" % (e, s))
    e, s, sigs, _ = k.sign([{"bytes": b64(inner)}], "XAdES-B-B", packaging="ENVELOPING")
    if c.chk("I. ENVELOPING: the document is a signature", e == 0, "%d %s" % (e, s)): k.valid("I. ENVELOPING: the document is a signature", sigs[0], ["XAdES-B-B"])
    e, s, sigs, _ = k.sign([{"bytes": b64(inner), "uri": "signed.xml"}], "XAdES-B-B", packaging="DETACHED")
    if c.chk("I. DETACHED: the document is a signature", e == 0, "%d %s" % (e, s)): k.valid("I. DETACHED: the document is a signature", sigs[0], ["XAdES-B-B"], [("signed.xml", inner)])
    #  Підпис усередині документа: типове перетворення не охоплює його вмісту, enveloped-signature - охоплює
    batch = b"<batch>" + inner.split(b"?>\n", 1)[1] + b"</batch>"
    for name, params, covered in (("", {}, False), (", enveloped-signature", {"envelopedSignatureTransform": True}, True)):
        e, s, sigs, _ = k.sign([{"bytes": b64(batch)}], "XAdES-B-B", **params)
        if not c.chk("I. ENVELOPED: a signature inside the document%s" % name, e == 0, "%d %s" % (e, s)): continue
        k.valid("I. ENVELOPED: a signature inside the document%s" % name, sigs[0], ["XAdES-B-B", "XAdES-B-B"])
        signed = [base64.b64decode(r["bytes"]) for i in k.verify(sigs[0])[2]["signatureInfos"] for r in i["references"] if r.get("uri") == ""]
        ok = len(signed) == 1 and (b"<ds:SignatureValue" in signed[0] if covered else signed[0] == b"<batch></batch>")
        c.chk("I. ENVELOPED: a signature inside the document%s: what is signed" % name, ok, signed)

    #  enveloped-signature для елемента самого підпису: гешується елемент, як в EU DSS (XML Signature, 6.6.4 дає порожній набір вузлів)
    signer = Cert("Signer I")
    def own_object(data):
        obj = E("ds:Object", {"Id": "o"}, "pay 100")
        ref = E("ds:Reference", {"Id": "r", "URI": "#o"}, E("ds:Transforms", None, E("ds:Transform", {"Algorithm": ENVELOPED}), E("ds:Transform", {"Algorithm": EXC_C14N})), *digest_value(data(obj)))
        return k.verify(XadesOf(signer, refs=[ref], objects=[obj]).encode())[2]["signatureInfos"][0]["references"][0], obj.octets()
    r, octets = own_object(lambda obj: obj.octets())
    c.chk("I. enveloped-signature of an element of the signature: the element is hashed", r["status"] == "VALID" and base64.b64decode(r["bytes"]) == octets, r)
    r, octets = own_object(lambda obj: b"")
    c.chk("I. enveloped-signature of an element of the signature: the digest of no data is refused", r["status"] == "INVALID", r)

def part_j(k):
    """Довірчі списки: їх складає pkikit, підписувач списків - у параметрах INIT окремої копії бібліотеки."""
    main = k.c
    operator, issuer = Cert("List Operator"), Cert("List CA", kind="ca")
    c = k.library("lists", trustListCache={"path": "", "trustListSignerCerts": [b64(operator.der)]})
    def add(data): return c.call("ADD_TRUST_LIST", bytes=b64(data if isinstance(data, bytes) else data.encode()))
    def accepted(name, data): e, s, r = add(data); main.chk("J. " + name, e == 0, "%d %s %s" % (e, s, r))
    def refused(name, data, error, xml_error=None):
        e, s, r = add(data); main.chk("J. " + name, s == error and r.get("xmlError") == xml_error, "%d %s %s" % (e, s, r))

    #  Список, усі простори імен якого оголошено на корені, як у справжніх списках. Канонічні вигляди складено тут:
    #  plain - без переліку префіксів, moved - з PrefixList="sie" (Exclusive XML Canonicalization 1.0, розділи 3 і 4)
    SIE, TSL, DEFAULT = (' xmlns:sie="%s"' % NS["sie"], ' xmlns:tsl="%s"' % NS["tsl"], ' xmlns="urn:example:default"')
    DS, XADES = ' xmlns:ds="%s"' % NS["ds"], ' xmlns:xades="%s"' % NS["xades"]
    END = "</tsl:TrustServiceStatusList>"
    esig = additional("ForeSignatures", "ForeSeals")
    quals = qualifications(qualify(criteria("all", key_usage(nonRepudiation=True)), "QCForESig"))
    base = trust_list(operator, 1, [service(issuer, [("granted", -100, esig + [quals])])]).decode()
    plain = base[:base.index("<ds:Signature")] + END
    moved = plain.replace(SIE, "").replace(TSL, SIE + TSL, 1)
    assert plain.count(SIE) == 1 and plain.index(SIE) > plain.index(TSL)
    def inclusive(prefixes): return E("ec:InclusiveNamespaces", {"PrefixList": prefixes}) if prefixes else None
    def sign_list(source, form, of_list=None, of_info=None, info_extra="", of_props=None, props_extra="", known=()):
        """source - список без підпису, form - його канонічний вигляд; of_list, of_info, of_props - PrefixList перетворення
        посилання на список, CanonicalizationMethod і перетворення посилання на властивості; info_extra, props_extra - простори
        імен, які цей перелік додає до їхнього канонічного вигляду; known - префікси, які підпис бере з кореня"""
        props = E("xades:SignedProperties", {"Id": "signed"}, E("xades:SignedSignatureProperties", None, E("xades:SigningTime", None, NOW.strftime("%Y-%m-%dT%H:%M:%SZ")),
                  E("xades:SigningCertificateV2", None, cert_reference(operator))))
        props_form = props.text().replace("<xades:SignedProperties", "<xades:SignedProperties" + props_extra, 1).encode()
        whole = E("ds:Reference", {"URI": ""}, E("ds:Transforms", None, E("ds:Transform", {"Algorithm": ENVELOPED}), E("ds:Transform", {"Algorithm": EXC_C14N}, inclusive(of_list))), *digest_value(form.encode()))
        of_properties = E("ds:Reference", {"Type": SIGNED_PROPERTIES, "URI": "#signed"}, E("ds:Transforms", None, E("ds:Transform", {"Algorithm": EXC_C14N}, inclusive(of_props))), *digest_value(props_form))
        info = E("ds:SignedInfo", None, E("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}, inclusive(of_info)),
                 E("ds:SignatureMethod", {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"}), whole, of_properties)
        to_sign = info.text().replace('<ds:SignedInfo xmlns:ds="%s"' % NS["ds"], '<ds:SignedInfo xmlns:ds="%s"%s' % (NS["ds"], info_extra), 1).encode()
        value = E("ds:SignatureValue", {"Id": "value"}, b64(b"".join(x.to_bytes(32, "big") for x in operator.key.sign(to_sign))))
        signature = E("ds:Signature", {"Id": "sig"}, info, value, certs_info(operator), E("ds:Object", None, E("xades:QualifyingProperties", {"Target": "#sig"}, props)))
        return source[:-len(END)] + signature.text(known) + END
    at_root = lambda text, declarations: text.replace(SIE + TSL, declarations, 1)
    accepted("namespaces at the root, no PrefixList", sign_list(moved, plain))
    accepted("PrefixList of the list: a prefix declared at the root and used deeper", sign_list(moved, moved, "sie"))
    accepted("PrefixList of the list: the prefix of the root itself", sign_list(moved, plain, "tsl"))
    accepted("PrefixList of the list: #default", sign_list(at_root(moved, DEFAULT + SIE + TSL), at_root(moved, DEFAULT + SIE + TSL), "#default sie"))
    accepted("PrefixList of the list without #default", sign_list(at_root(moved, DEFAULT + SIE + TSL), moved, "sie"))
    accepted("PrefixList of the list: prefixes declared at the root and used in the signature only",
             sign_list(at_root(moved, DS + SIE + TSL + XADES), at_root(moved, DS + SIE + TSL + XADES), "ds sie xades", known=("ds", "xades")))
    accepted("PrefixList of CanonicalizationMethod", sign_list(moved, plain, None, "tsl sie", SIE + TSL))
    accepted("PrefixList of CanonicalizationMethod: the prefix of SignedInfo itself", sign_list(moved, plain, None, "ds"))
    accepted("PrefixList of the signed properties", sign_list(moved, plain, None, None, "", "tsl", TSL))
    refused("PrefixList of the list is given, the digest is of the form without it", sign_list(moved, plain, "sie"), "TRUST_LIST_VERIFY_FAILED")
    refused("PrefixList of CanonicalizationMethod is given, the signature is of the form without it", sign_list(moved, plain, None, "tsl sie"), "TRUST_LIST_VERIFY_FAILED")
    refused("PrefixList of the signed properties is given, the digest is of the form without it", sign_list(moved, plain, None, None, "", "tsl"), "TRUST_LIST_VERIFY_FAILED")

    #  Вузлів дерева списку - не більше 262144 і ще одного на кожні 16 октетів
    head, tail = '<tsl:TrustServiceStatusList%s>' % TSL, END
    n = 262144
    while n + 2 <= 262144 + (len(head) + 4 * (n + 1) + len(tail)) // 16: n += 1
    refused("a list of %d nodes is read" % (n + 1), head + "<a/>" * n + tail, "TRUST_LIST_INVALID")
    refused("a list of %d nodes is too big" % (n + 2), head + "<a/>" * (n + 1) + tail, "TRUST_LIST_INVALID", "TOO_BIG")

    #  Конструкції XML, яких читач списків не приймає (підпис кожного такого списку цілий)
    accepted("a list as it is", base)
    accepted("a comment between elements", base.replace("<tsl:SchemeTerritory>", "<!-- c --><tsl:SchemeTerritory>", 1))
    refused("a comment inside a value", base.replace("<tsl:TSLSequenceNumber>1<", "<tsl:TSLSequenceNumber>1<!-- c --><", 1), "TRUST_LIST_INVALID", "NOT_SUPPORTED")
    refused("a CDATA section", base.replace(">List CA</tsl:Name>", "><![CDATA[List CA]]></tsl:Name>", 1), "TRUST_LIST_INVALID", "NOT_SUPPORTED")
    refused("a processing instruction", "<?pi x?>" + base, "TRUST_LIST_INVALID", "NOT_SUPPORTED")
    refused("a document type declaration", "<!DOCTYPE a>" + base, "TRUST_LIST_INVALID", "NOT_SUPPORTED")
    refused("a declaration of the prefix xml", base.replace(TSL, TSL + ' xmlns:xml="http://www.w3.org/XML/1998/namespace"', 1), "TRUST_LIST_INVALID", "NAMESPACE")
    refused("a signature with SHA-1", base.replace("xmldsig-more#ecdsa-sha256", "xmldsig-more#ecdsa-sha1"), "UNSUPPORTED_ALG")

    #  Записи історії з однаковим часом: з однаковим статусом - один період, з різними - діє перший у списку
    SINCE = "2016-06-30 22:00:00"
    for name, history, want in (("one status", [("granted", SINCE, esig[:1]), ("granted", SINCE, esig[1:])], ["granted", "granted"]),
                                ("granted, then withdrawn", [("granted", SINCE, esig), ("withdrawn", SINCE, esig)], ["granted", "granted", "withdrawn"]),
                                ("withdrawn, then granted", [("withdrawn", SINCE, esig), ("granted", SINCE, esig)], ["granted", "withdrawn", "granted"])):
        accepted("history instances of one time, %s" % name, trust_list(operator, 1, [service(issuer, [("granted", -100, esig)] + history)]))
        statuses = c.call("CERT_INFO", bytes=b64(issuer.der))[2]["trustServices"][0]["statuses"]
        ok = [x["status"] for x in statuses] == want and statuses[1]["from"] != statuses[1]["to"] and all(x["from"] == x["to"] for x in statuses[2:])
        main.chk("J. history instances of one time, %s: the first one is in effect" % name, ok, statuses)

def part_k(k):
    """Стан сертифіката служби позначок часу дає відповідач OCSP з власним сертифікатом: служба, відповідачі й ЦСК - тут же,
    на 127.0.0.1. Дані для перевірки кожної позначки є в підписі, тож рівень, названий під час перевірки, - той, що створено."""
    import datetime, http.server, threading
    from pkikit import CRLDP, ECDSA, GOOD, KU_SIGNER, NULL, OCSP_URL, UTC, Crl, basic_ocsp, bits, children, der, digest, ext, ocsp_request, ocsp_response, octets, seq, time_stamp
    now = lambda: datetime.datetime.now(UTC).replace(microsecond=0)
    root, stamp_root = Cert("Root K", kind="ca", start=-4500, end=4000), Cert("Stamp Root K", kind="ca", start=-4500, end=4000)
    no_check = ext("1.3.6.1.5.5.7.48.1.5", NULL)
    post = {}
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = post[self.path](self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self, *a): pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/" % server.server_address[1]
    tsa = Cert("Stamp Service K", stamp_root, [OCSP_URL(url + "ocsp-tsa")], kind="tsa", start=-4000)
    responders = {"/ocsp-tsa": Cert("Stamp Responder K", stamp_root, [no_check], kind="ocsp"), "/ocsp": Cert("Responder K", root, [no_check], kind="ocsp")}
    holder = Cert("Holder K", root)
    def stamp(request):
        fields = children(request)
        return seq(seq(der(2, b"\0")), time_stamp(tsa, now(), children(fields[1])[1][2:], nonce=b"".join(x for x in fields[2:] if x[0] == 2)))
    post["/tsp"] = stamp
    post["/ocsp-tsa"] = lambda q: ocsp_response(basic_ocsp(responders["/ocsp-tsa"], tsa, GOOD, now(), 1, ocsp_request(q)))
    post["/ocsp"] = lambda q: ocsp_response(basic_ocsp(responders["/ocsp"], holder, GOOD, now(), 1, ocsp_request(q)))
    trusted = {"path": "", "trustedCerts": [b64(root.der), b64(stamp_root.der)]}
    c = k.library("k-sign", certCache=trusted, tsp={"url": url + "tsp", "forced": True, "certReq": True})
    offline = k.library("k-offline", certCache=trusted, offline=True)
    for crl in (Crl(root), Crl(stamp_root)): c.call("ADD_CRL", bytes=b64(crl))
    #  Ключ - у новому сховищі бібліотеки, сертифікат для нього видає ЦСК pkikit
    c.call("OPEN", provider="PKCS12", storage=k.path("k.p12"), password="testpassword", mode="CREATE")
    key_id = c.call("CREATE_KEY", mechanismId="1.2.840.10045.2.1", parameterId="1.2.840.10045.3.1.7", label="k")[2]["id"]
    c.call("SELECT_KEY", id=key_id)
    spki = spki_of_csr(base64.b64decode(c.call("GET_CSR")[2]["bytes"]))
    tbs = children(children(holder.der)[0]); tbs[6] = spki
    tbs[7] = der(0xa3, seq(KU_SIGNER, ext("2.5.29.14", octets(digest(children(spki)[1][3:], "sha1"))), ext("2.5.29.35", seq(der(0x80, root.ski))),
                           CRLDP("http://pki.invalid/Root-K.crl"), OCSP_URL(url + "ocsp")))
    holder.der = seq(seq(*tbs), ECDSA["sha256"], bits(root.key.sign_der(seq(*tbs))))
    c.call("ADD_CERT", certificates=[b64(holder.der)]); c.call("SELECT_KEY", id=key_id)
    for level, params in (("XAdES-B-LT", {}), ("XAdES-B-LT", {"includeContentTS": True}), ("XAdES-B-LTA", {}), ("XAdES-B-LTA", {"includeContentTS": True})):
        n = "K. the responder of the time-stamping service has its own certificate, %s%s" % (level, ", a content time-stamp" if params else "")
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": level, "signAlgo": ECDSA_SHA256}, **params), dataTbs=[{"id": "d", "bytes": b64(XML)}])
        if not k.c.chk(n, e == 0, "%d %s" % (e, s)): continue
        e, s, r = offline.call("VERIFY", signature={"bytes": r["signatures"][0]["bytes"]}, options={"validationType": "FULL"})
        infos = [(x["status"], x["signatureFormat"]) for x in r.get("signatureInfos", [])]
        k.c.chk(n + ": the level named by the validation", infos == [("TOTAL-VALID", level)], "%d %s %s" % (e, s, infos))
    server.shutdown()

def part_l(k):
    """Свіжість даних про статус сертифікатів (options.revocationFreshness методу SIGN, секунди, 0-86400) у підписах XAdES: служба
    позначок часу, відповідач OCSP і СВС - на 127.0.0.1 (Fresh набору crosscheck-sign), кожен запит записано. Дані свіжі на час
    позначки часу підпису (у XAdES-B-B її немає, і параметр нічого не змінює) за правилом поля revocationFreshness політики валідації: задане
    число - вимога до всіх даних, з nextUpdate чи без нього (ETSI EN 319 102-1, 5.2.5.4, крок 1, примітка 1); з більшим за нуль
    дані, що відповідають правилу, заново не запитуються, решта - отримується з мережі один раз; з 0 статус отримується
    з мережі після позначки (якщо її час має частку секунди - після початку наступної секунди); якщо й отримані дані не свіжі - CERT_STATUS_UNKNOWN і підпису немає. Підпис,
    зроблений з параметром, VERIFY (FULL-ETSI) з тим самим revocationFreshness приймає. Без параметра запити - ті самі, що й без
    нього були. Другий прохід BUILD_XADES_2PASS - як SIGN."""
    import importlib, time
    fresh = importlib.import_module("crosscheck-sign")
    S, A, T, C, PASSED, ERR_UNKNOWN, ERR_REVOKED = fresh.S, fresh.A, fresh.T, fresh.C, fresh.PASSED, fresh.ERR_UNKNOWN, fresh.ERR_REVOKED
    ERR_PARAMETER, U = "4101 INVALID_PARAMETER", "ocsp R-Signer-Sub"
    sv = fresh.Fresh()
    keys = {x.cn: sv.key_file(k.c, k.wd, x) for x in (sv.signer, sv.by_crl, sv.under, sv.checked)}
    def copy(name):
        path = k.path(name + os.path.splitext(k.c.path)[1]); shutil.copy(k.c.path, path)
        return Ctx(path, k.c.openssl, False)
    c, offline = copy("l-sign"), copy("l-offline")
    offline.call("INIT", cmProviders={"dir": "", "allowedProviders": []}, offline=True, crlCache={"path": ""}, certCache={"path": "", "trustedCerts": [b64(sv.root.der)]})
    def start(by_crl=False, cert=None, **state):
        """Бібліотека без кешів, вибрано ключ підписувача (by_crl - того, чий статус дає СВС; cert - цього); служби - у заданому стані"""
        c.call("CLOSE"); c.call("DEINIT")
        e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=False, crlCache={"path": ""},
                         certCache={"path": "", "trustedCerts": [b64(sv.root.der)]}, tsp={"url": sv.url + "/tsa", "forced": True, "certReq": True})
        if e == 0 and cert is sv.under: e, s, _ = c.call("ADD_CERT", certificates=[b64(sv.sub.der)])
        if e == 0: e, s, _ = c.call("OPEN", provider="PKCS12", storage=keys[(cert or (sv.by_crl if by_crl else sv.signer)).cn], password="testpassword", mode="RO")
        if e == 0: e, s, _ = c.call("SELECT_KEY", id=c.call("KEYS")[2]["keys"][0]["id"])
        if e != 0: raise RuntimeError("the library with the services: %d %s" % (e, s))
        sv.reset(**state)
    def sign(level, freshness=None, docs=1, options=None, **params):
        options = dict(options or {}, **({} if freshness is None else {"revocationFreshness": freshness}))
        e, s, r = c.call("SIGN", signParams=dict({"signatureFormat": level, "signAlgo": ECDSA_SHA256}, **params), options=options,
                         dataTbs=[{"id": str(i), "bytes": b64(b"<doc>%d</doc>" % i)} for i in range(docs)])
        return ("%d %s" % (e, s) if e != 0 else None), [base64.b64decode(x["bytes"]) for x in r.get("signatures", [])]
    def validated(xml, freshness, by=offline):
        """FULL-ETSI за політикою з цим revocationFreshness (None - без нього): результат, результат обмеження revocationFreshnessChecker, чим доведено час підпису"""
        if by is offline: by.call("REMOVE_CERT"); by.call("REMOVE_CRL")
        e, s, r = by.call("VERIFY", signature={"bytes": b64(xml)}, options={"validationType": "FULL-ETSI", "validationPolicy": {} if freshness is None else {"revocationFreshness": freshness}})
        report = (r.get("signatureValidationReports") or [{}])[0]
        constraints = report.get("validationConstraintsEvaluationReport", {}).get("validationConstraints", [])
        return (report.get("signatureValidationStatus", {}).get("mainIndication", "%d %s" % (e, s)),
                next((x.get("validationStatus", {}).get("mainIndication") for x in constraints if x["validationConstraintIdentifier"] == fresh.FRESHNESS), None),
                report.get("validationTimeInfo", {}).get("bestSignatureTime", {}).get("poeObject"))
    def held(xml):
        """Дані про статус, які є в підписі: (про що, thisUpdate)"""
        values = [base64.b64decode(x) for x in re.findall(rb"<xades:Encapsulated(?:OCSP|CRL)Value[^>]*>([^<]*)<", xml)]
        return [(what, this) for what, this, data in sv.answers if any(data in x for x in values)]
    def after_stamp(what): return T in sv.asked and what in sv.asked[sv.asked.index(T):]
    def before_stamp(xml):
        """Запити до позначки часу, дані яких є в підписі"""
        values = [base64.b64decode(x) for x in re.findall(rb"<xades:Encapsulated(?:OCSP|CRL)Value[^>]*>([^<]*)<", xml)]
        return [sv.asked[j] for j in range(sv.asked.index(T)) if sv.sent[j] is not None and any(sv.sent[j] in x for x in values)]
    def late(what, since=None):
        """Останній запит про це надійшов не раніше за час since (без нього - першої позначки часу), а якщо цей час має частку секунди - коли почалась наступна секунда"""
        at = sv.stamps[0] if since is None else since
        return max([t for x, t in zip(sv.asked, sv.times) if x == what] or [0]) >= (at if at == int(at) else int(at) + 1)
    def second():
        """Початок секунди: запити наступного виклику припадуть на одну секунду"""
        time.sleep(1.05 - time.time() % 1)
    def two_passes(level, freshness=None, **options):
        """BUILD_XADES_2PASS: ds:SignedInfo підписує SIGN (RAW); параметр - в options другого проходу"""
        cert_id = c.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "signAlgo": ECDSA_SHA256}, options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": b64(b"d")}])[2]["signerCertId"]
        r = c.call("BUILD_XADES_2PASS", step1={"certId": cert_id, "signAlgo": ECDSA_SHA256, "bytes": b64(b"<doc>0</doc>")})[2]["step1"]
        raw = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": ECDSA_SHA256}, dataTbs=[{"id": "d", "bytes": r["signedInfo"]}])[2]["signatures"][0]["bytes"]
        sv.reset(sv.age, sv.lasts, sv.revoked, at_once=sv.at_once)
        e, s, r = c.call("BUILD_XADES_2PASS", step2={"signatureFormat": level, "bytes": r["bytes"], "signatureId": r["signatureId"], "signBytes": raw,
                                                     "options": dict(options, **({} if freshness is None else {"revocationFreshness": freshness}))})
        return ("%d %s" % (e, s) if e != 0 else None), [base64.b64decode(x) for x in [r.get("step2", {}).get("bytes")] if x]
    def augment(xml, **options):
        """AUGMENT_XADES до XAdES-B-LT: помилка, доповнений підпис"""
        e, s, r = c.call("AUGMENT_XADES", signature={"bytes": b64(xml)}, signatureFormat="XAdES-B-LT", **({"options": options} if options else {}))
        return ("%d %s" % (e, s) if e != 0 else None), base64.b64decode(r.get("bytes", ""))
    chk = k.c.chk

    #  Без параметра: ті самі запити в тому самому порядку
    for level, by_crl, kw, asked in (("XAdES-B-B", False, {}, [S]), ("XAdES-B-T", False, {}, [S, T]), ("XAdES-B-LT", False, {}, [S, T, A]), ("XAdES-B-LTA", False, {}, [S, T, A, T]),
                                     ("XAdES-B-LT", True, {}, [C, T, A]), ("XAdES-B-LT", False, {"docs": 2}, [S, T, A, T]), ("XAdES-B-LT", False, {"includeContentTS": True}, [S, T, T, A])):
        n = level + (", the status by a CRL" if by_crl else "") + "".join(", %s %s" % x for x in kw.items())
        start(by_crl); err, sigs = sign(level, **kw)
        chk("L. no freshness, %s: the requests %s" % (n, asked), err is None and sv.asked == asked, "%s %s" % (err, sv.asked))

    #  0, дані видаються щойно: статус отримано після початку секунди, наступної за позначкою, у підписі - дані, видані після її часу
    for level, by_crl in (("XAdES-B-T", False), ("XAdES-B-LT", False), ("XAdES-B-LTA", False), ("XAdES-B-LT", True)):
        n = "L. freshness 0, %s%s" % (level, ", the status by a CRL" if by_crl else "")
        start(by_crl); err, sigs = sign(level, 0)
        if not chk(n + ": signed", err is None and len(sigs) == 1, err): continue
        chk(n + ": the status of the signer is asked after the time-stamp", after_stamp(C if by_crl else S), sv.asked)
        chk(n + ": the status of the signer is asked after the time-stamp, with a fraction of a second in its time - when the next second begins", late(C if by_crl else S), "%s %s %s" % (sv.stamps, sv.asked, sv.times))
        if level != "XAdES-B-T":
            got = held(sigs[0])
            chk(n + ": the status data of the signer and of the TSA in the signature is issued not before the time-stamp",
                {x for x, _ in got} == {C if by_crl else "R-Signer", "R-TSA"} and all(t >= sv.stamps[0] for _, t in got), "%s %s" % (sv.stamps, got))
        #  Без даних у підписі та з архівною позначкою (статус її служби до підпису не входить) перевіряє бібліотека з мережею
        by = offline if level == "XAdES-B-LT" else c
        chk(n + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0, by) == PASSED, validated(sigs[0], 0, by))
    start(); err, sigs = sign("XAdES-B-LT")
    chk("L. no freshness, XAdES-B-LT: the data obtained before the time-stamp is not fresh for VERIFY with revocationFreshness 0", err is None and validated(sigs[0], 0)[:2] != PASSED[:2], validated(sigs[0], 0) if sigs else err)

    #  0, дані видано до позначки: помилка, підпису немає
    for level, by_crl in (("XAdES-B-T", False), ("XAdES-B-LT", False), ("XAdES-B-LTA", False), ("XAdES-B-LT", True)):
        n = "L. freshness 0, %s%s, the data is issued 300 s before the request" % (level, ", the status by a CRL" if by_crl else "")
        start(by_crl, age=300); err, sigs = sign(level, 0)
        chk(n + ": CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
        chk(n + ": the data is asked again after the time-stamp", after_stamp(C if by_crl else S), sv.asked)
        start(by_crl, age=300); err, sigs = sign(level)
        chk(n + ": signed without the parameter", err is None and len(sigs) == 1, err)

    #  Більше нуля (120 с): відповідь без nextUpdate у межах - без нового запиту; старіша - отримується заново, один раз; і заново
    #  отримана старіша - помилка
    start(age=30); err, sigs = sign("XAdES-B-LT", 120)
    if chk("L. freshness 120, the response is issued 30 s before: signed without a new request", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked)):
        chk("L. freshness 120, the response is issued 30 s before: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(age={S: [300, 0]}); err, sigs = sign("XAdES-B-LT", 120)
    if chk("L. freshness 120, the response of the cache is issued 300 s before: asked again once, signed", err is None and sv.asked == [S, T, S, A], "%s %s" % (err, sv.asked)):
        chk("L. freshness 120, the response of the cache is issued 300 s before: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(age={S: [300, 0]}); err, sigs = sign("XAdES-B-T", 120)
    chk("L. freshness 120, XAdES-B-T, the response of the cache is issued 300 s before: asked again once, signed", err is None and len(sigs) == 1 and sv.asked == [S, T, S], "%s %s" % (err, sv.asked))
    start(age=300); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, the response obtained again is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs and after_stamp(S), "%s %s" % (err, sv.asked))
    #  Задане число діє й на дані з nextUpdate (ETSI EN 319 102-1, 5.2.5.4, примітка 1): чинну на час позначки, але старішу за число
    #  відповідь запитують заново, один раз; і заново отримана старіша - помилка
    start(age={S: [300, 0]}, lasts=3600); err, sigs = sign("XAdES-B-LT", 120)
    if chk("L. freshness 120, the response of the cache is issued 300 s before and has nextUpdate: asked again once, signed", err is None and len(sigs) == 1 and sv.asked == [S, T, S, A], "%s %s" % (err, sv.asked)):
        chk("L. freshness 120, the response of the cache is issued 300 s before and has nextUpdate: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(age=300, lasts=3600); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, the responses are issued 300 s before and have nextUpdate: CERT_STATUS_UNKNOWN, no signature, the response is asked again once", err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S], "%s %s" % (err, sv.asked))
    start(age=300, lasts=3600); err, sigs = sign("XAdES-B-T", 120)
    chk("L. freshness 120, XAdES-B-T, the response is issued 300 s before and has nextUpdate: CERT_STATUS_UNKNOWN, no signature, the response is asked again once", err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S], "%s %s" % (err, sv.asked))
    start(age=300, lasts=3600); err, sigs = sign("XAdES-B-LT")
    chk("L. no freshness, the responses are issued 300 s before and have nextUpdate: signed, VERIFY with revocationFreshness 120 does not accept its data, without the number - accepts",
        err is None and len(sigs) == 1 and validated(sigs[0], 120)[:2] == ("INDETERMINATE", "INDETERMINATE") and validated(sigs[0], None) == PASSED, "%s %s %s" % (err, validated(sigs[0], 120) if sigs else None, validated(sigs[0], None) if sigs else None))
    #  СВС так само: старіший за число завантажується заново, один раз, і коли новішого немає - помилка
    start(True, age={C: [300, 0]}); err, sigs = sign("XAdES-B-LT", 120)
    if chk("L. freshness 120, the CRL of the cache is issued 300 s before and is in force: downloaded again once, signed", err is None and len(sigs) == 1 and sv.asked == [C, T, C, A], "%s %s" % (err, sv.asked)):
        chk("L. freshness 120, the CRL of the cache is issued 300 s before and is in force: VERIFY with revocationFreshness 120", validated(sigs[0], 120) == PASSED, validated(sigs[0], 120))
    start(True, age=300, lasts=3600); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, the CRL is issued 300 s before and is in force: CERT_STATUS_UNKNOWN, no signature, the CRL is downloaded again once", err == ERR_UNKNOWN and not sigs and sv.asked == [C, T, C], "%s %s" % (err, sv.asked))
    start(True, age={C: [300, 0]}); err, sigs = sign("XAdES-B-LT", 120, 3)
    chk("L. freshness 120, XAdES-B-LT of 3 documents, the CRL of the cache is issued 300 s before and is in force: downloaded again once", err is None and len(sigs) == 3 and sv.asked.count(C) == 2, "%s %s" % (err, sv.asked))
    start(True, age={C: 300}); sign("XAdES-B-B"); sv.reset(age={C: 300}, down=("crl",)); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, the CRL of the cache is issued 300 s before and is in force, its server does not respond: CRL_NOT_DOWNLOADED, no signature", err == "4178 CRL_NOT_DOWNLOADED" and not sigs and sv.asked == [T, C], "%s %s" % (err, sv.asked))
    start(True, age={C: 30}); sign("XAdES-B-B"); sv.reset(age={C: 30}, down=("crl",)); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, the CRL of the cache is issued 30 s before, its server does not respond: signed", err is None and len(sigs) == 1 and sv.asked == [T, A], "%s %s" % (err, sv.asked))
    #  Ланцюжок з проміжним ЦСК, статус якого дає лише СВС: старіша відповідь про підписувача запитується заново, і старіший СВС про ЦСК - теж
    start(cert=sv.under, age={U: [300, 0], C: [300, 0]}); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, the response about the signer and the CRL about its CA are issued 300 s before: each is obtained again once, signed",
        err is None and len(sigs) == 1 and sv.asked.count(U) == 2 and sv.asked.count(C) == 2, "%s %s" % (err, sv.asked))
    start(cert=sv.under, age={U: [300, 0], C: 300}); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, the response about the signer is issued 300 s before, the CRL about its CA is issued 300 s before and is in force: CERT_STATUS_UNKNOWN, no signature",
        err == ERR_UNKNOWN and not sigs and sv.asked.count(U) == 2 and sv.asked.count(C) == 2, "%s %s" % (err, sv.asked))
    start(cert=sv.under, age={U: 300, C: 300}); sign("XAdES-B-B"); sv.reset(age={C: 300}, down=("crl",)); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, the response of the cache about the signer and the CRL about its CA are issued 300 s before, the server of the CRL does not respond: CRL_NOT_DOWNLOADED, no signature",
        err == "4178 CRL_NOT_DOWNLOADED" and not sigs and sv.asked.count(U) == 1 and sv.asked.count(C) == 1, "%s %s" % (err, sv.asked))
    for freshness in (7200, 86400):
        start(); err, sigs = sign("XAdES-B-LT", freshness)
        chk("L. freshness %d: signed" % freshness, err is None and len(sigs) == 1, err)

    #  Позначка видається одразу, усі запити до неї - в одній секунді: з 0 статус отримується після позначки. Час позначки без
    #  частки секунди бібліотека не чекає (відповідь тієї самої секунди видано не раніше за позначку); з часткою - чекає початку
    #  наступної секунди
    start(at_once=True); second(); err, sigs = sign("XAdES-B-T", 0)
    chk("L. freshness 0, XAdES-B-T, the time-stamp is given at once: the status of the signer is asked after the time-stamp, with a fraction of a second in its time - when the next second begins",
        err is None and len(sigs) == 1 and sv.asked == [S, T, S] and late(S), "%s %s %s" % (err, sv.asked, sv.times))
    start(at_once=True); second(); sign("XAdES-B-LT"); sv.reset(at_once=True); err, sigs = sign("XAdES-B-LT", 0)
    if chk("L. freshness 0, XAdES-B-LT, the time-stamp is given at once: the responses of the cache are asked again after the time-stamp",
           err is None and len(sigs) == 1 and sv.asked == [T, S, A], "%s %s" % (err, sv.asked)):
        chk("L. freshness 0, XAdES-B-LT, the time-stamp is given at once: the status data in the signature is obtained after the time-stamp", len(held(sigs[0])) == 2 and not before_stamp(sigs[0]), "%s %s" % (held(sigs[0]), before_stamp(sigs[0])))
        chk("L. freshness 0, XAdES-B-LT, the time-stamp is given at once: VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    for fraction in (0, 417):
        n = "L. freshness 0, XAdES-B-LT, the time-stamp is given at once%s" % (", its time has a fraction of a second" if fraction else ", the first call")
        start(at_once=True, fraction=fraction); second(); err, sigs = sign("XAdES-B-LT", 0)
        if not chk(n + ": signed", err is None and len(sigs) == 1, err): continue
        chk(n + ": the status is asked after the time-stamp, with a fraction of a second in its time - when the next second begins", sv.asked == [S, T, S, A] and late(S) and late(A), "%s %s %s" % (sv.stamps, sv.asked, sv.times))
        chk(n + ": the status data in the signature is issued not before the time-stamp", len(held(sigs[0])) == 2 and all(t >= sv.stamps[0] for _, t in held(sigs[0])), "%s %s" % (sv.stamps, held(sigs[0])))
        chk(n + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    #  Час позначки без частки секунди: статус запитується одразу, у ту саму секунду
    for level, asked in (("XAdES-B-T", [S, T, S]), ("XAdES-B-LT", [S, T, S, A])):
        start(at_once=True); second(); err, sigs = sign(level, 0)
        chk("L. freshness 0, %s, the time of the time-stamp has no fraction of a second: signed without a wait" % level,
            err is None and len(sigs) == 1 and sv.asked == asked and max(sv.times) < sv.stamps[0] + 1, "%s %s %s %s" % (err, sv.asked, sv.stamps, sv.times))
    #  Годинники служб можуть розходитися, як для CAdES (частина R набору crosscheck-sign): відповідь, видану раніше за позначку не більш
    #  як на 2 с, з 0 бібліотека запитує заново через секунду, щонайбільше двічі; старішу - ні
    for behind in (1, 2):
        n = "L. freshness 0, %%s, the clock of the responder is %d s behind" % behind
        for level, rest in (("XAdES-B-T", []), ("XAdES-B-LT", [A])):
            start(age=behind, at_once=True); second(); err, sigs = sign(level, 0)
            if chk(n % level + ": signed, the response is asked again a second later", err is None and len(sigs) == 1 and sv.asked == [S, T, S] + [S] * behind + rest, "%s %s" % (err, sv.asked)) and rest:
                chk(n % level + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
        start(age=behind, at_once=True); second(); err, sigs = two_passes("XAdES-B-LT", 0)
        chk(n % "XAdES-B-LT in two passes" + ": signed, the response is asked again a second later", err is None and len(sigs) == 1 and sv.asked == [S, T, S] + [S] * behind + [A], "%s %s" % (err, sv.asked))
    for level in ("XAdES-B-T", "XAdES-B-LT"):
        start(age=3, at_once=True); second(); err, sigs = sign(level, 0)
        chk("L. freshness 0, %s, the clock of the responder is 3 s behind: CERT_STATUS_UNKNOWN, no signature, the response is not asked again" % level,
            err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S], "%s %s" % (err, sv.asked))
        start(age={S: [1, 1, 2, 3]}, at_once=True); second(); err, sigs = sign(level, 0)
        chk("L. freshness 0, %s, the responses stay a second older than the time-stamp: CERT_STATUS_UNKNOWN after two repeated requests" % level,
            err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S, S, S], "%s %s" % (err, sv.asked))

    #  Те саме - про службу позначок часу, статус якої визначає перевірка підпису перед доповненням
    for behind in (1, 2, 3):
        n = "L. freshness 0, %%s, only the response about the TSA is %d s behind" % behind
        for level, do in (("XAdES-B-LT", sign), ("XAdES-B-LT in two passes", lambda _, freshness: two_passes("XAdES-B-LT", freshness))):
            start(age={A: behind}, at_once=True); second(); err, sigs = do(level, 0)
            if behind == 3:
                chk(n % level + ": CERT_STATUS_UNKNOWN, no signature, it is not asked again", err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S, A], "%s %s" % (err, sv.asked))
            elif chk(n % level + ": signed, it is asked again a second later", err is None and len(sigs) == 1 and sv.asked == [S, T, S, A] + [A] * behind, "%s %s" % (err, sv.asked)):
                chk(n % level + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
    #  Кілька документів, усі запити в одній секунді: статус служби отримується після кожної позначки
    start(at_once=True); second(); err, sigs = sign("XAdES-B-LT", 0, 3)
    chk("L. freshness 0, XAdES-B-LT of 3 documents, the time-stamps are given at once: the status of the signer and of the TSA is asked after every time-stamp",
        err is None and len(sigs) == 3 and sv.asked == [S] + [T, S, A] * 3, "%s %s" % (err, sv.asked))

    #  Помилка на другому документі: у відповіді немає жодного підпису, як для форматів CAdES, - з параметром і без нього
    for level in ("XAdES-B-T", "XAdES-B-LT"):
        for freshness in (None, 0):
            start(down=("tsp",)); err, sigs = sign(level, freshness, 2)
            chk("L. %s, %s of 2 documents, the TSA answers the first request only: TSP_NOT_RESPONDING, no signature in the response" % ("no freshness" if freshness is None else "freshness 0", level),
                err == "4209 TSP_NOT_RESPONDING" and not sigs and sv.asked.count(T) == 2, "%s, signatures %d %s" % (err, len(sigs), sv.asked))

    #  Відповідач з власним сертифікатом без id-pkix-ocsp-nocheck, якого немає в довірчому списку: статус цього сертифіката дає СВС, і
    #  досить СВС, чинного на час позначки (виданого до неї теж), хоч би яким було значення; СВС, nextUpdate якого минув, не чинний
    for freshness in (0, 120):
        n = "L. freshness %d, XAdES-B-LT, the CRL about the certificate of the responder is issued 300 s before" % freshness
        start(cert=sv.checked, age={C: 300}); err, sigs = sign("XAdES-B-LT", freshness)
        if chk(n + " and is in force: signed", err is None and len(sigs) == 1, err):
            chk(n + " and is in force: VERIFY with revocationFreshness %d" % freshness, validated(sigs[0], freshness) == PASSED, validated(sigs[0], freshness))
        start(cert=sv.checked, age={C: 300}, crl_lasts=-60); err, sigs = sign("XAdES-B-LT", freshness)
        chk(n + ", its nextUpdate has passed: no signature", err is not None and not sigs, "%s, signatures %d" % (err, len(sigs)))
    #  Такий підпис VERIFY приймає і тоді, коли nextUpdate цього СВС уже минув: на час позначки він був чинний
    start(cert=sv.checked, age={C: 300}, crl_lasts=4); err, sigs = sign("XAdES-B-LT", 0); time.sleep(5)
    chk("L. freshness 0, XAdES-B-LT, the CRL about the certificate of the responder was in force at the time-stamp, its nextUpdate has passed: VERIFY with revocationFreshness 0",
        err is None and len(sigs) == 1 and validated(sigs[0], 0) == PASSED, validated(sigs[0], 0) if sigs else err)
    start(cert=sv.checked, age={C: 300}); err, sigs = sign("XAdES-B-T", 0)
    chk("L. freshness 0, XAdES-B-T, the CRL about the certificate of the responder is issued 300 s before and is in force: signed", err is None and len(sigs) == 1, err)
    start(cert=sv.checked, age={C: 300}, crl_lasts=-60); err, sigs = sign("XAdES-B-T", 0)
    chk("L. freshness 0, XAdES-B-T, nextUpdate of the CRL about the certificate of the responder has passed: CRL_EXPIRED, no signature", err == "4180 CRL_EXPIRED" and not sigs, "%s, signatures %d" % (err, len(sigs)))

    #  Свіжість перевіряється і за даними, яких немає в ланцюжку підписувача: відповідь про службу позначок часу
    start(age={A: 300}); err, sigs = sign("XAdES-B-LT", 0)
    chk("L. freshness 0, XAdES-B-LT, only the response about the TSA is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
    start(age={A: 300}); err, sigs = sign("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT, only the response about the TSA is issued 300 s before: CERT_STATUS_UNKNOWN, no signature, it is asked again once",
        err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, A, A], "%s %s" % (err, sv.asked))

    #  Сертифікат скасовано між перевіркою до підпису і перевіркою після позначки
    for level in ("XAdES-B-T", "XAdES-B-LT"):
        start(revoked=1); err, sigs = sign(level, 0)
        chk("L. freshness 0, %s, the certificate is revoked after the check before the signature: CERT_STATUS_REVOKED, no signature" % level, err == ERR_REVOKED and not sigs and after_stamp(S), "%s %s" % (err, sv.asked))
    start(revoked=1); err, sigs = sign("XAdES-B-LT")
    chk("L. no freshness, the certificate is revoked after the check before the signature: signed, the status is asked once", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked))

    #  Кілька документів одним запитом: дані кожного підпису свіжі на час його позначки
    start(); err, sigs = sign("XAdES-B-LT", 0, 2)
    if chk("L. freshness 0, XAdES-B-LT of 2 documents: signed", err is None and len(sigs) == 2, err):
        for i, xml in enumerate(sigs):
            got = held(xml)
            chk("L. freshness 0, XAdES-B-LT of 2 documents, signature %d: the status data is issued not before its time-stamp" % i,
                {x for x, _ in got} == {"R-Signer", "R-TSA"} and all(t >= sv.stamps[i] for _, t in got), "%s %s" % (sv.stamps[i], got))
            chk("L. freshness 0, XAdES-B-LT of 2 documents, signature %d: VERIFY with revocationFreshness 0" % i, validated(xml, 0) == PASSED, validated(xml, 0))

    #  XAdES-B-B: позначки часу підпису немає, параметр нічого не робить - статус перед підписом визначається, як без нього
    start(); sign("XAdES-B-B"); sv.reset()
    for freshness in (0, 120):
        err, sigs = sign("XAdES-B-B", freshness)
        chk("L. freshness %d, XAdES-B-B: no signature time-stamp, the response of the cache is used as without the parameter" % freshness, err is None and len(sigs) == 1 and sv.asked == [], "%s %s" % (err, sv.asked))
    start(age=300); err, sigs = sign("XAdES-B-B", 0)
    chk("L. freshness 0, XAdES-B-B, the first call, the response is issued 300 s before: signed as without the parameter, one request", err is None and len(sigs) == 1 and sv.asked == [S], "%s %s" % (err, sv.asked))

    #  Параметр не того виду або не з його меж (SIGN, другий прохід, AUGMENT_XADES); разом з ignoreCertStatus
    start(); err, sigs = sign("XAdES-B-B"); plain = sigs[0]
    for bad in fresh.BAD_FRESHNESS:
        start(); err, sigs = sign("XAdES-B-LT", options={"revocationFreshness": bad})
        chk("L. revocationFreshness %s: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))
        start(); err, sigs = two_passes("XAdES-B-LT", revocationFreshness=bad)
        chk("L. revocationFreshness %s in two passes: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))
        start(); err, xml = augment(plain, revocationFreshness=bad)
        chk("L. AUGMENT_XADES, revocationFreshness %s: INVALID_PARAMETER, no request" % json.dumps(bad), err == ERR_PARAMETER and not xml and sv.asked == [], "%s %s" % (err, sv.asked))
    start(); err, xml = augment(plain, revocationFreshness=86400)
    chk("L. AUGMENT_XADES, revocationFreshness 86400: augmented", err is None and len(xml) > len(plain), err)
    start(); err, sigs = two_passes("XAdES-B-LT", 86400)
    chk("L. revocationFreshness 86400 in two passes: signed", err is None and len(sigs) == 1, err)
    start(); err, sigs = sign("XAdES-B-T", 0, options={"ignoreCertStatus": True})
    chk("L. revocationFreshness with ignoreCertStatus: INVALID_PARAMETER", err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))

    #  Два проходи (BUILD_XADES_2PASS): параметр - в options другого проходу, діє як у SIGN
    start(); err, sigs = two_passes("XAdES-B-LT")
    chk("L. no freshness, XAdES-B-LT in two passes: the requests", err is None and sv.asked == [S, T, A], "%s %s" % (err, sv.asked))
    for level in ("XAdES-B-B", "XAdES-B-T", "XAdES-B-LT"):
        n = "L. freshness 0, %s in two passes" % level
        start(); err, sigs = two_passes(level, 0)
        if chk(n + ": signed", err is None and len(sigs) == 1, err):
            if level != "XAdES-B-B": chk(n + ": the status of the signer is asked after the time-stamp, with a fraction of a second in its time - when the next second begins", after_stamp(S) and late(S), "%s %s" % (sv.asked, sv.times))
            if level == "XAdES-B-LT": chk(n + ": VERIFY with revocationFreshness 0", validated(sigs[0], 0) == PASSED, validated(sigs[0], 0))
        start(age=300); err, sigs = two_passes(level, 0)
        if level == "XAdES-B-B": chk(n + ", the data is issued 300 s before: no signature time-stamp, signed as without the parameter", err is None and len(sigs) == 1 and sv.asked == [S], "%s %s" % (err, sv.asked))
        else: chk(n + ", the data is issued 300 s before: CERT_STATUS_UNKNOWN, no signature", err == ERR_UNKNOWN and not sigs, "%s, signatures %d" % (err, len(sigs)))
    for level, asked in (("XAdES-B-T", [S, T, S]), ("XAdES-B-LT", [S, T, S, A])):
        start(age={S: [300, 0]}); err, sigs = two_passes(level, 120)
        chk("L. freshness 120, %s in two passes, the response of the cache is issued 300 s before: asked again once, signed" % level, err is None and len(sigs) == 1 and sv.asked == asked, "%s %s" % (err, sv.asked))
    start(age=300, lasts=3600); err, sigs = two_passes("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT in two passes, the responses are issued 300 s before and have nextUpdate: CERT_STATUS_UNKNOWN, no signature, the response is asked again once", err == ERR_UNKNOWN and not sigs and sv.asked == [S, T, S], "%s %s" % (err, sv.asked))
    start(age={S: [300, 0]}, lasts=3600); err, sigs = two_passes("XAdES-B-LT", 120)
    chk("L. freshness 120, XAdES-B-LT in two passes, the response of the cache is issued 300 s before and has nextUpdate: asked again once, signed", err is None and len(sigs) == 1 and sv.asked == [S, T, S, A], "%s %s" % (err, sv.asked))
    start(); err, sigs = two_passes("XAdES-B-T", 0, ignoreCertStatus=True)
    chk("L. revocationFreshness with ignoreCertStatus in two passes: INVALID_PARAMETER", err == ERR_PARAMETER and not sigs and sv.asked == [], "%s %s" % (err, sv.asked))

    #  AUGMENT_XADES сам додає позначку часу підпису: параметр рахується від її часу
    start(at_once=True); second(); err, sigs = sign("XAdES-B-B"); sv.reset(at_once=True)
    err, xml = augment(sigs[0], revocationFreshness=0)
    chk("L. AUGMENT_XADES adds the time-stamp given at once, freshness 0: the status of the signer is asked after the time-stamp", err is None and after_stamp(S), "%s %s" % (err, sv.asked))
    start(); err, sigs = sign("XAdES-B-B"); sv.reset()
    err, xml = augment(sigs[0], revocationFreshness=0)
    if chk("L. AUGMENT_XADES adds the time-stamp, freshness 0: the status of the signer is asked after the time-stamp", err is None and after_stamp(S), "%s %s" % (err, sv.asked)):
        got = held(xml)
        chk("L. AUGMENT_XADES adds the time-stamp, freshness 0: the status data is issued not before the time-stamp", {x for x, _ in got} == {"R-Signer", "R-TSA"} and all(t >= sv.stamps[0] for _, t in got), "%s %s" % (sv.stamps, got))
        chk("L. AUGMENT_XADES adds the time-stamp, freshness 0: VERIFY with revocationFreshness 0", validated(xml, 0) == PASSED, validated(xml, 0))
    #  Без параметра AUGMENT_XADES бере дані кешів як є (відповідь без nextUpdate кеш тримає ocsp.cacheTime секунд, з nextUpdate і СВС - до
    #  nextUpdate); з параметром 120 старішу відповідь кешу запитує заново
    start(age=300); err, sigs = sign("XAdES-B-T"); sv.reset(300)
    err, xml = augment(sigs[0])
    chk("L. AUGMENT_XADES without the parameter, the response of the cache about the signer is issued 300 s before: it is not asked again", err is None and S not in sv.asked, "%s %s" % (err, sv.asked))
    sv.reset(300); err, xml = augment(sigs[0], revocationFreshness=120)
    chk("L. AUGMENT_XADES, freshness 120, the response of the cache about the signer is issued 300 s before: it is asked again", err is None and sv.asked.count(S) == 1, "%s %s" % (err, sv.asked))
    #  Дані про підписувача з nextUpdate, видані 3 години тому: без параметра придатні до nextUpdate - заново не запитуються; з числом
    #  7200 - отримуються заново
    for by_crl, what, asked in ((False, "the response of the cache about the signer has nextUpdate and is", S), (True, "the CRL of the cache is", C)):
        state = {"age": {S: 10800, C: 10800}, "lasts": 3600}
        start(by_crl, **state); err, sigs = sign("XAdES-B-T"); sv.reset(**state)
        err, xml = augment(sigs[0])
        chk("L. AUGMENT_XADES without the parameter, %s issued 3 hours before: it is not asked again, only the status of the TSA is asked for" % what, err is None and len(xml) > len(sigs[0]) and sv.asked == [A], "%s %s" % (err, sv.asked))
        sv.reset(**state); err, xml = augment(sigs[0], revocationFreshness=7200)
        chk("L. AUGMENT_XADES, freshness 7200, %s issued 3 hours before: asked again once" % what, err is None and sv.asked.count(asked) == 1, "%s %s" % (err, sv.asked))
    c.call("CLOSE"); c.call("DEINIT"); offline.call("DEINIT")
    sv.server.shutdown()

def main():
    ap = argparse.ArgumentParser()
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("--lib", required=True)
    ap.add_argument("--dss", default=os.path.join(here, "dss", "build", "install", "dss-check", "bin", "dss-check"))
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--keep")
    ap.add_argument("--parts", default="ABCDEFGHIJKL")
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    c = Ctx(args.lib, args.openssl, args.verbose)
    with tempfile.TemporaryDirectory() as tmp:
        wd = args.keep or tmp
        os.makedirs(wd, exist_ok=True)
        dss = Dss(args.dss, os.path.join(wd, "pki"), args.port)
        try:
            c.path = args.lib
            k = Check(c, dss, wd, args.port)
            k.library("")
            rows = part_a(k) if set("AC") & set(args.parts) else []
            for x, run in (("B", part_b), ("C", lambda y: part_c(y, rows)), ("D", part_d), ("E", part_e), ("F", part_f), ("G", part_g), ("H", part_h), ("I", part_i), ("J", part_j), ("K", part_k), ("L", part_l)):
                if x in args.parts: run(k)
        finally:
            dss.close()
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
