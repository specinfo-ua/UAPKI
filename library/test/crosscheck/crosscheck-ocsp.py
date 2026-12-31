#!/usr/bin/env python3
"""
Статус сертифікатів за OCSP: відповіді складає OpenSSL, бібліотека перевіряє їх методами VERIFY_CERT, SIGN і VERIFY.

Головне тут - розширення, за якими статус не запитується. id-pkix-ocsp-nocheck за RFC 6960, 4.2.2.2.1, лише для
сертифіката OCSP-відповідача, noRevAvail за RFC 9608, 2 і 3, - лише для сертифіката без адрес OCSP і списків
скасованих. У будь-якому іншому сертифікаті вони недозволені і скасування не приховують.

    python3 crosscheck-ocsp.py --lib <libuapki> [--openssl <openssl>] [--verbose]

ЦСК, сертифікати (ECDSA) і відповідач на 127.0.0.1 тимчасові.
"""
import argparse, http.server, os, sys, tempfile, threading
from crosscheck import Ctx, b64, rd

DATA = b"UAPKI cross-check"
NOCHECK, NOCHECK_NOT_NULL, NO_REV_AVAIL = "1.3.6.1.5.5.7.48.1.5=ASN1:NULL", "1.3.6.1.5.5.7.48.1.5=ASN1:UTF8String:x", "2.5.29.56=ASN1:NULL"
SIGNER, RESPONDER = "keyUsage=critical,digitalSignature,nonRepudiation", "extendedKeyUsage=OCSPSigning"
CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
#  Сертифікат, видавець, відповідач за адресою в сертифікаті ("ca" - ключ самого ЦСК, None - адреси немає), чи скасований,
#  розширення
CERTS = [
    ("ca-nocheck", "ca", "ca", False, [CA, NOCHECK]),
    #  Відповідачі
    ("ocsp", "ca", "ca", False, [SIGNER, RESPONDER]),
    ("ocsp-nocheck", "ca", "ca", False, [SIGNER, RESPONDER, NOCHECK]),
    ("ocsp-not-null", "ca", "ca", False, [SIGNER, RESPONDER, NOCHECK_NOT_NULL]),
    ("ocsp-revoked", "ca", "ca", True, [SIGNER, RESPONDER]),
    ("ocsp-no-eku", "ca", "ca", False, [SIGNER, NOCHECK]),
    #  Підписувачі
    ("good", "ca", "ocsp-nocheck", False, [SIGNER]),
    ("revoked", "ca", "ocsp-nocheck", True, [SIGNER]),
    ("nocheck", "ca", "ocsp-nocheck", False, [SIGNER, NOCHECK]),
    ("nocheck-revoked", "ca", "ocsp-nocheck", True, [SIGNER, NOCHECK]),
    ("responder-as-signer", "ca", "ocsp-nocheck", False, [SIGNER, RESPONDER, NOCHECK]),
    ("responder-as-signer-revoked", "ca", "ocsp-nocheck", True, [SIGNER, RESPONDER, NOCHECK]),
    ("no-rev-avail", "ca", None, False, [SIGNER, NO_REV_AVAIL]),
    ("no-rev-avail-with-ocsp", "ca", "ocsp-nocheck", False, [SIGNER, NO_REV_AVAIL]),
    ("no-rev-avail-with-ocsp-revoked", "ca", "ocsp-nocheck", True, [SIGNER, NO_REV_AVAIL]),
    ("under-ca-nocheck", "ca-nocheck", "ca-nocheck", False, [SIGNER]),
    ("by-ocsp", "ca", "ocsp", False, [SIGNER]),
    ("by-ocsp-not-null", "ca", "ocsp-not-null", False, [SIGNER]),
    ("by-ocsp-revoked", "ca", "ocsp-revoked", False, [SIGNER]),
    ("by-ocsp-no-eku", "ca", "ocsp-no-eku", False, [SIGNER]),
]

class Pki:
    def __init__(self, c, wd):
        self.c, self.wd, self.asked = c, wd, []
        pki = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                #  /<видавець>/<відповідач>/<чий статус>
                issuer, responder, name = self.path[1:].split("/")
                pki.asked.append(name)
                body = pki.answer(self.rfile.read(int(self.headers["Content-Length"])), issuer, responder)
                self.send_response(200); self.send_header("Content-Type", "application/ocsp-response"); self.send_header("Content-Length", str(len(body))); self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args): pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.make("ca", None, None, False, [CA])
        for x in CERTS: self.make(*x)
    def path(self, name): return os.path.join(self.wd, name)
    def run(self, *args):
        rc, out = self.c.ossl(*args)
        if rc: raise RuntimeError("openssl %s: %s" % (args[0], out[-500:]))
    def make(self, name, issuer, responder, revoked, extensions):
        p, serial = self.path, "%04X" % (0x1000 + len(os.listdir(self.wd)))
        text = "\n".join(extensions + ["subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid"])
        if responder: text += "\nauthorityInfoAccess=OCSP;URI:http://127.0.0.1:%d/%s/%s/%s" % (self.server.server_address[1], issuer, responder, name)
        with open(p(name + ".ext"), "w") as f: f.write(text + "\n")
        self.run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", p(name + ".key"))
        self.run("req", "-new", "-key", p(name + ".key"), "-subj", "/C=UA/O=UAPKI Test/CN=" + name, "-out", p(name + ".csr"))
        signer = ["-CA", p(issuer + ".pem"), "-CAkey", p(issuer + ".key")] if issuer else ["-signkey", p(name + ".key")]
        self.run("x509", "-req", "-in", p(name + ".csr"), "-days", "30", "-set_serial", "0x" + serial, "-extfile", p(name + ".ext"), "-out", p(name + ".pem"), *signer)
        self.run("x509", "-in", p(name + ".pem"), "-outform", "DER", "-out", p(name + ".cer"))
        self.run("pkcs12", "-export", "-inkey", p(name + ".key"), "-in", p(name + ".pem"), "-out", p(name + ".p12"), "-passout", "pass:testpassword")
        with open(p((issuer or name) + ".idx"), "a") as f:
            f.write("%s\t491231235959Z\t%s\t%s\tunknown\t/CN=%s\n" % ("R" if revoked else "V", "260101000000Z,keyCompromise" if revoked else "", serial, name))
    def answer(self, request, issuer, responder):
        p, n = self.path, len(self.asked)
        with open(p("%d.req" % n), "wb") as f: f.write(request)
        self.run("ocsp", "-index", p(issuer + ".idx"), "-CA", p(issuer + ".pem"), "-rsigner", p(responder + ".pem"), "-rkey", p(responder + ".key"),
                 "-rmd", "sha256", "-ndays", "1", "-reqin", p("%d.req" % n), "-respout", p("%d.resp" % n))
        return rd(p("%d.resp" % n))

def main():
    a = argparse.ArgumentParser(description="Statuses of certificates by OCSP")
    a.add_argument("--lib", required=True); a.add_argument("--openssl", default="openssl"); a.add_argument("--verbose", action="store_true")
    a = a.parse_args()
    c = Ctx(a.lib, a.openssl, a.verbose)
    with tempfile.TemporaryDirectory() as wd:
        k = Pki(c, wd)
        cert = lambda name: b64(rd(k.path(name + ".cer")))
        def asked(what, *names):
            c.chk("%s: the statuses asked for" % what, sorted(set(k.asked)) == sorted(names), k.asked); k.asked.clear()
        def init():
            c.call("DEINIT")
            e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, certCache={"path": "", "trustedCerts": [cert("ca")]}, crlCache={"path": ""})
            if e: raise RuntimeError("INIT: %d %s" % (e, s))
            for x in CERTS: c.call("ADD_CERT", certificates=[cert(x[0])])
            k.asked.clear()
        def sign(name, ignore=False):
            c.call("OPEN", provider="PKCS12", storage=k.path(name + ".p12"), password="testpassword", mode="RO")
            c.call("SELECT_KEY", id=c.call("KEYS")[2]["keys"][0]["id"])
            e, s, r = c.call("SIGN", signParams={"signatureFormat": "CAdES-BES", "includeCert": True, "detachedData": False}, options={"ignoreCertStatus": ignore}, dataTbs=[{"id": "0", "bytes": b64(DATA)}])
            c.call("CLOSE")
            return s, r["signatures"][0]["bytes"] if e == 0 else None
        def sign_by_openssl(name):
            with open(k.path("data"), "wb") as f: f.write(DATA)
            k.run("cms", "-sign", "-binary", "-nodetach", "-md", "sha256", "-in", k.path("data"), "-signer", k.path(name + ".pem"), "-inkey", k.path(name + ".key"), "-outform", "DER", "-out", k.path(name + ".p7s"))
            return b64(rd(k.path(name + ".p7s")))

        #  VERIFY_CERT: очікуваний стан, чий статус запитано
        init()
        for name, status, names in (
            ("good", "GOOD", ["good"]), ("revoked", "REVOKED", ["revoked"]), ("nocheck", "GOOD", ["nocheck"]), ("nocheck-revoked", "REVOKED", ["nocheck-revoked"]),
            ("ocsp", "GOOD", ["ocsp"]), ("ocsp-not-null", "GOOD", ["ocsp-not-null"]), ("ocsp-revoked", "REVOKED", ["ocsp-revoked"]), ("ocsp-no-eku", "GOOD", ["ocsp-no-eku"]),
            ("ca-nocheck", "GOOD", ["ca-nocheck"]), ("by-ocsp", "GOOD", ["by-ocsp"]),
            ("no-rev-avail-with-ocsp", "GOOD", ["no-rev-avail-with-ocsp"]), ("no-rev-avail-with-ocsp-revoked", "REVOKED", ["no-rev-avail-with-ocsp-revoked"]),
        ):
            e, s, r = c.call("VERIFY_CERT", bytes=cert(name), validationType="OCSP")
            v = r.get("validateByOCSP", {})
            c.chk("VERIFY_CERT %s: %s" % (name, status), e == 0 and v.get("status") == status and "ocspNoCheck" not in v and "revocationNotChecked" not in v, "%d %s %s" % (e, s, v))
            asked("VERIFY_CERT " + name, *names)
        for name, reason in (("ocsp-nocheck", "ocspNoCheck"), ("no-rev-avail", "noRevocationAvailable")):
            v = c.call("VERIFY_CERT", bytes=cert(name), validationType="OCSP")[2].get("validateByOCSP", {})
            c.chk("VERIFY_CERT %s: not checked, %s" % (name, reason), v.get("status") == "UNDEFINED" and v.get("revocationNotChecked") == reason and v.get("ocspNoCheck", False) == (reason == "ocspNoCheck"), v)
            asked("VERIFY_CERT " + name)
        e, s, _ = c.call("VERIFY_CERT", bytes=cert("by-ocsp-no-eku"), validationType="OCSP")
        c.chk("VERIFY_CERT: a response of a certificate without OCSPSigning is refused", e != 0, s)
        for name, ok in (("good", True), ("ocsp-nocheck", True), ("nocheck", False), ("ocsp-no-eku", False), ("ca-nocheck", False), ("under-ca-nocheck", False)):
            e, s, _ = c.call("VERIFY_CERT", bytes=cert(name), validationType="OCSP", checkTrustedRoot=True)
            c.chk("VERIFY_CERT %s, checkTrustedRoot: %s" % (name, "accepted" if ok else "the extension is forbidden"), s == ("" if ok else "INVALID_KEY_USAGE"), "%d %s" % (e, s))

        #  SIGN: помилка (None - підпис є), чий статус запитано; VERIFY такого підпису, зробленого попри помилку.
        #  Сертифікатом з id-kp-OCSPSigning (RFC 5280, 4.2.1.12) бібліотека не підписує і з ignoreCertStatus: такий підпис
        #  для VERIFY тим самим ключем робить OpenSSL
        for name, error, status, names in (
            ("good", None, "TOTAL-VALID", ["good"]), ("revoked", "CERT_STATUS_REVOKED", "TOTAL-FAILED", ["revoked"]),
            ("nocheck", "INVALID_KEY_USAGE", "INDETERMINATE", ["nocheck"]), ("nocheck-revoked", "CERT_STATUS_REVOKED", "TOTAL-FAILED", ["nocheck-revoked"]),
            ("responder-as-signer", "INVALID_KEY_USAGE", "INDETERMINATE", ["responder-as-signer"]),
            ("responder-as-signer-revoked", "CERT_STATUS_REVOKED", "TOTAL-FAILED", ["responder-as-signer-revoked"]),
            ("no-rev-avail", None, "TOTAL-VALID", []), ("no-rev-avail-with-ocsp", "INVALID_KEY_USAGE", "INDETERMINATE", ["no-rev-avail-with-ocsp"]),
            ("no-rev-avail-with-ocsp-revoked", "CERT_STATUS_REVOKED", "TOTAL-FAILED", ["no-rev-avail-with-ocsp-revoked"]), ("under-ca-nocheck", "INVALID_KEY_USAGE", "INDETERMINATE", ["ca-nocheck", "under-ca-nocheck"]),
            ("by-ocsp", None, "TOTAL-VALID", ["by-ocsp", "ocsp"]), ("by-ocsp-not-null", None, "TOTAL-VALID", ["by-ocsp-not-null", "ocsp-not-null"]),
            ("by-ocsp-revoked", "OCSP_RESPONSE_VERIFY_FAILED", "INDETERMINATE", ["by-ocsp-revoked", "ocsp-revoked"]),
        ):
            init()
            s, _ = sign(name)
            c.chk("SIGN %s: %s" % (name, error or "signed"), s == (error or ""), s or "signed")
            asked("SIGN " + name, *names)
            s, signature = sign(name, True)
            if name.startswith("responder-as-signer"):
                c.chk("SIGN %s with ignoreCertStatus: INVALID_KEY_USAGE" % name, s == "INVALID_KEY_USAGE", s or "signed")
                signature = sign_by_openssl(name)
            elif not c.chk("SIGN %s with ignoreCertStatus" % name, signature, s): continue
            init()
            e, s, r = c.call("VERIFY", signature={"bytes": signature}, options={"validationType": "FULL"})
            i = r.get("signatureInfos", [{}])[0]
            c.chk("VERIFY %s: %s" % (name, status), i.get("status") == status, "%d %s %s %s" % (e, s, i.get("status"), i.get("warnings")))
            asked("VERIFY " + name, *names)
        c.call("DEINIT")
        k.server.shutdown()
    print("passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    sys.exit(1 if c.failed else 0)

if __name__ == "__main__": main()
