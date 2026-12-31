#!/usr/bin/env python3
"""
ECDSA: перший алгоритм підпису в переліку signAlgo ключа - з геш-функцією за розміром кривої.

RFC 5753, розділ 8: «it is RECOMMENDED that the P-192, P-224, and P-256 curves be used with SHA-256; the P-384 curve
be used with SHA-384; and the P-521 curve be used with SHA-512». Перший алгоритм переліку бібліотека бере, коли
signAlgo не задано; решта переліку і явно заданий signAlgo не залежать від кривої.

    python3 crosscheck-ecdsa-default.py --lib <libuapki> [--openssl <шлях до openssl>]
"""
import argparse, base64, os, sys, tempfile
from crosscheck import Ctx, OIDS, children

ECDSA = "1.2.840.10045.4.3."        #  ecdsa-with-SHA256 (.2), SHA384 (.3), SHA512 (.4)
SHA3 = "2.16.840.1.101.3.4.3."      #  id-ecdsa-with-sha3-256 (.10), 384 (.11), 512 (.12)
LIST = [ECDSA + "2", ECDSA + "3", ECDSA + "4", SHA3 + "10", SHA3 + "11", SHA3 + "12"]
CURVES = (("P-256", OIDS["p256"], ECDSA + "2"), ("P-384", OIDS["p384"], ECDSA + "3"), ("P-521", OIDS["p521"], ECDSA + "4"))

def oid_text(body):
    out, v = [body[0] // 40, body[0] % 40], 0
    for b in body[1:]:
        v = (v << 7) | (b & 0x7f)
        if not b & 0x80: out.append(v); v = 0
    return ".".join(str(x) for x in out)

def csr_algorithm(c, **params):
    e, s, r = c.call("GET_CSR", **params)
    if e != 0: return "%d %s" % (e, s)
    return oid_text(children(children(base64.b64decode(r["bytes"]))[1][1])[0][0])

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    c = Ctx(args.lib, args.openssl, args.verbose)
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True)
    if e != 0:
        print("INIT:", e, s); return 2
    with tempfile.TemporaryDirectory() as wd:
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "keys.p12"), password="testpassword", mode="CREATE")
        if not c.chk("create a storage", e == 0, "%d %s" % (e, s)): return 1
        for name, curve, first in CURVES:
            e, s, r = c.call("CREATE_KEY", mechanismId=OIDS["ec"], parameterId=curve, label=name)
            if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): continue
            algs = c.call("SELECT_KEY", id=r["id"])[2].get("signAlgo", [])
            c.chk("%s: the first signature algorithm is %s" % (name, first), algs[:1] == [first], algs[:1])
            c.chk("%s: the rest of the list is as before" % name, algs[1:] == [x for x in LIST if x != first], algs)
            listed = next((k.get("signAlgo", []) for k in c.call("KEYS")[2].get("keys", []) if k["id"] == r["id"]), None)
            c.chk("%s: KEYS gives the same list" % name, listed == algs, listed)
            alg = csr_algorithm(c)
            c.chk("%s: a request without signAlgo is signed by %s" % (name, first), alg == first, alg)
            alg = csr_algorithm(c, signAlgo=LIST[0])
            c.chk("%s: a request with signAlgo is signed by it" % name, alg == LIST[0], alg)
        c.call("CLOSE")
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
