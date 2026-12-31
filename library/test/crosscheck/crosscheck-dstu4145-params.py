#!/usr/bin/env python3
#  Особистий ключ ДСТУ 4145 з параметрами кривої, заданими явно (ECBinary), а не ідентифікатором.
#
#  ДСТУ 4145-2002, розділ 12, крок 1: перед підписанням загальні параметри перевіряються за 8.1 - 8.3, якщо спосіб
#  їх зберігання не гарантує правильності. Бібліотека під час відкриття такого ключа перевіряє порядок n
#  (8.2, умови 4 і 5: непарний, n >= max(2^160, 4 * ([sqrt(2^m)] + 1))) і базову точку (8.3: належить кривій,
#  n * P = O); простоту n і незвідність многочлена не перевіряє. Ключ із зіпсованими параметрами не імпортується:
#  INVALID_ELLIPTIC_CURVE.
#
#  Крива для перевірки - NIST B-571 (NIST SP 800-186, лютий 2023, 3.3.2.5): її немає в додатку Г ДСТУ 4145, тому
#  явні параметри проходять саме цю перевірку, а не порівняння з таблицею. Базова точка стискається за 6.9.
#  Правильні явні параметри цієї кривої перевіряє dstu4145-params-test.c.
#
#  Явні параметри, що точно збігаються з кривою NIST над двійковим полем, яку бібліотека знає за ідентифікатором
#  (B-233, B-283, B-409, B-571, K-233, K-283, K-409, K-571), - це та сама крива: ключ імпортується, сховище
#  відкривається, запит на сертифікат зберігає явні параметри, підпис CAdES із сертифікатом з явними параметрами
#  проходить VERIFY.
#
#    python3 crosscheck-dstu4145-params.py --lib <libuapki>
import argparse, base64, hashlib, os, sys, tempfile
from crosscheck import Ctx, b64, children, spki_of_csr
import pkikit as pk

DSTU4145 = "1.2.804.2.1.1.1.1.3.1.1"            #  ДСТУ 4145 з ГОСТ 34.311, поліноміальний базис, LE
NIST_B571 = "1.3.132.0.39"

#  NIST SP 800-186, 3.3.2.5, Curve B-571: f(z) = z^571 + z^10 + z^5 + z^2 + 1, a = 1, h = 2
M, K, J, L, A = 571, 2, 5, 10, 1
B = int("02f40e7e2221f295de297117b7f3d62f5c6a97ffcb8ceff1cd6ba8ce4a9a18ad84ffabbd8efa59332be7ad6756a66e294afd185a"
        "78ff12aa520e4de739baca0c7ffeff7f2955727a", 16)
N = int("03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe661ce18ff55987308059b186823851e"
        "c7dd9ca1161de93d5174d66e8382e9bb2fe84e47", 16)
GX = int("0303001d34b856296c16c0d40d3cd7750a93d1d2955fa80aa5f40fc8db7b2abdbde53950f4c0d293cdd711a35b67fb1499ae6003"
         "8614f1394abfa3b4c850d927e1e7769c8eec2d19", 16)
GY = int("037bf27342da639b6dccfffeb73d69d78c6c27a6009cbbca1980f8533921e8a684423e43bab08a576291af8f461bb2a8b3531d2f"
         "0485c19b16e2f1516e23dd3c1a4827af1b8ac15b", 16)
F = (1 << M) | (1 << L) | (1 << J) | (1 << K) | 1

def mul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        b >>= 1; a <<= 1
        if a >> M: a ^= F
    return r

def inv(c):
    u, v, g1, g2 = c, F, 1, 0
    while u != 1:
        j = u.bit_length() - v.bit_length()
        if j < 0: u, v, g1, g2, j = v, u, g2, g1, -j
        u ^= v << j; g1 ^= g2 << j
    return g1

def trace(x):                                   #  ДСТУ 4145, 6.5
    t = x
    for _ in range(M - 1): t = mul(t, t) ^ x
    return t

def compress(x, y):                             #  ДСТУ 4145, 6.9
    return (x & ~1) | trace(mul(y, inv(x)))

def half_trace(x):                              #  ДСТУ 4145, 6.6
    t = x
    for _ in range((M - 1) // 2):
        t = mul(t, t); t = mul(t, t) ^ x
    return t

def order3():
    """Коефіцієнт b і точка порядку 3 кривої над тим самим полем: 2P = -P, коли x^2 + b / x^2 = x, тобто b = x^4 + x^3.
    Тоді y^2 + xy = x^2 (x^2 + a), і y = x * htr(x^2 + a), якщо tr(x^2 + a) = 0 (6.7)."""
    x = next(x for x in range(2, 64) if trace(mul(x, x) ^ A) == 0)
    x2 = mul(x, x)
    return mul(x2, x2) ^ mul(x2, x), x, mul(x, half_trace(x2 ^ A))

def der(tag, body):
    n = len(body)
    if n < 0x80: return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body

def der_oid(s):
    a = [int(x) for x in s.split(".")]; out = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        b = [v & 0x7f]; v >>= 7
        while v: b.insert(0, 0x80 | (v & 0x7f)); v >>= 7
        out += bytes(b)
    return der(0x06, out)

def der_int(v): return der(0x02, v.to_bytes(v.bit_length() // 8 + 1, "big"))
def le(v): return v.to_bytes(max((M + 7) // 8, (v.bit_length() + 7) // 8), "little")

def ecbinary(b=B, n=N, bp=None, a=A):
    """ECBinary: поле, a, b, n, стиснена базова точка; b і точка - у порядку LE, як велить ідентифікатор алгоритму."""
    if bp is None: bp = compress(GX, GY)
    field = der(0x30, der_int(M) + der(0x30, der_int(K) + der_int(J) + der_int(L)))
    return der(0x30, field + der_int(a) + der(0x04, le(b)) + der_int(n) + der(0x04, le(bp)))

def ecbinary_be():
    """Ті самі параметри B-571, але b і точка - у порядку BE: з ідентифікатором алгоритму LE це інша крива, а не запис таблиці"""
    field = der(0x30, der_int(M) + der(0x30, der_int(K) + der_int(J) + der_int(L)))
    return der(0x30, field + der_int(A) + der(0x04, le(B)[::-1]) + der_int(N) + der(0x04, le(compress(GX, GY))[::-1]))

def pkcs8(curve, d):
    return der(0x30, der_int(0) + der(0x30, der_oid(DSTU4145) + der(0x30, curve)) + der(0x04, le(d)))

def sign_and_verify(c, name):
    """Підпис імпортованим ключем і перевірка цього підпису за відкритим ключем із запиту на сертифікат."""
    e, s, r = c.call("GET_CSR")
    if not c.chk("%s: certificate request" % name, e == 0, "%d %s" % (e, s)): return
    spki = spki_of_csr(base64.b64decode(r["bytes"]))
    data = b64(b"UAPKI cross-check")
    e, s, r = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": DSTU4145}, dataTbs=[{"id": "d", "bytes": data}])
    if not c.chk("%s: sign" % name, e == 0, "%d %s" % (e, s)): return
    e, s, v = c.call("VERIFY", signature={"bytes": r["signatures"][0]["bytes"], "content": data}, signParams={"signAlgo": DSTU4145}, signerPubkey={"spki": b64(spki)})
    c.chk("%s: the signature verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))

def certificate(root, spki, key_id, cn):
    """Сертифікат підписувача з відкритим ключем spki та ідентифікатором ключа key_id від ЦСК root"""
    x = [pk.KU_SIGNER, pk.ext("2.5.29.14", pk.octets(key_id)), pk.ext("2.5.29.35", pk.seq(pk.der(0x80, root.ski)))]
    tbs = pk.seq(pk.der(0xa0, pk.integer(2)), pk.integer(0x571), pk.ECDSA["sha256"], root.subject, pk.seq(pk.utime(-400), pk.utime(400)), pk.dn(cn), spki, pk.der(0xa3, pk.seq(*x)))
    return pk.seq(tbs, pk.ECDSA["sha256"], pk.bits(root.key.sign_der(tbs)))

def explicit(c, wd, d):
    """Ключ з явними параметрами кривої B-571: від імпорту до перевірки підпису CAdES"""
    name, path, data = "B-571 by its explicit parameters", os.path.join(wd, "explicit.p12"), b64(b"UAPKI cross-check")
    c.call("OPEN", provider="PKCS12", storage=path, password="testpassword", mode="CREATE")
    e, s, r = c.call("IMPORT_KEY", bytes=b64(pkcs8(ecbinary(), d)), label=name)
    if not c.chk("%s: import" % name, e == 0, "%d %s" % (e, s)): return
    key_id = r["id"]; sign_and_verify(c, name)
    c.call("CLOSE")
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=path, password="testpassword")
    keys = c.call("KEYS")[2].get("keys", [])
    c.chk("%s: the storage opens, the key is of the curve B-571" % name, e == 0 and [(x["id"], x["parameterId"]) for x in keys] == [(key_id, NIST_B571)], "%d %s %s" % (e, s, keys))
    e, s, r = c.call("SELECT_KEY", id=key_id)
    if not c.chk("%s: the key is selected" % name, e == 0, "%d %s" % (e, s)): return
    spki = spki_of_csr(base64.b64decode(c.call("GET_CSR")[2]["bytes"]))
    c.chk("%s: the certificate request keeps the explicit parameters" % name, ecbinary() in spki)
    c.call("CLOSE"); c.call("DEINIT")
    root = pk.Cert("Root of explicit parameters", kind="ca"); cert = certificate(root, spki, bytes.fromhex(key_id), "B-571 explicit")
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": [{"lib": "cm-pkcs12"}]}, offline=True, certCache={"path": "", "trustedCerts": [b64(root.der)]}, crlCache={"path": ""})
    e, s, r = c.call("ADD_CERT", certificates=[b64(cert)])
    if not c.chk("%s: a certificate with the explicit parameters is added" % name, e == 0, "%d %s" % (e, s)): return
    c.call("OPEN", provider="PKCS12", storage=path, password="testpassword")
    e, s, r = c.call("SELECT_KEY", id=key_id)
    c.chk("%s: the key has its certificate" % name, e == 0 and r.get("certId"), "%d %s %s" % (e, s, r))
    e, s, v = c.call("VERIFY_CERT", bytes=b64(cert))
    c.chk("%s: VERIFY_CERT" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
    for fmt in ("CAdES-BES", "XAdES-B-B"):
        doc = b64(b"<a/>") if fmt[0] == "X" else data
        e, s, r = c.call("SIGN", signParams={"signatureFormat": fmt, "detachedData": False, "includeCert": True}, options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": doc}])
        if not c.chk("%s: SIGN %s" % (name, fmt), e == 0, "%d %s" % (e, s)): continue
        e, s, v = c.call("VERIFY", signature={"bytes": r["signatures"][0]["bytes"]})
        status = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
        c.chk("%s: VERIFY of that %s gives TOTAL-VALID" % (name, fmt), status == "TOTAL-VALID", status)
    c.call("CLOSE")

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
    d = int.from_bytes(hashlib.shake_256(b"UAPKI B-571").digest(70), "big")
    #  Координата x, для якої точки кривої немає: рівняння z^2 + z = x + a + b / x^2 не має розв'язку (6.7)
    no_point = next(x for x in (GX ^ (2 << i) for i in range(64)) if trace(x ^ A ^ mul(B, inv(mul(x, x)))) == 1)
    b3, x3, y3 = order3()
    changed = (
        ("the base point of order 2", ecbinary(bp=0)),
        ("a base point that is not on the curve", ecbinary(bp=no_point)),
        ("another coefficient b", ecbinary(b=B ^ 2)),
        ("the order n + 2", ecbinary(n=N + 2)),
        ("an even order", ecbinary(n=N + 1)),
        ("an order less than 2^160", ecbinary(n=(1 << 159) + 1)),
        ("an order less than 4 * (sqrt(2^m) + 1)", ecbinary(n=(1 << 200) + 1)),
        #  Тут n * P = O, і відмовляє лише перевірка самого n (8.2, умова 5); три набори вище відхиляє і 8.3
        ("the order 3 of a base point of the order 3", ecbinary(b=b3, n=3, bp=compress(x3, y3))),
        #  8.2, умови 1 і 2: A дорівнює 0 або 1, B - елемент поля; n ділить порядок кривої, менший за 2^(m + 1);
        #  8.3, умова 1: координата базової точки - елемент поля
        ("the coefficient A = 3", ecbinary(a=3)),
        ("a coefficient B longer than the field", ecbinary(b=B | (1 << (M + 5)))),
        ("the order 5 * n", ecbinary(n=5 * N)),
        ("a base point longer than the field", ecbinary(bp=compress(GX, GY) | (1 << (M + 5)))),
        #  Запис таблиці кривих NIST порівнюється в порядку октетів, який називає ідентифікатор алгоритму ключа
        ("the parameters of B-571 in the order BE with the identifier of the order LE", ecbinary_be()),
    )
    with tempfile.TemporaryDirectory() as wd:
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "keys.p12"), password="testpassword", mode="CREATE")
        if not c.chk("create a storage", e == 0, "%d %s" % (e, s)): return 1
        name = "B-571 by the identifier"
        e, s, _ = c.call("IMPORT_KEY", bytes=b64(pkcs8(der_oid(NIST_B571), d)), label=name)
        if c.chk("%s: import" % name, e == 0, "%d %s" % (e, s)): sign_and_verify(c, name)
        for name, curve in changed:
            e, s, _ = c.call("IMPORT_KEY", bytes=b64(pkcs8(curve, d)), label=name)
            c.chk("%s: the key is refused" % name, (e, s) == (1054, "INVALID_ELLIPTIC_CURVE"), "%d %s" % (e, s))
        e, s, _ = c.call("IMPORT_KEY", bytes=b64(pkcs8(der_oid(NIST_B571), d + 1)), label="after")
        c.chk("a key is imported after the refusals", e == 0, "%d %s" % (e, s))
        c.call("CLOSE")
        explicit(c, wd, d)
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
