#!/usr/bin/env python3
"""
Наскрізна перевірка нових алгоритмів: інкапсуляція ключів у захищених даних (CMS EnvelopedData,
KEMRecipientInfo за RFC 9629) і ключі на токені через PKCS #11.

  E. Захищені дані для одержувача з ключем ML-KEM (RFC 9936) і ДСТУ 8961 «Скеля», ключі у файловому сховищі:
     зашифрування для сертифіката, розшифрування, відмова для зміненого шифротексту і для чужого ключа;
     для ML-KEM - звірка з OpenSSL в обидва боки і приклад з RFC 9936 (додаток C).
  T. Ключі на токені (потрібні --pkcs11 і --pin): підпис EdDSA, ML-DSA, ДСТУ 9212 «Вершина» - створення
     ключа, запит на сертифікат, підпис RAW, CMS і CAdES-BES, перевірка бібліотекою і OpenSSL; ключі ML-KEM
     і ДСТУ 8961 - розшифрування захищених даних ключем токена. Кожен створений ключ наприкінці видаляється.

    python3 crosscheck-pq.py --lib <libuapki> [--openssl <openssl>] [--pkcs11 <назва модуля> --pin <ПІН>] [--verbose]

Модуль PKCS #11 задається так, як у параметрах провайдера cm-pkcs11 (назва бібліотеки без префікса lib
і розширення; її каталог має бути в шляху пошуку бібліотек). Без --pkcs11 частина T пропускається.
Якщо токен не приймає ПІН, перевірка зупиняється одразу: повторних спроб немає.
"""
import argparse, base64, datetime, hashlib, os, sys, tempfile
from crosscheck import Ctx, b64, rd, children, spki_of_csr, DATA, D

KEM_KEYS = [
    ("ML-KEM-512", "2.16.840.1.101.3.4.4.1", True), ("ML-KEM-768", "2.16.840.1.101.3.4.4.2", True), ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", True),
    ("DSTU 8961 mode 1", "1.2.804.2.1.1.1.1.3.10.1", False), ("DSTU 8961 mode 2", "1.2.804.2.1.1.1.1.3.10.2", False),
    ("DSTU 8961 mode 3", "1.2.804.2.1.1.1.1.3.10.3", False),
]
#  Назва, ідентифікатор ключа (він же алгоритм підпису), чи знає алгоритм OpenSSL
SIGN_KEYS = [
    ("Ed25519", "1.3.101.112", True), ("Ed448", "1.3.101.113", True),
    ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", True), ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", True), ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", True),
    ("DSTU 9212 mode 1", "1.2.804.2.1.1.1.1.3.9.1", False), ("DSTU 9212 mode 2", "1.2.804.2.1.1.1.1.3.9.2", False),
    ("DSTU 9212 mode 3", "1.2.804.2.1.1.1.1.3.9.3", False), ("DSTU 9212 mode 4", "1.2.804.2.1.1.1.1.3.9.4", False),
]
OID_ORI_KEM = "1.2.840.113549.1.9.16.13.3"
OID_HKDF_SHA256, OID_HKDF_SHA512 = "1.2.840.113549.1.9.16.3.28", "1.2.840.113549.1.9.16.3.30"
OID_KDF2, OID_DSTU7564_256 = "1.3.133.16.840.9.44.1.1", "1.2.804.2.1.1.1.1.2.2.1"
OID_AES128_WRAP, OID_AES256_WRAP, OID_DSTU7624_WRAP = "2.16.840.1.101.3.4.1.5", "2.16.840.1.101.3.4.1.45", "1.2.804.2.1.1.1.1.1.3.11"
OID_AES128_CBC, OID_DSTU7624_CFB = "2.16.840.1.101.3.4.1.2", "1.2.804.2.1.1.1.1.1.3.3.2"

#  RFC 9936, додаток C: особистий ключ одержувача (ML-KEM-512, початкове значення 00..3F), повідомлення
#  AuthEnvelopedData з KEMRecipientInfo для нього, ключ шифрування даних і відкритий текст
RFC9936_KEY = "MFQCAQAwCwYJYIZIAWUDBAQBBEKAQAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
RFC9936_CMS = (
    "MIID4gYLKoZIhvcNAQkQARegggPRMIIDzQIBADGCA3ikggN0BgsqhkiG9w0BCRANAzCCA2MCAQCAFFmXiMN67UAO5AXRsqM2arF9gkpRMAsGCWCGSAFlAwQEAQSCAwA+"
    "pA/GygkOLIr3bicnqzjgZS2VFZhv4YaCf+hOWW5CG4X9RZzHiZc3LJ3jHRkbOcHVo+tt21aq3t52XMOQ/bvC+IyxdWgdQgG4HM38sk/vE68vWhq8+NivOE8CoBCm6Rnx"
    "mHpemxwOLT8H9YqfpTnOhswUmRChaSwMpM4Ozk7u0uZpnLl2MyRS3koutcph97CBMww0eY73EqJOWcM86h8fnm1PvzdDo4RnQwARM29i2HB5K4Zr780dGzZb7RlSZz06"
    "Wwwgs4a079HPY/03a9R8zEasTdjsZrBHxMlaz/HP0CikGbAC/aG2F8umHS6Rz+j/+8uP/U1fatixWMIZ423FFAXcDAsjSXmsZY5yvd8bZ3O5ayrj5NB76GBIBAwBZ0Nv"
    "qDnnUpsAzJq1Wi8l22PMn1V1lOaRwR5VPUo+vHYPXxnl/hRIOLTH0VkdqbXUZ0lP2crFLMVQQGA5nb23IpjrmkwBewB4b9x9nXqletu4thw03h4oiyq3KBcdzhQ80WlT"
    "+YTBrtVZ5WuqDOZY0yzOQvRAdQTNelea0O+bdxNeqjm2+To6LlmXgH8GNhyD9OZ/jj+c9oMWARUU9dhaGBzq1xTNSUDk66wB1mUo2jL4nOoEKOjrytz4qhiMn2LoWxlX"
    "ZVt/4rjXlzt6cia2bZO/eyMvPc9lPIS07PGpkg2xlJrXULVGpVUqIOVJCXGbjAwHBW/LfldK0qMuyVAB3ehEgb530DntW/dCYuzzmB8bANM2apwuBhxH4kGgYcYklWDS"
    "uERqSAw4woupidn2itxLuvKiC0fkkjEoxyNC1Zf9olneC4PCBW1rd+eZsxkySqULHWWcKlYCm3RTxfO6UkPZ+nSdkXxA2dEB5FO8ixDkKnwIkyPAJveD4QC5+m5wFEJN"
    "pvo3kryVfughnQFrdz8o/tzJYqSFq6/+wCMoGXHimqaJg57P0mGekih80jDbJqJQfMUA6xx6UpO1/pF64pvxrTUBJPijEWNSFLQR259n07hb1xUBhTfqRbQfQbTGYFEw"
    "DQYLKoZIhvcNAQkQAxwCARAwCwYJYIZIAWUDBAEFBBjAUOQ5L5wU3QrCIgID8xfXAflPndknePUwOgYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBBjARBAxcpXRouBvwO42n"
    "GGwCARCADZTIaJqZ0sOOGS+muggEEFzxeGxXx0ArVPyTwwpKRTM=")
RFC9936_CEK = "C5153005588269A0A59F3C01943FDD56"
RFC9936_TEXT = b"Hello, world!"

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
def der_name(cn): return der(0x30, der(0x31, der(0x30, der_oid("2.5.4.3") + der(0x0c, cn.encode()))))
def der_spki(oid, pubkey): return der(0x30, der(0x30, der_oid(oid)) + der(0x03, b"\0" + pubkey))
def pubkey_of_spki(spki): return children(spki)[1][0][1:]
def pem(label, data):
    s = b64(data)
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(s[i:i + 64] for i in range(0, len(s), 64)), label)

class Ca:
    """Тестовий ЦСК: ключ ECDSA P-256 в OpenSSL. Сертифікат суб'єкта складається тут і підписується OpenSSL -
    так сертифікат дістає і ключ, якого OpenSSL не знає (ДСТУ 8961, ДСТУ 9212)."""
    def __init__(self, c, wd):
        self.c, self.wd, self.serial = c, wd, 1000
        self.key, self.pem, self.der = (os.path.join(wd, "pq-ca." + x) for x in ("key", "pem", "der"))
        steps = [
            ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", self.key],
            ["req", "-x509", "-key", self.key, "-subj", "/CN=crosscheck pq CA", "-days", "5", "-sha256",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", self.pem],
            ["x509", "-in", self.pem, "-outform", "DER", "-out", self.der],
        ]
        for st in steps:
            rc, out = c.ossl(*st)
            if rc != 0: raise RuntimeError("OpenSSL: " + out)
        tbs = children(children(rd(self.der))[0][1])
        self.name = tbs[5][1]
        self.keyid = hashlib.sha1(pubkey_of_spki(tbs[6][1])).digest()
        c.call("ADD_CERT", certificates=[b64(rd(self.der))])
    def issue(self, spki, cn, usage_bits, keyid=None):
        """Сертифікат для ключа spki; usage_bits - перший байт keyUsage (0x80 digitalSignature, 0x40
        nonRepudiation, 0x20 keyEncipherment); keyid - ідентифікатор ключа, без нього - SHA-1 відкритого ключа.
        Повертає (DER, шлях до PEM, certId)."""
        self.serial += 1
        now = datetime.datetime.now(datetime.timezone.utc)
        t = lambda d: der(0x17, (now + datetime.timedelta(days=d)).strftime("%y%m%d%H%M%SZ").encode())
        unused = (usage_bits & -usage_bits).bit_length() - 1
        ext = lambda oid, critical, value: der(0x30, der_oid(oid) + (der(0x01, b"\xff") if critical else b"") + der(0x04, value))
        exts = der(0x30,
            ext("2.5.29.15", True, der(0x03, bytes([unused, usage_bits]))) +
            ext("2.5.29.14", False, der(0x04, keyid or hashlib.sha1(pubkey_of_spki(spki)).digest())) +
            ext("2.5.29.35", False, der(0x30, der(0x80, self.keyid))))
        sigalg = der(0x30, der_oid("1.2.840.10045.4.3.2"))
        tbs = der(0x30, der(0xa0, der_int(2)) + der_int(self.serial) + sigalg + self.name + der(0x30, t(-1) + t(5)) +
                  der_name(cn) + spki + der(0xa3, exts))
        f = os.path.join(self.wd, "pq-%d." % self.serial)
        open(f + "tbs", "wb").write(tbs)
        rc, out = self.c.ossl("dgst", "-sha256", "-sign", self.key, "-out", f + "sig", f + "tbs")
        if rc != 0: raise RuntimeError("OpenSSL: " + out)
        cert = der(0x30, tbs + sigalg + der(0x03, b"\0" + rd(f + "sig")))
        open(f + "pem", "w").write(pem("CERTIFICATE", cert))
        e, s, r = self.c.call("ADD_CERT", certificates=[b64(cert)])
        if e != 0 or r["added"][0]["errorCode"] != 0: raise RuntimeError("ADD_CERT: %d %s %s" % (e, s, r))
        return cert, f + "pem", r["added"][0]["certId"]

def kem_parts(env):
    """KEMRecipientInfo першого одержувача EnvelopedData: поля як (вміст, цілий елемент)."""
    ed = children(children(children(env)[1][1])[0][1])
    ri = children(ed[1][1])[0][1]
    ori = children(ri)
    return ed, ori, children(ori[1][1])

def flip(data, part):
    """Те саме повідомлення зі зміненим байтом усередині елемента part."""
    i = data.find(part); bad = bytearray(data); bad[i + len(part) - 3] ^= 1
    return bytes(bad)

def decrypts_to(c, env, expected):
    e, s, r = c.call("DECRYPT", bytes=b64(env))
    return "ok" if (e == 0 and base64.b64decode(r.get("content", {}).get("bytes", "")) == expected) else "%d %s" % (e, s)

def envelope_checks(c, wd, name, mech, spki, cert_id, cert_pem, ossl_knows, export_key):
    """Захищені дані для ключа, обраного у відкритому сховищі. export_key - особистий ключ PKCS #8 для OpenSSL
    (ключ файлового сховища) або None (ключ токена)."""
    p = lambda f: os.path.join(wd, "env-" + f)
    e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": cert_id}])
    if not c.chk("%s: encrypt for the certificate" % name, e == 0, "%d %s" % (e, s)): return
    env = base64.b64decode(r["bytes"])
    ed, ori, kemri = kem_parts(env)
    is_mlkem = mech.startswith("2.16.840.1.101.3.4.4.")
    kdf = der(0x30, der_oid(OID_HKDF_SHA256)) if is_mlkem else der(0x30, der_oid(OID_KDF2) + der(0x30, der_oid(OID_DSTU7564_256)))
    wrap = der(0x30, der_oid(OID_AES128_WRAP if name == "ML-KEM-512" else OID_AES256_WRAP)) if is_mlkem else der(0x30, der_oid(OID_DSTU7624_WRAP) + b"\x05\x00")
    c.chk("%s: EnvelopedData of the version 3 with KEMRecipientInfo" % name,
          ed[0][1] == der_int(3) and ori[0][1] == der_oid(OID_ORI_KEM) and len(kemri) == 8 and kemri[0][1] == der_int(0)
          and kemri[2][1] == der(0x30, der_oid(mech)) and kemri[4][1] == kdf and kemri[5][1] == der_int(16 if name == "ML-KEM-512" else 32)
          and kemri[6][1] == wrap, [x[1][:24].hex() for x in kemri])
    content_algo = children(children(ed[2][1])[1][1])[0][1]
    c.chk("%s: the content is encrypted with %s" % (name, "AES-256-CBC" if is_mlkem else "DSTU 7624"),
          content_algo == der_oid("2.16.840.1.101.3.4.1.42" if is_mlkem else OID_DSTU7624_CFB), content_algo.hex())
    c.chk("%s: decrypt" % name, decrypts_to(c, env, DATA) == "ok", decrypts_to(c, env, DATA))
    c.chk("%s: a changed KEM ciphertext is refused" % name, decrypts_to(c, flip(env, kemri[3][1]), DATA) != "ok")
    c.chk("%s: a changed encrypted key is refused" % name, decrypts_to(c, flip(env, kemri[7][1]), DATA) != "ok")
    #  EnvelopedData не захищає цілісність даних: змінений шифротекст даних дає інший текст або помилку
    c.chk("%s: a changed content does not give the message" % name, decrypts_to(c, flip(env, children(ed[2][1])[2][1]), DATA) != "ok")
    if is_mlkem:
        e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": cert_id, "kdfAlgo": OID_HKDF_SHA512, "keyWrapAlgo": OID_AES256_WRAP}])
        c.chk("%s: HKDF with SHA-512 and AES-256 wrap" % name, e == 0 and decrypts_to(c, base64.b64decode(r["bytes"]), DATA) == "ok", "%d %s" % (e, s))
    e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": cert_id, "keyWrapAlgo": "1.2.804.2.1.1.1.1.1.1.5"}])
    c.chk("%s: GOST 28147 wrap is refused" % name, e != 0)
    if not ossl_knows: return
    if c.version < (3, 6):
        c.skip("%s: CMS of OpenSSL and of the library both ways" % name, "OpenSSL before 3.6 has no KEM recipients in CMS"); return
    open(p("data.txt"), "wb").write(DATA)
    rc, out = c.ossl("cms", "-encrypt", "-binary", "-aes-256-cbc", "-in", p("data.txt"), "-outform", "DER", "-out", p("o.p7m"), "-recip", cert_pem)
    if rc == 0:
        c.chk("%s: CMS made by OpenSSL decrypts" % name, decrypts_to(c, rd(p("o.p7m")), DATA) == "ok", decrypts_to(c, rd(p("o.p7m")), DATA))
    else:
        c.skip("%s: CMS made by OpenSSL decrypts" % name, "OpenSSL: " + out.splitlines()[-1][:120])
    if export_key is None: return
    open(p("u.p7m"), "wb").write(env); open(p("key.der"), "wb").write(export_key)
    rc, out = c.ossl("pkey", "-inform", "DER", "-in", p("key.der"), "-out", p("key.pem"))
    if rc == 0:
        rc, out = c.ossl("cms", "-decrypt", "-inform", "DER", "-in", p("u.p7m"), "-inkey", p("key.pem"), "-recip", cert_pem, "-out", p("u.txt"))
        c.chk("%s: OpenSSL decrypts the CMS of the library" % name, rc == 0 and rd(p("u.txt")) == DATA, out)
    else:
        c.skip("%s: OpenSSL decrypts the CMS of the library" % name, "OpenSSL: " + out.splitlines()[-1][:120])

def part_e(c, wd, ca):
    print("=== E. enveloped data for a KEM recipient, file keys")
    store = os.path.join(wd, "kem.p12")
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=store, password="testpassword", mode="CREATE")
    if not c.chk("create a storage", e == 0, "%d %s" % (e, s)): return
    made = []
    for name, mech, ossl_knows in KEM_KEYS:
        e, s, r = c.call("CREATE_KEY", mechanismId=mech, label=name)
        if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): continue
        e, s, sel = c.call("SELECT_KEY", id=r["id"])
        ki = next(x for x in c.call("KEYS", returnPublicKey=True)[2]["keys"] if x["id"] == r["id"])
        c.chk("%s: the key is listed, it has no signature algorithms" % name, e == 0 and ki["mechanismId"] == mech and sel.get("signAlgo", []) == [])
        e, s, _ = c.call("GET_CSR")
        c.chk("%s: a certificate request is refused" % name, e != 0)
        spki = der_spki(mech, base64.b64decode(ki["publicKey"]))
        cert, cert_pem, cert_id = ca.issue(spki, "crosscheck " + name, 0x20)
        e, s, x = c.call("EXPORT_KEY")
        if not c.chk("%s: export" % name, e == 0, "%d %s" % (e, s)): continue
        envelope_checks(c, wd, name, mech, spki, cert_id, cert_pem, ossl_knows, base64.b64decode(x["bytes"]))
        made.append((name, r["id"], cert_id))
    #  Чужий ключ: повідомлення для першого ключа не розшифровується іншим
    if len(made) >= 2:
        e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": made[0][2]}])
        c.call("SELECT_KEY", id=made[1][1])
        c.chk("a message for another key is refused", e == 0 and decrypts_to(c, base64.b64decode(r["bytes"]), DATA) != "ok")
        e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": m[2]} for m in made])
        ok = e == 0
        for name, kid, _ in made:
            c.call("SELECT_KEY", id=kid)
            ok = ok and decrypts_to(c, base64.b64decode(r["bytes"]), DATA) == "ok"
        c.chk("a message for all the keys decrypts with each of them", ok)
    c.call("CLOSE")
    #  Ключі, перечитані з файла
    e, s, _ = c.call("OPEN", provider="PKCS12", storage=store, password="testpassword")
    if c.chk("the storage opens again", e == 0, "%d %s" % (e, s)) and made:
        e, s, r = c.call("ENCRYPT", content={"bytes": D}, recipientInfos=[{"certId": made[-1][2]}])
        c.call("SELECT_KEY", id=made[-1][1])
        c.chk("%s: decrypt with the key read from the file" % made[-1][0], e == 0 and decrypts_to(c, base64.b64decode(r["bytes"]), DATA) == "ok")
        c.call("CLOSE")
    rfc9936(c, wd)

def rfc9936(c, wd):
    """Приклад RFC 9936 (додаток C): KEMRecipientInfo звідти в EnvelopedData з тими самими даними, зашифрованими
    AES-128-CBC ключем шифрування даних з прикладу (у прикладі - AES-GCM в AuthEnvelopedData, якого бібліотека не має)."""
    p = lambda f: os.path.join(wd, "rfc-" + f)
    recips = children(children(children(base64.b64decode(RFC9936_CMS))[1][1])[0][1])[1][1]
    iv = bytes(range(16)); open(p("text"), "wb").write(RFC9936_TEXT)
    rc, out = c.ossl("enc", "-aes-128-cbc", "-K", RFC9936_CEK, "-iv", iv.hex(), "-in", p("text"), "-out", p("ct"))
    if rc != 0:
        c.skip("RFC 9936, appendix C", "OpenSSL: " + out.splitlines()[-1][:120]); return
    eci = der(0x30, der_oid("1.2.840.113549.1.7.1") + der(0x30, der_oid(OID_AES128_CBC) + der(0x04, iv)) + der(0x80, rd(p("ct"))))
    env = der(0x30, der_oid("1.2.840.113549.1.7.3") + der(0xa0, der(0x30, der_int(3) + recips + eci)))
    c.call("OPEN", provider="PKCS12", storage=p("bob.p12"), password="testpassword", mode="CREATE")
    e, s, r = c.call("IMPORT_KEY", bytes=RFC9936_KEY, label="Bob")
    if c.chk("RFC 9936, appendix C: the private key is imported", e == 0, "%d %s" % (e, s)):
        c.chk("RFC 9936, appendix C: the key identifier is that of the example", r["id"].upper() == "599788C37AED400EE405D1B2A3366AB17D824A51", r["id"])
        c.call("SELECT_KEY", id=r["id"])
        c.chk("RFC 9936, appendix C: the content-encryption key of the example is obtained", decrypts_to(c, env, RFC9936_TEXT) == "ok", decrypts_to(c, env, RFC9936_TEXT))
    c.call("CLOSE")

def token_sign_key(c, wd, ca, name, mech, ossl_knows, key_id):
    p = lambda f: os.path.join(wd, "tok-" + f)
    ki = next((x for x in c.call("KEYS", returnPublicKey=True)[2].get("keys", []) if x["id"] == key_id), None)
    e, s, sel = c.call("SELECT_KEY", id=key_id)
    if not c.chk("%s: the key is listed and selected, it signs with its own identifier" % name,
                 ki is not None and e == 0 and ki["mechanismId"] == mech and sel.get("signAlgo", []) == [mech], "%d %s %s" % (e, s, sel.get("signAlgo"))): return
    e, s, r = c.call("GET_CSR")
    if not c.chk("%s: certificate request" % name, e == 0, "%d %s" % (e, s)): return
    csr = base64.b64decode(r["bytes"]); spki = spki_of_csr(csr)
    c.chk("%s: the request has the public key of the token" % name, spki == der_spki(mech, base64.b64decode(ki["publicKey"])))
    e, s, v = c.call("VERIFY_CSR", bytes=r["bytes"])
    c.chk("%s: the request verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s" % (e, s))
    open(p("pub.pem"), "w").write(pem("PUBLIC KEY", spki)); open(p("data.bin"), "wb").write(DATA)
    if ossl_knows:
        open(p("req.der"), "wb").write(csr)
        rc, out = c.ossl("req", "-inform", "DER", "-in", p("req.der"), "-verify", "-noout")
        c.chk("%s: OpenSSL verifies the request" % name, rc == 0, out)
    #  RAW
    e, s, r = c.call("SIGN", signParams={"signatureFormat": "RAW", "signAlgo": mech}, dataTbs=[{"id": "d", "bytes": D}])
    if c.chk("%s: sign RAW" % name, e == 0, "%d %s" % (e, s)):
        sig = r["signatures"][0]["bytes"]
        e, s, v = c.call("VERIFY", signature={"bytes": sig, "content": D}, signParams={"signAlgo": mech}, signerPubkey={"spki": b64(spki)})
        c.chk("%s: RAW verifies" % name, e == 0 and v.get("statusSignature") == "VALID", "%d %s %s" % (e, s, v.get("statusSignature")))
        e, s, v = c.call("VERIFY", signature={"bytes": sig, "content": b64(DATA + b"x")}, signParams={"signAlgo": mech}, signerPubkey={"spki": b64(spki)})
        c.chk("%s: RAW for another message is rejected" % name, not (e == 0 and v.get("statusSignature") == "VALID"))
        if ossl_knows:
            open(p("raw.sig"), "wb").write(base64.b64decode(sig))
            rc, out = c.ossl("pkeyutl", "-verify", "-pubin", "-inkey", p("pub.pem"), "-rawin", "-in", p("data.bin"), "-sigfile", p("raw.sig"))
            c.chk("%s: OpenSSL verifies RAW" % name, rc == 0, out)
            open(p("other.bin"), "wb").write(DATA + b"x")
            rc, out = c.ossl("pkeyutl", "-verify", "-pubin", "-inkey", p("pub.pem"), "-rawin", "-in", p("other.bin"), "-sigfile", p("raw.sig"))
            c.chk("%s: OpenSSL rejects RAW for another message" % name, rc != 0)
    #  CMS, CAdES-BES з сертифікатом
    cert, cert_pem, cert_id = ca.issue(spki, "crosscheck token " + name, 0xC0)
    c.call("SELECT_KEY", id=key_id)
    for fmt in ("CMS", "CAdES-BES"):
        e, s, r = c.call("SIGN", signParams={"signatureFormat": fmt, "signAlgo": mech, "detachedData": False, "includeCert": True, "includeTime": True},
                         options={"ignoreCertStatus": True}, dataTbs=[{"id": "d", "bytes": D}])
        if not c.chk("%s: sign %s" % (name, fmt), e == 0, "%d %s" % (e, s)): continue
        cms = base64.b64decode(r["signatures"][0]["bytes"])
        e, s, v = c.call("VERIFY", signature={"bytes": b64(cms)})
        st = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
        c.chk("%s: %s verifies" % (name, fmt), st == "TOTAL-VALID", st)
        bad = bytearray(cms); i = cms.find(DATA); bad[i] ^= 1
        e, s, v = c.call("VERIFY", signature={"bytes": b64(bytes(bad))})
        st = v["signatureInfos"][0]["status"] if e == 0 and v.get("signatureInfos") else "%d %s" % (e, s)
        c.chk("%s: %s with a changed content is rejected" % (name, fmt), i > 0 and st != "TOTAL-VALID", st)
        if ossl_knows:
            open(p("u.p7s"), "wb").write(cms)
            rc, out = c.ossl("cms", "-verify", "-inform", "DER", "-in", p("u.p7s"), "-CAfile", ca.pem, "-purpose", "any", "-out", os.devnull)
            c.chk("%s: OpenSSL verifies %s" % (name, fmt), rc == 0, out)

def token_kem_key(c, wd, ca, name, mech, ossl_knows, key_id):
    ki = next((x for x in c.call("KEYS", returnPublicKey=True)[2].get("keys", []) if x["id"] == key_id), None)
    e, s, sel = c.call("SELECT_KEY", id=key_id)
    if not c.chk("%s: the key is listed and selected, it has no signature algorithms" % name,
                 ki is not None and e == 0 and ki["mechanismId"] == mech and sel.get("signAlgo", []) == [], "%d %s" % (e, s)): return
    e, s, _ = c.call("GET_CSR")
    c.chk("%s: a certificate request is refused" % name, e != 0)
    spki = der_spki(mech, base64.b64decode(ki["publicKey"]))
    cert, cert_pem, cert_id = ca.issue(spki, "crosscheck token " + name, 0x20)
    envelope_checks(c, wd, name, mech, spki, cert_id, cert_pem, ossl_knows, None)

def part_t(c, wd, ca, pin):
    print("=== T. keys on a token")
    e, s, r = c.call("STORAGES", provider="PKCS11")
    storages = r.get("storages", [])
    if not c.chk("a token is present", e == 0 and len(storages) > 0, "%d %s" % (e, s)): return
    print("token: %s, firmware %s" % (storages[0].get("model"), storages[0].get("firmwareVersion")))
    e, s, _ = c.call("OPEN", provider="PKCS11", storage=storages[0]["id"], password=pin, mode="RW")
    if not c.chk("the token is opened with the PIN (no second attempt)", e == 0, "%d %s" % (e, s)): return
    before = sorted(x["id"] for x in c.call("KEYS")[2].get("keys", []))
    for check, keys in ((token_sign_key, SIGN_KEYS), (token_kem_key, KEM_KEYS)):
        for name, mech, ossl_knows in keys:
            e, s, r = c.call("CREATE_KEY", mechanismId=mech, label="uapki test " + name)
            if not c.chk("%s: create on the token" % name, e == 0, "%d %s" % (e, s)): continue
            try:
                check(c, wd, ca, name, mech, ossl_knows, r["id"])
            finally:
                e, s, _ = c.call("DELETE_KEY", id=r["id"])
                c.chk("%s: delete" % name, e == 0, "%d %s" % (e, s))
    after = sorted(x["id"] for x in c.call("KEYS")[2].get("keys", []))
    c.chk("the token has the keys it had before", after == before, "%d -> %d" % (len(before), len(after)))
    c.call("CLOSE")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--pkcs11")
    ap.add_argument("--pin")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    c = Ctx(args.lib, args.openssl, args.verbose)
    print("OpenSSL:", c.ossl("version")[1])
    providers = [{"lib": "cm-pkcs12"}]
    if args.pkcs11: providers.append({"lib": "cm-pkcs11", "config": {"modules": [{"name": args.pkcs11}]}})
    e, s, _ = c.call("INIT", cmProviders={"dir": "", "allowedProviders": providers}, offline=True)
    if e != 0:
        print("INIT:", e, s); return 2
    with tempfile.TemporaryDirectory() as wd:
        ca = Ca(c, wd)
        part_e(c, wd, ca)
        if args.pkcs11 and args.pin:
            part_t(c, wd, ca, args.pin)
        else:
            c.skip("T. keys on a token", "no --pkcs11 and --pin")
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

if __name__ == "__main__":
    sys.exit(main())
