#!/usr/bin/env python3
"""
Захищені дані в усіх видах: методи ENCRYPT і DECRYPT з даними в запиті ("bytes"), за адресою в пам'яті ("ptr", "size")
і з файла ("file"), з результатом у відповіді, у пам'яті користувача і у файлі (параметр "output"), для одержувачів з
ключами файлового сховища і токена.

  F. Ключі файлового сховища: ДСТУ 4145, ECDH, X25519, X448, RSA (OAEP і PKCS #1), ML-KEM, ДСТУ 8961 «Скеля».
  C. Дані: усі шифри, усі поєднання видів входу і виходу, довжини 0, 1, межі блоків і порцій, 50 МБ; заміна файла,
     той самий файл на вході й на виході; конверти BER (невизначені довжини, дані сегментами); відмови: немає файла,
     недоступний каталог, замалий буфер, обрізаний чи змінений конверт, чужий ключ - на диску нічого не лишається.
  M. Змінені конверти (--mutations): бібліотека читає чужі дані - вона не падає і не лишає файлів.
  T. Ті самі одержувачі з ключами токена (потрібні --pkcs11 і --pin). Кожен створений ключ видаляється.
  H. Дані ззовні: ключ відправника в конверті (технічні специфікації до RFC 5652, z1273-20, пункт 3) - який читає DECRYPT
     і який записує ENCRYPT, готові конверти тестового ЦСК (data/pki/encrypted), порожній ключ у конверті й у сертифікаті
     одержувача, параметри ДСТУ ГОСТ 28147 (пункт 4), особисті ключі ДСТУ 4145 зі зміненими параметрами кривої, межа
     довжини RANDOM_BYTES.

З OpenSSL звіряються обидва боки, якщо він знає алгоритми: конверти бібліотеки розшифровує OpenSSL, конверти OpenSSL
(DER і потоковий режим, -stream) - бібліотека. Для X25519 і X448 OpenSSL конвертів не складає: їх розбирає і складає
сам тест за RFC 8418, спільний секрет і AES обчислює OpenSSL.

    python3 crosscheck-encrypt.py --lib <libuapki> [--openssl <openssl>] [--pkcs11 <назва модуля> --pin <ПІН>]
                                  [--mutations <кількість>] [--verbose]

Якщо токен не приймає ПІН, перевірка зупиняється одразу: повторних спроб немає.
"""
import argparse, base64, ctypes, hashlib, hmac, importlib, json, os, random, stat, sys, tempfile
from crosscheck import Ctx, OIDS, b64, rd, children, spki_of_csr
pq = importlib.import_module("crosscheck-pq")
Ca, der, der_oid, der_int, der_spki = pq.Ca, pq.der, pq.der_oid, pq.der_int, pq.der_spki

DSTU7624_CFB, GOST28147_CFB = "1.2.804.2.1.1.1.1.1.3.3.2", "1.2.804.2.1.1.1.1.1.1.3"
AES128, AES192, AES256 = "2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.22", "2.16.840.1.101.3.4.1.42"
CIPHERS = [("DSTU 7624 CFB", DSTU7624_CFB, 32), ("GOST 28147 CFB", GOST28147_CFB, 32), ("AES-128-CBC", AES128, 16), ("AES-192-CBC", AES192, 24), ("AES-256-CBC", AES256, 32)]
KEY_AGREEMENT, KEY_ENCIPHERMENT = 0x08, 0x20
#  Універсальний захист ключа: AES KWP і режим KW ДСТУ 7624 (ключ даних не коротший за блок, доповнення - якщо треба)
AES128_KWP, AES256_KWP = "2.16.840.1.101.3.4.1.8", "2.16.840.1.101.3.4.1.48"
AES128_WRAP, AES256_WRAP = "2.16.840.1.101.3.4.1.5", "2.16.840.1.101.3.4.1.45"
#  Схеми узгодження ключів: X25519 і X448 (RFC 8418, 7) - назва, ідентифікатор, геш-функція, чи HKDF
XDH_SCHEMES = [("HKDF SHA-256", "1.2.840.113549.1.9.16.3.19", "sha256", True), ("HKDF SHA-384", "1.2.840.113549.1.9.16.3.20", "sha384", True),
    ("HKDF SHA-512", "1.2.840.113549.1.9.16.3.21", "sha512", True), ("X9.63 SHA-256", "1.3.132.1.11.1", "sha256", False),
    ("X9.63 SHA-384", "1.3.132.1.11.2", "sha384", False), ("X9.63 SHA-512", "1.3.132.1.11.3", "sha512", False)]
KDF_SHA1, KDF_SHA1_COFACTOR, KDF_SHA224, KDF_SHA256_COFACTOR = "1.3.133.16.840.63.0.2", "1.3.133.16.840.63.0.3", "1.3.132.1.11.0", "1.3.132.1.14.1"
KALYNA128_KW, KALYNA256_KW, KALYNA512_KW = "1.2.804.2.1.1.1.1.1.3.10.1", "1.2.804.2.1.1.1.1.1.3.10.2", "1.2.804.2.1.1.1.1.1.3.10.3"
#  Назва, механізм і параметр ключа, keyUsage, чи знає OpenSSL, параметри одержувача в ENCRYPT, чи захист ключа
#  національний (він лише для ключа даних 256 бітів)
KEYS = [
    ("DSTU 4145", OIDS["dstu4145"], "1.2.804.2.1.1.1.1.3.1.1.2.6", KEY_AGREEMENT, False,
     [("DSTU 7564 KDF", {}, True), ("GOST 34.311 KDF", {"kdfAlgo": "1.2.804.2.1.1.1.1.3.4"}, True),
      ("Kalyna-256 KW", {"keyWrapAlgo": KALYNA256_KW}, False), ("AES-256 KWP", {"keyWrapAlgo": AES256_KWP}, False)]),
    ("ECDH P-256", OIDS["ec"], OIDS["p256"], KEY_AGREEMENT, True, [("AES-256 wrap", {}, False), ("AES-128 wrap", {"keyWrapAlgo": "2.16.840.1.101.3.4.1.5"}, False),
      ("AES-128 KWP", {"keyWrapAlgo": AES128_KWP}, False), ("AES-256 KWP", {"keyWrapAlgo": AES256_KWP}, False), ("Kalyna-128 KW", {"keyWrapAlgo": KALYNA128_KW}, False)]),
    ("X25519", "1.3.101.110", None, KEY_AGREEMENT, False, [("HKDF", {}, False), ("AES-128 KWP", {"keyWrapAlgo": AES128_KWP}, False), ("Kalyna-256 KW", {"keyWrapAlgo": KALYNA256_KW}, False)]),
    ("X448", "1.3.101.111", None, KEY_AGREEMENT, False, [("HKDF", {}, False), ("X9.63", {"kdfAlgo": "1.3.132.1.11.3"}, False)]),
    ("RSA 2048", OIDS["rsa"], "2048", KEY_ENCIPHERMENT, True, [("OAEP", {}, False), ("PKCS #1", {"keyEncryptionAlgo": OIDS["rsa"]}, False)]),
    ("ML-KEM-512", "2.16.840.1.101.3.4.4.1", None, KEY_ENCIPHERMENT, True, [("HKDF", {}, False)]),
    ("ML-KEM-768", "2.16.840.1.101.3.4.4.2", None, KEY_ENCIPHERMENT, True,
     [("HKDF", {}, False), ("AES-256 KWP", {"keyWrapAlgo": AES256_KWP}, False), ("Kalyna-256 KW", {"keyWrapAlgo": KALYNA256_KW}, False)]),
    ("ML-KEM-1024", "2.16.840.1.101.3.4.4.3", None, KEY_ENCIPHERMENT, True, [("HKDF", {}, False)]),
    ("DSTU 8961 mode 1", "1.2.804.2.1.1.1.1.3.10.1", None, KEY_ENCIPHERMENT, False, [("KDF2", {}, True)]),
    ("DSTU 8961 mode 2", "1.2.804.2.1.1.1.1.3.10.2", None, KEY_ENCIPHERMENT, False, [("KDF2", {}, True)]),
    ("DSTU 8961 mode 3", "1.2.804.2.1.1.1.1.3.10.3", None, KEY_ENCIPHERMENT, False, [("KDF2", {}, True), ("Kalyna-256 KW", {"keyWrapAlgo": KALYNA256_KW}, False)]),
]
WAYS = ("bytes", "ptr", "file")
PORTION = 1024 * 1024
BIG = 50 * 1024 * 1024
ERR_FILE_OPEN, ERR_FILE_WRITE, ERR_BUFFER, ERR_PARAMETER = 4128, 4130, 4127, 4101
CANARY = 64

def pointer(memory): return "%0*X" % (2 * ctypes.sizeof(ctypes.c_void_p), ctypes.addressof(memory))

class Store:
    """Дані і результати: кожен вхід дається трьома способами, кожен вихід приймається трьома способами."""
    def __init__(self, c, wd):
        self.c, self.dir, self.count, self.kept = c, os.path.join(wd, "файли"), 0, []
        os.mkdir(self.dir)
    def path(self, name): return os.path.join(self.dir, name)
    def given(self, way, data):
        if way == "bytes": return {"bytes": b64(data)}
        if way == "ptr":
            memory = ctypes.create_string_buffer(data, max(len(data), 1))
            self.kept = self.kept[-3:] + [memory]
            return {"ptr": pointer(memory), "size": len(data)}
        self.count += 1
        name = self.path("вхід-%d.bin" % (self.count % 4))
        with open(name, "wb") as f: f.write(data)
        return {"file": name}
    def call(self, method, way, size, params):
        """Виклик з результатом заданим способом; size - розмір буфера. Повертає (помилка чи None, дані, результат)."""
        name = self.path("результат.bin"); memory = None
        if way == "ptr":
            memory = ctypes.create_string_buffer(b"\xA5" * (size + CANARY), size + CANARY)
            params["output"] = {"ptr": pointer(memory), "size": size}
        elif way == "file":
            params["output"] = {"file": name}
        e, s, r = self.c.call(method, **params)
        place = r.get("content", {}) if method == "DECRYPT" else r
        data = None
        if way == "ptr" and memory.raw[size:] != b"\xA5" * CANARY: return "written beyond the buffer", None, r
        if e == 0:
            if way == "bytes": data = base64.b64decode(place["bytes"]) if "size" not in place else None
            elif "bytes" in place: return "bytes in the answer together with output", None, r
            elif way == "ptr": data = memory.raw[:place["size"]]
            else:
                data = rd(name); os.remove(name)
                if len(data) != place["size"]: return "size %s of the file of %d bytes" % (place["size"], len(data)), None, r
        return (None if e == 0 else "%d %s" % (e, s)), data, r
    def files(self): return sorted(os.listdir(self.dir))

class Recipient:
    """Ключ відкритого сховища з сертифікатом."""
    def __init__(self, name, key_id, spki, cert_pem, cert_id, ossl_knows, variants, p8):
        self.name, self.key_id, self.spki, self.cert_pem, self.cert_id = name, key_id, spki, cert_pem, cert_id
        self.ossl_knows, self.variants, self.p8 = ossl_knows, variants, p8
    def info(self, variant=0): return dict(self.variants[variant][1], certId=self.cert_id)

def encrypt(st, content, recipients, way_in="bytes", way_out="bytes", algo=None, size=None, **params):
    given = dict(st.given(way_in, content), **{k: params.pop(k) for k in ("dataEncryptionKey", "encryptionAlgoParams") if k in params})
    if algo: given["encryptionAlgo"] = algo
    return st.call("ENCRYPT", way_out, len(content) + 8000 * len(recipients) if size is None else size, dict(params, content=given, recipientInfos=recipients))

def decrypt(st, env, way_in="bytes", way_out="bytes", size=None, **params):
    return st.call("DECRYPT", way_out, len(env) if size is None else size, dict(st.given(way_in, env), **params))

def text_of(n): return hashlib.shake_256(b"UAPKI %d" % n).digest(n)

def make_recipient(c, ca, name, mech, param, usage, ossl_knows, variants, exports):
    kw = {"mechanismId": mech, "label": "uapki test " + name}
    if param: kw["parameterId"] = param
    if usage == KEY_AGREEMENT: kw["flags"] = {"keyAgreement": True}
    e, s, r = c.call("CREATE_KEY", **kw)
    if not c.chk("%s: create" % name, e == 0, "%d %s" % (e, s)): return None
    key_id = r["id"]
    c.call("SELECT_KEY", id=key_id)
    if param is None:
        ki = next(x for x in c.call("KEYS", returnPublicKey=True)[2]["keys"] if x["id"] == key_id)
        spki = der_spki(mech, base64.b64decode(ki["publicKey"]))
    else:
        spki = spki_of_csr(base64.b64decode(c.call("GET_CSR")[2]["bytes"]))
    cert, cert_pem, cert_id = ca.issue(spki, "crosscheck encrypt " + name, usage, bytes.fromhex(key_id))
    p8 = base64.b64decode(c.call("EXPORT_KEY")[2]["bytes"]) if exports else None
    return Recipient(name, key_id, spki, cert_pem, cert_id, ossl_knows, variants, p8)

def flip(env, element, at=-3):
    i = env.find(element); bad = bytearray(env); bad[i + len(element) + at] ^= 1
    return bytes(bad)

def env_data(env): return children(children(children(env)[1][1])[0][1])
def eci_of(env): return children(next(x[1] for x in env_data(env) if x[1][0] == 0x30))
def encrypted_key(env):
    """Зашифрований ключ єдиного одержувача: останнє поле його RecipientInfo."""
    info = children(next(x[1] for x in env_data(env) if x[1][0] == 0x31))[0][1]
    if info[0] == 0xA4: info = children(info)[1][1]
    item = children(info)[-1][1]
    while item[0] == 0x30: item = children(item)[-1][1]
    return item

def openssl_decrypts(st, r, env, text):
    c, p = st.c, lambda x: os.path.join(os.path.dirname(st.dir), "enc-" + x)
    open(p("key.der"), "wb").write(r.p8); open(p("u.p7m"), "wb").write(env)
    rc, out = c.ossl("pkey", "-inform", "DER", "-in", p("key.der"), "-out", p("key.pem"))
    if rc == 0: rc, out = c.ossl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", p("u.p7m"), "-inkey", p("key.pem"), "-recip", r.cert_pem, "-out", p("u.txt"))
    return (rc == 0 and rd(p("u.txt")) == text), out

def openssl_checks(st, r):
    """Конверти OpenSSL: DER і потокові (невизначені довжини, дані сегментами), і конверти бібліотеки в OpenSSL."""
    c = st.c
    if not r.ossl_knows: return
    if r.name.startswith("ML-KEM") and c.version < (3, 6):
        c.skip("%s: CMS of OpenSSL and of the library both ways" % r.name, "OpenSSL before 3.6 has no KEM recipients in CMS"); return
    p = lambda x: os.path.join(os.path.dirname(st.dir), "enc-" + x)
    for n in (1, 16, 5000, PORTION + 5):
        text = text_of(n); open(p("text"), "wb").write(text)
        for i, opt in enumerate((["-aes-256-cbc"], ["-aes-128-cbc", "-stream"], ["-aes-192-cbc", "-indef"], ["-aes-256-cbc", "-stream", "-keyid"])):
            what = "%s: CMS of OpenSSL, %d bytes, %s" % (r.name, n, " ".join(opt))
            rc, out = c.ossl("cms", "-encrypt", "-binary", *opt, "-in", p("text"), "-outform", "DER", "-out", p("o.p7m"), "-recip", r.cert_pem)
            if rc != 0:
                c.skip(what, "OpenSSL: " + out.splitlines()[-1][:120]); continue
            env = rd(p("o.p7m"))
            if "-stream" in opt or "-indef" in opt: c.chk("%s: the indefinite length" % what, env[:2] == b"\x30\x80")
            err, data, _ = decrypt(st, env, WAYS[i % 3], WAYS[(i + 1) % 3])
            c.chk("%s decrypts" % what, data == text, err)
        if r.p8:
            for v, (vname, _, _) in enumerate(r.variants):
                if vname.startswith("Kalyna"): continue
                for cname, algo in (("AES-128-CBC", AES128), ("AES-256-CBC", AES256)):
                    err, env, _ = encrypt(st, text, [r.info(v)], "file", "file", algo)
                    ok, out = openssl_decrypts(st, r, env, text) if env else (False, err)
                    c.chk("%s, %s, %s: OpenSSL decrypts %d bytes" % (r.name, vname, cname, n), ok, out)

def check_recipient(st, r, big, small_set):
    """Кожен шифр для кожного виду захисту ключа; види входу і виходу чергуються, для одного шифру - усі поєднання."""
    c = st.c
    c.call("SELECT_KEY", id=r.key_id)
    turn = 0
    for v, (vname, _, national) in enumerate(r.variants):
        for cname, algo, key_len in CIPHERS:
            what = "%s, %s, %s" % (r.name, vname, cname)
            if national and key_len != 32:
                err, env, _ = encrypt(st, text_of(20), [r.info(v)], algo=algo)
                c.chk("%s: a key the national key wrap cannot hold is refused" % what, env is None and err == "11 INVALID_KEY_SIZE", err); continue
            if vname.startswith("Kalyna-256") and key_len < 32:
                err, env, _ = encrypt(st, text_of(20), [r.info(v)], algo=algo)
                c.chk("%s: a key shorter than the block is refused" % what, env is None and err == "27 INVALID_DATA_LEN", err); continue
            for n in ((33,) if small_set else (0, 1, 33, 1000)):
                text = text_of(n); turn += 1
                err, env, _ = encrypt(st, text, [r.info(v)], WAYS[turn % 3], WAYS[turn // 3 % 3], algo)
                if not c.chk("%s: encrypt %d bytes" % (what, n), env is not None, err): continue
                err, data, _ = decrypt(st, env, WAYS[(turn + 1) % 3], WAYS[(turn // 3 + 1) % 3])
                c.chk("%s: decrypt %d bytes" % (what, n), data == text, err)
    text = text_of(777)
    err, env, _ = encrypt(st, text, [r.info()])
    for way_in in WAYS:
        for way_out in WAYS:
            err, data, _ = decrypt(st, env, way_in, way_out)
            c.chk("%s: decrypt from %s to %s" % (r.name, way_in, way_out), data == text, err)
    #  Відмови: у буфер - без зайвого, на диску нічого
    before = st.files()
    for what, bad in (("a changed encrypted key", flip(env, encrypted_key(env))), ("a truncated envelope", env[:-1]), ("a truncated envelope", env[:len(env) // 2])):
        for way_out in WAYS:
            err, data, _ = decrypt(st, bad, "bytes", way_out)
            c.chk("%s: %s is refused, %s" % (r.name, what, way_out), data is None and err is not None and "beyond" not in err, err)
    c.chk("%s: nothing is left on the disk after the errors" % r.name, st.files() == before, st.files())
    err, env, _ = encrypt(st, big, [r.info()], "file", "file")
    if c.chk("%s: encrypt 50 MB, file to file" % r.name, env is not None, err):
        for way_in, way_out in (("file", "file"), ("ptr", "ptr")):
            err, data, _ = decrypt(st, env, way_in, way_out)
            c.chk("%s: decrypt 50 MB, %s to %s" % (r.name, way_in, way_out), data == big, err)
    openssl_checks(st, r)

def check_rsa_length(st, r):
    """Шифротекст RSA має довжину модуля (RFC 8017): один з 256 починається нулем, він не коротший за інші."""
    c = st.c
    c.call("SELECT_KEY", id=r.key_id)
    for vname, extra, _ in r.variants:
        wrong = 0
        for i in range(1000):
            err, env, _ = encrypt(st, b"x", [dict(extra, certId=r.cert_id)])
            key = encrypted_key(env)
            octets = children(der(0x30, key))[0][0]
            if len(octets) != 256: wrong += 1
            elif octets[0] == 0: wrong += decrypt(st, env)[1] != b"x"
        c.chk("%s, %s: 1000 envelopes, the encrypted key is of the length of the modulus" % (r.name, vname), wrong == 0, wrong)

def check_wrap_refusals(st, r):
    """KDF ДСТУ 7564 дає ключ захисту 256 бітів, національні захисти ключа - лише зі своєю KDF."""
    for what, extra in (("AES-128 wrap", {"keyWrapAlgo": "2.16.840.1.101.3.4.1.5"}), ("Kalyna-512 KW", {"keyWrapAlgo": KALYNA512_KW}),
                        ("GOST 28147 wrap", {"keyWrapAlgo": "1.2.804.2.1.1.1.1.1.1.5"}), ("GOST 34.311 KDF, Kalyna-256 KW", {"kdfAlgo": "1.2.804.2.1.1.1.1.3.4", "keyWrapAlgo": KALYNA256_KW})):
        err, env, _ = encrypt(st, b"x", [dict(extra, certId=r.cert_id)])
        st.c.chk("%s: %s is refused" % (r.name, what), env is None and "UNSUPPORTED" in err, err)

def check_wrap_512(st, r):
    """Калина-512 KW: ключ даних (до 256 бітів) коротший за блок."""
    err, env, _ = encrypt(st, b"x", [{"certId": r.cert_id, "keyWrapAlgo": KALYNA512_KW}], algo=AES256)
    st.c.chk("%s: Kalyna-512 KW is refused" % r.name, env is None and err == "27 INVALID_DATA_LEN", err)

def rfc8418_kek(secret, scheme, wrap, ukm):
    """RFC 8418, 2.1 і 2.2: ключ захисту ключа зі спільного секрету і DER структури ECC-CMS-SharedInfo."""
    _, _, name, is_hkdf = scheme
    size = 16 if wrap == AES128_WRAP else 32
    info = der(0x30, der(0x30, der_oid(wrap)) + (der(0xA0, der(0x04, ukm)) if ukm else b"") + der(0xA2, der(0x04, (8 * size).to_bytes(4, "big"))))
    if not is_hkdf: return hashlib.new(name, secret + b"\0\0\0\1" + info).digest()[:size]
    prk = hmac.new(ukm or bytes(hashlib.new(name).digest_size), secret, name).digest()
    return hmac.new(prk, info + b"\1", name).digest()[:size]

def check_rfc8418(st, r):
    """X25519, X448: конверт бібліотеки розшифровує тест (ключем файлового сховища), конверт тесту (з ukm і без нього) -
    бібліотека."""
    c, p = st.c, lambda x: os.path.join(os.path.dirname(st.dir), "xdh-" + x)
    def ossl(out, *args, data=None):
        if data is not None: open(p("in"), "wb").write(data)
        rc, text = c.ossl(*args, "-out", p(out))
        if rc != 0: raise RuntimeError("OpenSSL: " + text)
        return rd(p(out))
    def shared_secret(key, spki):
        open(p("peer"), "wb").write(spki)
        return ossl("secret", "pkeyutl", "-derive", "-inkey", key, "-keyform", "DER", "-peerkey", p("peer"), "-peerform", "DER")
    def aes(direction, name, key, iv, data): return ossl("aes", "enc", direction, name, "-K", key.hex(), "-iv", iv.hex(), "-in", p("in"), data=data)
    def wrapping(direction, wrap, kek, data): return aes(direction, "-id-aes128-wrap" if wrap == AES128_WRAP else "-id-aes256-wrap", kek, b"\xA6" * 8, data)

    c.call("SELECT_KEY", id=r.key_id)
    if r.p8: open(p("key"), "wb").write(r.p8)
    algorithm, text = der(0x30, der_oid(dict((k[0], k[1]) for k in KEYS)[r.name])), text_of(100)
    for scheme in XDH_SCHEMES:
        for wrap in (AES128_WRAP, AES256_WRAP):
            what = "%s, %s, %s" % (r.name, scheme[0], "AES-128 wrap" if wrap == AES128_WRAP else "AES-256 wrap")
            err, env, _ = encrypt(st, text, [{"certId": r.cert_id, "kdfAlgo": scheme[1], "keyWrapAlgo": wrap}], algo=AES256)
            if not c.chk("%s: encrypt" % what, env is not None, err): continue
            kari = children(children(env_data(env)[1][1])[0][1])
            originator = children(kari[1][1])[0]
            c.chk("%s: the fields of RFC 8418, 3.2" % what, len(kari) == 4 and kari[0][1] == der_int(3) and originator[1][0] == 0xA1 and children(originator[1])[0][1] == algorithm
                  and kari[2][1] == der(0x30, der_oid(scheme[1]) + der(0x30, der_oid(wrap))), kari[2][1].hex())
            if r.p8:
                kek = rfc8418_kek(shared_secret(p("key"), der(0x30, originator[0])), scheme, wrap, None)
                cek = wrapping("-d", wrap, kek, children(children(kari[3][1])[0][1])[1][0])
                _, algo, content = eci_of(env)
                c.chk("%s: decrypted by RFC 8418" % what, aes("-d", "-aes-256-cbc", cek, children(algo[1])[1][0], content[0]) == text)

            for ukm in (None, os.urandom(16), os.urandom(200)):
                ossl("ephemeral", "genpkey", "-algorithm", r.name, "-outform", "DER")
                public = ossl("public", "pkey", "-in", p("ephemeral"), "-inform", "DER", "-pubout", "-outform", "DER")
                kek, cek, iv = rfc8418_kek(shared_secret(p("ephemeral"), r.spki), scheme, wrap, ukm), os.urandom(32), os.urandom(16)
                def envelope(public):
                    kari = der(0xA1, der_int(3) + der(0xA0, der(0xA1, children(public)[0][1] + children(public)[1][1])) + (der(0xA1, der(0x04, ukm)) if ukm else b"")
                        + der(0x30, der_oid(scheme[1]) + der(0x30, der_oid(wrap))) + der(0x30, der(0x30, der(0xA0, der(0x04, bytes.fromhex(r.key_id))) + der(0x04, wrapping("-e", wrap, kek, cek)))))
                    eci = der(0x30, der_oid("1.2.840.113549.1.7.1") + der(0x30, der_oid(AES256) + der(0x04, iv)) + der(0x80, aes("-e", "-aes-256-cbc", cek, iv, text)))
                    return der(0x30, der_oid("1.2.840.113549.1.7.3") + der(0xA0, der(0x30, der_int(2) + der(0x31, kari) + eci)))
                err, data, _ = decrypt(st, envelope(public))
                c.chk("%s: the envelope made by RFC 8418 decrypts, ukm of %d bytes" % (what, len(ukm or b"")), data == text, err)
            size = len(children(public)[1][0]) - 1
            err, data, _ = decrypt(st, envelope(der(0x30, algorithm + der(0x03, bytes(1 + size)))))
            c.chk("%s: the ephemeral key of zeros is refused" % what, data is None, err)

def check_kdf_refusals(st, recipients):
    """Схеми, яких у новому конверті не буває: SHA-1 (лише розшифрування) і чужі для ключа одержувача."""
    c = st.c
    refused = {"ECDH P-256": [("SHA-1", KDF_SHA1), ("SHA-1 with the cofactor", KDF_SHA1_COFACTOR), ("HKDF", XDH_SCHEMES[0][1]), ("DSTU 7564", "1.2.804.2.1.1.1.1.3.7")]}
    refused["X25519"] = refused["X448"] = [("SHA-1", KDF_SHA1), ("SHA-224", KDF_SHA224), ("SHA-256 with the cofactor", KDF_SHA256_COFACTOR), ("DSTU 7564", "1.2.804.2.1.1.1.1.3.7")]
    for r in recipients:
        for what, oid in refused.get(r.name, []):
            err, env, _ = encrypt(st, b"x", [{"certId": r.cert_id, "kdfAlgo": oid}])
            c.chk("%s: the scheme with %s is refused in a new envelope" % (r.name, what), env is None and "UNSUPPORTED_ALG" in err, err)
    r = next(r for r in recipients if r.name == "ECDH P-256")
    p = lambda x: os.path.join(os.path.dirname(st.dir), "enc-" + x)
    open(p("text"), "wb").write(b"SHA-1")
    c.call("SELECT_KEY", id=r.key_id)
    for name, oid in (("sha1", KDF_SHA1), ("sha224", KDF_SHA224), ("sha512", "1.3.132.1.11.3")):
        rc, out = c.ossl("cms", "-encrypt", "-binary", "-aes-256-cbc", "-in", p("text"), "-outform", "DER", "-out", p("o.p7m"), "-recip", r.cert_pem, "-keyopt", "ecdh_kdf_md:" + name)
        env = rd(p("o.p7m")) if rc == 0 else b""
        err, data, _ = decrypt(st, env) if env else (out, None, None)
        c.chk("ECDH P-256: CMS of OpenSSL with the KDF on %s decrypts" % name, der_oid(oid) in env and data == b"SHA-1", err)

def check_several(st, recipients):
    """Один конверт для всіх одержувачів; конверт для іншого ключа не розшифровується."""
    c = st.c
    text = text_of(5000)
    err, env, _ = encrypt(st, text, [r.info() for r in recipients], "file", "file", AES256 if not any(r.variants[0][2] for r in recipients) else DSTU7624_CFB)
    if c.chk("an envelope for all the %d recipients" % len(recipients), env is not None, err):
        for r in recipients:
            c.call("SELECT_KEY", id=r.key_id)
            err, data, _ = decrypt(st, env, "file", "file")
            c.chk("%s: decrypts the envelope for all the recipients" % r.name, data == text, err)
    if len(recipients) > 1:
        err, env, _ = encrypt(st, text, [recipients[0].info()])
        c.call("SELECT_KEY", id=recipients[1].key_id)
        before = st.files()
        for way_out in WAYS:
            err, data, _ = decrypt(st, env, "file", way_out)
            c.chk("an envelope for another key is refused, %s" % way_out, data is None and err == "4154 OTHER_RECIPIENT", err)
        c.chk("nothing is left on the disk after another key", st.files() == before, st.files())

def to_ber(env, segment, nested):
    """Конверт DER у BER: зовнішні елементи з невизначеною довжиною, зашифровані дані сегментами по segment байтів, за
    nested - кожні три сегменти в проміжному складеному OCTET STRING."""
    wrap = lambda tag, body: bytes([tag]) + b"\x80" + body + b"\0\0"
    items = []
    for _, item in env_data(env):
        if item[0] == 0x30:
            ctype, alg, content = eci_of(env)
            octets = content[0]
            segs = [der(0x04, octets[i:i + segment]) for i in range(0, len(octets), segment)]
            if nested: segs = [wrap(0x24, b"".join(segs[i:i + 3])) if i % 2 else der(0x24, b"".join(segs[i:i + 3])) for i in range(0, len(segs), 3)]
            item = wrap(0x30, ctype[1] + alg[1] + wrap(0xA0, b"".join(segs)))
        items.append(item)
    return wrap(0x30, children(env)[0][1] + wrap(0xA0, wrap(0x30, b"".join(items))))

def check_content(st, r, wd):
    """Дані: шифри, довжини, види входу і виходу, файли, відмови. Ключ - один, файлового сховища."""
    c = st.c
    print("=== C. content")
    c.call("SELECT_KEY", id=r.key_id)
    sizes = [0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65] + [PORTION + d for d in (-33, -32, -17, -16, -1, 0, 1, 16, 32)] + [2 * PORTION, 2 * PORTION + 1]
    for cname, algo, key_len in CIPHERS:
        for i, n in enumerate(sizes):
            text = text_of(n)
            err, env, _ = encrypt(st, text, [r.info()], WAYS[i % 3], WAYS[i // 3 % 3], algo)
            if not c.chk("%s: encrypt %d bytes" % (cname, n), env is not None, err): continue
            size = len(env)
            c.chk("%s, %d bytes: the lengths of DER are those of the envelope" % (cname, n), len(b"".join(x[1] for x in children(env))) + len(env) - len(children(env)[0][1]) - len(children(env)[1][1]) == size)
            enc = eci_of(env)[2]
            c.chk("%s, %d bytes: the length of the encrypted content" % (cname, n), enc[1][0] == 0x80 and len(enc[0]) == (n if key_len == 32 and algo != AES256 else n + 16 - n % 16))
            err, data, _ = decrypt(st, env, WAYS[(i + 1) % 3], WAYS[(i // 3 + 1) % 3])
            c.chk("%s: decrypt %d bytes" % (cname, n), data == text, err)
            for segment, nested in ((1, False), (7, True)) if n < 100 else ((PORTION // 3 + 1, False), (4096, True)):
                err, data, _ = decrypt(st, to_ber(env, segment, nested), WAYS[i % 3], WAYS[(i + 2) % 3])
                c.chk("%s: decrypt %d bytes, BER with segments of %d%s" % (cname, n, segment, ", nested" if nested else ""), data == text, err)
        text = text_of(1000)
        for way_in in WAYS:
            for way_out in WAYS:
                err, env, _ = encrypt(st, text, [r.info()], way_in, way_out, algo)
                ok = env is not None
                for way2 in WAYS:
                    err2, data, _ = decrypt(st, env, way_out, way2) if ok else (err, None, None)
                    c.chk("%s: %s to %s, then to %s" % (cname, way_in, way_out, way2), data == text, err2)

    #  Заданий ключ даних і вектор ініціалізації: шифротекст той самий, що в OpenSSL
    text = text_of(PORTION + 100); iv = text_of(16)
    p = lambda x: os.path.join(wd, "enc-" + x); open(p("text"), "wb").write(text)
    for cname, algo, key_len in CIPHERS[2:]:
        key = text_of(key_len)
        rc, out = c.ossl("enc", "-aes-%d-cbc" % (8 * key_len), "-K", key.hex(), "-iv", iv.hex(), "-in", p("text"), "-out", p("ct"))
        for way_in in WAYS:
            err, env, _ = encrypt(st, text, [r.info()], way_in, "file", algo, dataEncryptionKey=b64(key), encryptionAlgoParams=b64(der(0x04, iv)))
            c.chk("%s: the content encrypted with a given key and IV is that of OpenSSL, %s" % (cname, way_in), env is not None and rc == 0 and eci_of(env)[2][0] == rd(p("ct")), err or out)

    #  Без даних: зовнішнє шифрування; додаткові параметри DECRYPT
    key = text_of(32)
    for way_out in WAYS:
        err, env, _ = st.call("ENCRYPT", way_out, 5000, {"content": {"dataEncryptionKey": b64(key), "encryptionAlgo": AES256}, "recipientInfos": [r.info()]})
        c.chk("an envelope without content, %s" % way_out, env is not None and len(eci_of(env)) == 2, err)
    e, s, res = c.call("DECRYPT", bytes=b64(env), options={"returnEncryptionKey": True}, output={"file": st.path("немає даних.bin")})
    c.chk("an envelope without content: the key is returned, no file is made",
          e == 0 and res["encryptedContent"]["dataEncryptionKey"] == b64(key) and "size" not in res["content"] and not os.path.exists(st.path("немає даних.bin")), "%d %s" % (e, s))
    text = text_of(3000)
    err, env, _ = encrypt(st, text, [r.info()], algo=AES256)
    enc = eci_of(env)[2][0]
    for what, e2 in (("DER", env), ("BER", to_ber(env, 100, True))):
        e, s, res = c.call("DECRYPT", options={"noDecrypt": True, "returnEncryptedContent": True}, output={"file": st.path("не розшифровано.bin")}, **st.given("file", e2))
        c.chk("noDecrypt, returnEncryptedContent, %s" % what, e == 0 and base64.b64decode(res["encryptedContent"]["bytes"]) == enc and "bytes" not in res["content"] and not os.path.exists(st.path("не розшифровано.bin")), "%d %s" % (e, s))

    check_files(st, r)
    check_buffers(st, r)
    check_damage(st, r)

def check_files(st, r):
    """Файл результату: заміна наявного, той самий файл, відмови."""
    c = st.c
    text = text_of(2 * PORTION + 77); name = st.path("документ з назвою.bin"); out = st.path("документ з назвою.p7e")
    write = lambda path, data: open(path, "wb").write(data)
    write(name, text)
    e, s, res = c.call("ENCRYPT", content={"file": name}, recipientInfos=[r.info()], output={"file": out})
    c.chk("a new file", e == 0 and res == {"size": os.path.getsize(out)}, "%d %s %s" % (e, s, res))
    write(name, b"what was here before")
    if os.name != "nt": os.chmod(name, 0o600)
    e, s, res = c.call("DECRYPT", file=out, output={"file": name})
    c.chk("an existing file is replaced", e == 0 and rd(name) == text, "%d %s" % (e, s))
    if os.name != "nt": c.chk("the access rights of the replaced file are kept", stat.S_IMODE(os.stat(name).st_mode) == 0o600, oct(os.stat(name).st_mode))
    e, s, res = c.call("ENCRYPT", content={"file": name}, recipientInfos=[r.info()], output={"file": name})
    c.chk("ENCRYPT into the file of the content", e == 0 and res["size"] == os.path.getsize(name) and rd(name) != text, "%d %s" % (e, s))
    e, s, res = c.call("DECRYPT", file=name, output={"file": name})
    c.chk("DECRYPT into the file of the envelope", e == 0 and rd(name) == text, "%d %s" % (e, s))
    os.remove(out)

    old = b"the old file"; write(out, old)
    before = st.files()
    err, env, _ = encrypt(st, text, [r.info()], algo=AES256)
    write(st.path("погані.p7e"), flip(env, encrypted_key(env)))
    write(st.path("доповнення.p7e"), flip(env, eci_of(env)[2][1], -17))
    before = st.files()
    missing = st.path("немає.bin")
    refused = [
        ("ENCRYPT of a file that does not exist", "ENCRYPT", {"content": {"file": missing}, "recipientInfos": [r.info()]}, out, ERR_FILE_OPEN),
        ("DECRYPT of a file that does not exist", "DECRYPT", {"file": missing}, out, ERR_FILE_OPEN),
        ("DECRYPT with a changed encrypted key", "DECRYPT", {"file": st.path("погані.p7e")}, out, None),
        ("DECRYPT with a wrong padding at the end", "DECRYPT", {"file": st.path("доповнення.p7e")}, out, None),
        ("ENCRYPT for an unknown certificate", "ENCRYPT", {"content": {"file": name}, "recipientInfos": [{"certId": b64(b"none")}]}, out, None),
        ("ENCRYPT into a directory that does not exist", "ENCRYPT", {"content": {"file": name}, "recipientInfos": [r.info()]}, os.path.join(missing, "x"), ERR_FILE_OPEN),
        ("DECRYPT into a directory that does not exist", "DECRYPT", {"bytes": b64(env)}, os.path.join(missing, "x"), ERR_FILE_OPEN),
        ("ENCRYPT into the name of a directory", "ENCRYPT", {"content": {"file": name}, "recipientInfos": [r.info()]}, st.dir, ERR_FILE_WRITE),
        ("DECRYPT into the name of a directory", "DECRYPT", {"bytes": b64(env)}, st.dir, ERR_FILE_WRITE),
    ]
    for what, method, params, target, code in refused:
        e, s, res = c.call(method, output={"file": target}, **params)
        c.chk("%s is refused" % what, e != 0 and (code is None or e == code), "%d %s" % (e, s))
        c.chk("%s: the old file is as it was, no other file is left" % what, rd(out) == old and st.files() == before and os.path.basename(st.dir) in os.listdir(os.path.dirname(st.dir)) and not [x for x in os.listdir(os.path.dirname(st.dir)) if x.endswith(".tmp")], st.files())
    if os.name == "nt" or os.geteuid() == 0:
        c.skip("a directory without the right to write", "Windows or the superuser: the right is not checked so")
    else:
        closed = st.path("закритий"); os.mkdir(closed); write(os.path.join(closed, "a"), old); os.chmod(closed, 0o500)
        for method, params in (("ENCRYPT", {"content": {"file": name}, "recipientInfos": [r.info()]}), ("DECRYPT", {"bytes": b64(env)})):
            e, s, res = c.call(method, output={"file": os.path.join(closed, "a")}, **params)
            c.chk("%s into a directory without the right to write is refused" % method, e == ERR_FILE_OPEN and os.listdir(closed) == ["a"] and rd(os.path.join(closed, "a")) == old, "%d %s" % (e, s))
        os.chmod(closed, 0o700); os.remove(os.path.join(closed, "a")); os.rmdir(closed)
    for x in (name, out, st.path("погані.p7e"), st.path("доповнення.p7e")): os.remove(x)

def check_buffers(st, r):
    """Пам'ять користувача: точний розмір, замала, перетин з входом, неповні параметри."""
    c = st.c
    for cname, algo, _ in CIPHERS:
        for n in (0, 1, 100, PORTION, PORTION + 1, 2 * PORTION + 3):
            text = text_of(n)
            params = {"content": dict(st.given("ptr", text), encryptionAlgo=algo), "recipientInfos": [r.info()]}
            err, env, _ = encrypt(st, text, [r.info()], algo=algo)
            #  Довжина конверта з тими самими одержувачами та сама
            size = len(env)
            err, data, res = st.call("ENCRYPT", "ptr", size, dict(params))
            c.chk("%s: %d bytes into the memory of the exact size" % (cname, n), data is not None and len(data) == size, err)
            for short in (size - 1, size // 2, 1):
                err, data, res = st.call("ENCRYPT", "ptr", short, dict(params))
                c.chk("%s: %d bytes, the memory of %d of %d bytes is too small, the size is returned" % (cname, n, short, size), err == "%d BUFFER_TOO_SMALL" % ERR_BUFFER and res.get("size") == size, "%s %s" % (err, res.get("size")))
            err, data, res = decrypt(st, env, "ptr", "ptr", n) if n else (None, b"", None)
            c.chk("%s: decrypt %d bytes into the memory of the exact size" % (cname, n), data == text, err)
            for short in {n - 1, n // 2, 0} if n else ():
                err, data, res = decrypt(st, env, "ptr", "ptr", short)
                c.chk("%s: decrypt %d bytes, the memory of %d bytes is too small, the size is returned" % (cname, n, short), err == "%d BUFFER_TOO_SMALL" % ERR_BUFFER and res["content"].get("size") == n, "%s %s" % (err, res["content"].get("size")))
    text = text_of(5000)
    memory = ctypes.create_string_buffer(text, 20000)
    place = {"ptr": pointer(memory), "size": 20000}
    e, s, res = c.call("ENCRYPT", content={"ptr": pointer(memory), "size": 5000}, recipientInfos=[r.info()], output=place)
    c.chk("the memory of the result over that of the content is refused, the content is as it was", e == ERR_PARAMETER and memory.raw[:5000] == text, "%d %s" % (e, s))
    for what, output in (("empty", {}), ("ptr without size", {"ptr": pointer(memory)}), ("size without ptr", {"size": 100}), ("a negative size", {"ptr": pointer(memory), "size": -1}), ("a fractional size", {"ptr": pointer(memory), "size": 1.5}), ("a bad ptr", {"ptr": "12", "size": 5})):
        e, s, res = c.call("ENCRYPT", content={"bytes": b64(text)}, recipientInfos=[r.info()], output=output)
        c.chk("output: %s is refused" % what, e == ERR_PARAMETER, "%d %s" % (e, s))
    for what, content in (("ptr without size", {"ptr": pointer(memory)}), ("nothing", {}), ("a bad ptr", {"ptr": "12", "size": 5}), ("a bad base64", {"bytes": "AAA"})):
        e, s, res = c.call("ENCRYPT", content=content, recipientInfos=[r.info()])
        c.chk("content: %s is refused" % what, e == ERR_PARAMETER, "%d %s" % (e, s))
        e, s, res = c.call("DECRYPT", **content)
        c.chk("envelope: %s is refused" % what, e == ERR_PARAMETER, "%d %s" % (e, s))

def check_damage(st, r):
    """EnvelopedData не має контролю цілісності даних: змінений шифротекст розшифровується в інші дані або дає помилку."""
    c = st.c
    text = text_of(5000)
    for cname, algo, _ in CIPHERS:
        err, env, _ = encrypt(st, text, [r.info()], algo=algo)
        err, data, _ = decrypt(st, flip(env, eci_of(env)[2][1], -2500), "file", "file")
        c.chk("%s: a byte changed in the middle: other data of the same length, no error" % cname, data is not None and len(data) == len(text) and data != text, err)

def check_mutations(st, r, count, wd):
    c = st.c
    print("=== M. %d changed envelopes" % count)
    c.call("SELECT_KEY", id=r.key_id)
    rnd = random.Random(20260)
    sources = []
    for n in (0, 1, 40, 700):
        for cname, algo, _ in CIPHERS:
            env = encrypt(st, text_of(n), [r.info()], algo=algo, unprotectedAttrs=[{"type": "1.2.3.4", "bytes": "BAEB"}], originatorCertIds=[r.cert_id])[1]
            sources += [env, to_ber(env, 50, False), to_ber(env, 9, True)]
    before = st.files(); decrypted = refused = 0; bad_answers = []
    for i in range(count):
        b = bytearray(rnd.choice(sources))
        for _ in range(rnd.choice((1, 1, 2, 5))):
            pos = rnd.randrange(min(len(b), 60)) if rnd.random() < 0.3 else rnd.randrange(len(b))
            kind = rnd.randrange(7)
            if kind == 0: b[pos] ^= 1 << rnd.randrange(8)
            elif kind == 1: b[pos] = rnd.choice((0x00, 0x04, 0x24, 0x30, 0x7F, 0x80, 0x84, 0x88, 0xA0, 0xFF))
            elif kind == 2: del b[pos:pos + rnd.choice((1, 2, 30))]
            elif kind == 3: b[pos:pos] = rnd.choice((b"\0\0", b"\x80", b"\x24\x80" * 40, b"\x30\x80", b"\x04\x00", b"\x88" + b"\xff" * 8, b"\x84\xff\xff\xff\xff"))
            elif kind == 4: del b[pos:]
            elif kind == 5: b[pos:pos] = b[pos:pos + rnd.choice((2, 20, 200))]
            else: b[pos:pos + 2] = b"\x30\x80"
            if not b: b = bytearray(b"\x30")
        #  Точний розмір пам'яті: читання за кінцем конверта помітить ASan
        err, data, _ = decrypt(st, bytes(b), rnd.choice(WAYS), rnd.choice(WAYS), size=rnd.choice((0, 30, len(b))))
        if err is None: decrypted += 1
        else:
            refused += 1
            if "beyond" in err or "size" in err or "together" in err: bad_answers.append(err)
    print("decrypted %d, refused %d" % (decrypted, refused))
    c.chk("%d changed envelopes: no wrong answers" % count, not bad_answers, bad_answers[:3])
    c.chk("%d changed envelopes: nothing is left on the disk" % count, [x for x in st.files() if not x.startswith("вхід-")] == [x for x in before if not x.startswith("вхід-")], st.files())
    env = sources[-3]
    c.chk("the library works after the changed envelopes", decrypt(st, env)[1] == text_of(700))

def replaced(d, old, new):
    """DER, у якому елемент old (з заголовком) замінено на new; довжини зовнішніх елементів перераховано."""
    if d == old: return new
    if not d[0] & 0x20 or old not in d: return d
    return der(d[0], b"".join(replaced(x[1], old, new) for x in children(d)))

def originator_key(env):
    """originatorKey єдиного одержувача: увесь елемент, його algorithm і publicKey."""
    kari = children(children(env_data(env)[1][1])[0][1])
    key = children(kari[1][1])[0][1]
    return [key] + [x[1] for x in children(key)]

DSTU4145_PB, DSTU4145_ONB, DSTU4145_7564_PB, DSTU4145_7564_ONB = "1.2.804.2.1.1.1.1.3.1.1", "1.2.804.2.1.1.1.1.3.1.2", "1.2.804.2.1.1.1.1.3.6.1.1", "1.2.804.2.1.1.1.1.3.6.1.2"
DER_NULL = der(0x05, b"")
PKI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "pki")

def curve_of(r):
    """Параметри ключа ДСТУ 4145 із сертифіката одержувача (іменована крива)."""
    return children(children(r.spki)[0][1])[1][1]

def asn1parse(c, path):
    """Розбір OpenSSL asn1parse: глибина і тип кожного елемента."""
    rc, out = c.ossl("asn1parse", "-inform", "DER", "-in", path)
    lines = [x for x in out.splitlines() if ":d=" in x]
    return [(int(x.split(":d=")[1].split()[0]), x.split(": ", 1)[1].split(":")[0].strip()) for x in lines]

def check_written_originator_key(st, pb, onb, wd):
    """Ключ відправника, який ENCRYPT записує для одержувача з ключем ДСТУ 4145 (z1273-20, пункт 3): ідентифікатор - за
    базисом ключа одержувача і геш-функцією узгодження ключів (підпункти 1 і 4), параметри - NULL (підпункт 2), сам ключ -
    OCTET STRING у BIT STRING, m/8 октетів, заокруглено догори (підпункт 3). Конверт розбирає OpenSSL і розшифровує бібліотека.
    pb, onb - одержувачі з ключами поліноміального (M257) і оптимального нормального (M233) базису, також з ідентифікатором
    іншого порядку октетів."""
    c, text, path = st.c, text_of(300), os.path.join(wd, "originator.p7e")
    for r, m, with_dstu7564, with_gost34311 in [(r, 257, DSTU4145_7564_PB, DSTU4145_PB) for r in pb] + [(r, 233, DSTU4145_7564_ONB, DSTU4145_ONB) for r in onb]:
        c.call("SELECT_KEY", id=r.key_id)
        size = (m + 7) // 8
        for name, scheme, oid in (("DSTU 7564 and the cofactor", "1.2.804.2.1.1.1.1.3.7", with_dstu7564), ("DSTU 7564", "1.2.804.2.1.1.1.1.3.8", with_dstu7564),
                                  ("GOST 34.311 and the cofactor", "1.2.804.2.1.1.1.1.3.4", with_gost34311), ("GOST 34.311", "1.2.804.2.1.1.1.1.3.5", with_gost34311)):
            what = "%s, the key agreement with %s" % (r.name, name)
            err, env, _ = encrypt(st, text, [{"certId": r.cert_id, "kdfAlgo": scheme}])
            if not c.chk("%s: encrypt" % what, env is not None, err): continue
            key, algorithm, public = originator_key(env)
            c.chk("%s: the algorithm of the originator key is %s with the parameters NULL" % (what, oid), algorithm == der(0x30, der_oid(oid) + DER_NULL), algorithm.hex())
            c.chk("%s: the originator key is an OCTET STRING of %d octets in a BIT STRING" % (what, size),
                  public[:5] == bytes([0x03, size + 3, 0, 0x04, size]) and len(public) == size + 5, public.hex())
            with open(path, "wb") as f: f.write(env)
            items = asn1parse(c, path)
            at = next((i for i in range(len(items) - 5) if [x[1] for x in items[i:i + 3]] == ["cont [ 0 ]", "cont [ 1 ]", "SEQUENCE"]), None)
            c.chk("%s: OpenSSL shows the parameters NULL" % what, at is not None and items[at + 3:at + 6] == [(items[at + 2][0] + 1, "OBJECT"), (items[at + 2][0] + 1, "NULL"), (items[at + 2][0], "BIT STRING")],
                  items[at:at + 6] if at is not None else items[:12])
            err, data, _ = decrypt(st, env)
            c.chk("%s: decrypt" % what, data == text, err)
            err, data, _ = decrypt(st, replaced(env, key, der(0xA1, children(r.spki)[0][1] + public)))
            c.chk("%s: the originator key with the identifier and the curve of the key of the recipient decrypts" % what, data == text, err)

def check_sample_envelopes(st):
    """Конверти тестового ЦСК (data/pki/encrypted): ключ відправника ДСТУ 4145 у них записано з параметрами кривої. Кожен
    одержувач розшифровує свій конверт."""
    c = st.c
    with open(os.path.join(PKI, "index.json"), encoding="utf-8") as f: index = json.load(f)
    certs = {x["name"]: x for x in index["certificates"]}
    content = rd(os.path.join(PKI, "signatures", "content.txt"))
    for name, recipients in (("dstu4145-encryption", ["dstu4145-encryption"]), ("six-recipients", ["dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768"])):
        env = rd(os.path.join(PKI, "encrypted", name + ".p7e"))
        algorithms = [children(children(children(x[1])[1][1])[0][1])[0][1] for x in children(env_data(env)[1][1]) if x[1][0] == 0xA1]
        curve = curve_of_cert(rd(os.path.join(PKI, certs["dstu4145-encryption"]["cert"])))
        c.chk("%s.p7e: the originator key of DSTU 4145 has the parameters of the curve" % name, der(0x30, der_oid(DSTU4145_PB) + curve) in algorithms, [x.hex() for x in algorithms])
        for x in recipients:
            c.call("CLOSE")
            c.call("ADD_CERT", certificates=[b64(rd(os.path.join(PKI, certs[x]["cert"])))])
            e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(PKI, certs[x]["key"]), password=index["password"], mode="RO")
            if e == 0: e, s, _ = c.call("SELECT_KEY", id=certs[x]["keyId"])
            err, data, _ = decrypt(st, env) if e == 0 else ("%d %s" % (e, s), None, None)
            c.chk("%s.p7e: %s decrypts" % (name, x), data == content, err)
    c.call("CLOSE")

def curve_of_cert(cert):
    """Параметри ключа із сертифіката: tbsCertificate, subjectPublicKeyInfo, algorithm."""
    spki = children(children(cert)[0][1])[6][1]
    return children(children(spki)[0][1])[1][1]

def check_originator_key(st, dstu, onb, ecdh, ca):
    """Ключ відправника (originatorKey). Для ключа ДСТУ 4145 ідентифікатор - з ГОСТ 34.311 або з ДСТУ 7564, параметри - NULL
    (z1273-20, пункт 3, підпункти 1 і 2); читаються й відсутні параметри та параметри з кривою. Ключ іншого базису чи з
    ідентифікатором, якого специфікація не називає, і порожній ключ - відмова."""
    c, text = st.c, text_of(300)
    c.call("SELECT_KEY", id=dstu.key_id)
    err, env, _ = encrypt(st, text, [dstu.info()])
    if c.chk("DSTU 4145: encrypt", env is not None, err):
        key, algorithm, public = originator_key(env)
        curve = curve_of(dstu)
        for what, alg, fits in (("GOST 34.311 and NULL", der_oid(DSTU4145_PB) + DER_NULL, True), ("GOST 34.311 without parameters", der_oid(DSTU4145_PB), True),
                                ("DSTU 7564 and NULL", der_oid(DSTU4145_7564_PB) + DER_NULL, True), ("DSTU 7564 without parameters", der_oid(DSTU4145_7564_PB), True),
                                ("DSTU 7564 and the curve", der_oid(DSTU4145_7564_PB) + curve, True), ("the normal basis and NULL", der_oid(DSTU4145_ONB) + DER_NULL, False),
                                #  Інших ідентифікаторів специфікація не називає: ключ з ними не дорівнює ключу поліноміального базису
                                ("DSTU 7564 in the normal basis and NULL", der_oid(DSTU4145_7564_ONB) + DER_NULL, False),
                                ("DSTU 7564-384 and NULL", der_oid("1.2.804.2.1.1.1.1.3.6.2.1") + DER_NULL, False),
                                ("DSTU 7564-384 in the normal basis and NULL", der_oid("1.2.804.2.1.1.1.1.3.6.2.2") + DER_NULL, False),
                                ("DSTU 7564-512 in the normal basis and the curve", der_oid("1.2.804.2.1.1.1.1.3.6.3.2") + curve, False),
                                ("GOST 34.311 of the other octet order and the curve", der_oid("1.2.804.2.1.1.1.1.3.1.1.1.1") + curve, False),
                                ("an identifier that is not defined (1.2.804.2.1.1.1.1.3.1.99) and NULL", der_oid("1.2.804.2.1.1.1.1.3.1.99") + DER_NULL, False),
                                ("the arc of the identifiers with DSTU 7564 and NULL", der_oid("1.2.804.2.1.1.1.1.3.6") + DER_NULL, False)):
            err, data, _ = decrypt(st, replaced(env, key, der(0xA1, der(0x30, alg) + public)))
            c.chk("DSTU 4145: the originator key of %s %s" % (what, "decrypts" if fits else "is refused"), (data == text) if fits else (data is None), err)
    #  Ключ одержувача в оптимальному нормальному базисі: два інші ідентифікатори специфікації
    c.call("SELECT_KEY", id=onb.key_id)
    err, env, _ = encrypt(st, text, [onb.info()])
    if c.chk("DSTU 4145 in the normal basis: encrypt", env is not None, err):
        key, algorithm, public = originator_key(env)
        for what, alg, fits in (("GOST 34.311 and NULL", der_oid(DSTU4145_ONB) + DER_NULL, True), ("DSTU 7564 and NULL", der_oid(DSTU4145_7564_ONB) + DER_NULL, True),
                                ("DSTU 7564 and the curve", der_oid(DSTU4145_7564_ONB) + curve_of(onb), True), ("the polynomial basis and NULL", der_oid(DSTU4145_PB) + DER_NULL, False)):
            err, data, _ = decrypt(st, replaced(env, key, der(0xA1, der(0x30, alg) + public)))
            c.chk("DSTU 4145 in the normal basis: the originator key of %s %s" % (what, "decrypts" if fits else "is refused"), (data == text) if fits else (data is None), err)
    for r in (dstu, ecdh):
        c.call("SELECT_KEY", id=r.key_id)
        err, env, _ = encrypt(st, text, [r.info()])
        if not c.chk("%s: encrypt" % r.name, env is not None, err): continue
        key, algorithm, public = originator_key(env)
        for what, empty in (("no octets", der(0x03, b"")), ("no bits", der(0x03, b"\0"))):
            err, data, _ = decrypt(st, replaced(env, key, der(0xA1, algorithm + empty)))
            c.chk("%s: an originator key of %s is refused" % (r.name, what), data is None and err is not None, err)
        c.chk("%s: the envelope decrypts after the refusals" % r.name, decrypt(st, env)[1] == text)
    #  Сертифікат одержувача з порожнім ключем: ENCRYPT відмовляє
    for what, empty in (("no octets", der(0x03, b"")), ("no bits", der(0x03, b"\0"))):
        _, _, cert_id = ca.issue(der(0x30, children(ecdh.spki)[0][1] + empty), "crosscheck encrypt an empty key", KEY_AGREEMENT, os.urandom(20))
        err, env, _ = encrypt(st, text, [{"certId": cert_id}])
        c.chk("ECDH P-256: a recipient certificate with a key of %s is refused" % what, env is None and err is not None, err)

def check_gost_parameters(st, r):
    """GOST28147Parameters нового конверта: iv і dke, обидва обов'язкові (z1273-20, пункт 4, підпункт 2). Конверт без dke
    читається: такі вже є."""
    c, text = st.c, text_of(100)
    c.call("SELECT_KEY", id=r.key_id)
    err, env, _ = encrypt(st, text, [r.info()], algo=GOST28147_CFB)
    if not c.chk("GOST 28147: encrypt", env is not None, err): return
    params = children(eci_of(env)[1][1])[1]
    fields = children(params[1])
    c.chk("GOST 28147: the parameters are iv of 8 octets and dke of 64 octets", [(x[1][0], len(x[0])) for x in fields] == [(0x04, 8), (0x04, 64)], params[1].hex())
    c.chk("GOST 28147: the envelope decrypts", decrypt(st, env)[1] == text)
    err, data, _ = decrypt(st, replaced(env, params[1], der(0x30, fields[0][1])))
    c.chk("GOST 28147: an envelope without dke decrypts", data == text, err)

def key_file(c, wd, p8, password="testpassword"):
    """Файл ключа: EncryptedPrivateKeyInfo (PBES2: PBKDF2 з HMAC-SHA-256, AES-256-CBC), шифрує OpenSSL."""
    salt, iv = os.urandom(16), os.urandom(16)
    p = lambda x: os.path.join(wd, "key-file-" + x); open(p("in"), "wb").write(p8)
    rc, out = c.ossl("enc", "-aes-256-cbc", "-K", hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 2000, 32).hex(), "-iv", iv.hex(), "-in", p("in"), "-out", p("out"))
    if rc != 0: raise RuntimeError("OpenSSL: " + out)
    kdf = der(0x30, der_oid("1.2.840.113549.1.5.12") + der(0x30, der(0x04, salt) + der_int(2000) + der(0x30, der_oid("1.2.840.113549.2.9") + DER_NULL)))
    return der(0x30, der(0x30, der_oid("1.2.840.113549.1.5.13") + der(0x30, kdf + der(0x30, der_oid(AES256) + der(0x04, iv)))) + der(0x04, rd(p("out"))))

def check_changed_keys(c, wd, p8):
    """Особистий ключ ДСТУ 4145 із параметрами кривої ECBinary без многочлена поля і файл ключа з атрибутами ключа
    узгодження (IIT), у яких немає значення або многочлена: помилка або ключ пропущено, бібліотека працює далі."""
    version, algorithm, private = (x[1] for x in children(p8)[:3])
    no_polynomial = der(0x30, der(0x30, der_int(257)) + der_int(0) + der(0x04, bytes(33)) + der_int(1 << 256) + der(0x04, bytes(33)))
    def pkcs8(params, attributes=b""): return der(0x30, version + der(0x30, children(algorithm)[0][1] + params) + private + attributes)
    def attribute(oid, *values): return der(0x30, der_oid(oid) + der(0x31, b"".join(values)))
    def kep(curve): return attribute("1.3.6.1.4.1.19398.1.1.2.2", der(0x30, curve + der(0x04, bytes(64)) + der(0x04, bytes(64))))
    kep_key = attribute("1.3.6.1.4.1.19398.1.1.2.3", der(0x03, bytes(32) + b"\1"))
    e, s, _ = c.call("IMPORT_KEY", bytes=b64(pkcs8(der(0x30, no_polynomial))))
    c.chk("DSTU 4145: a key on a curve without the field polynomial is refused", (e, s) == (1054, "INVALID_ELLIPTIC_CURVE"), "%d %s" % (e, s))
    c.call("CLOSE")
    named = children(algorithm)[1][1]
    for what, attributes, keys in (("as it is", b"", 1), ("with a curve without the field polynomial", None, 0),
                                   ("with the attributes of the key agreement key", der(0xA0, kep_key + kep(children(named)[0][1])), None),
                                   ("with the attribute of the key agreement key without a value", der(0xA0, attribute("1.3.6.1.4.1.19398.1.1.2.3") + kep(children(named)[0][1])), 1),
                                   ("with a key agreement curve without the field polynomial", der(0xA0, kep_key + kep(no_polynomial)), 1)):
        data = key_file(c, wd, pkcs8(named, attributes) if attributes is not None else pkcs8(der(0x30, no_polynomial)))
        e, s, _ = c.call("OPEN", provider="PKCS12", storage="file://memory", password="testpassword", mode="RO", openParams={"bytes": b64(data)})
        count = len(c.call("KEYS")[2].get("keys", [])) if e == 0 else None
        c.chk("DSTU 4145: a key file %s is opened%s" % (what, "" if keys is None else ", keys: %d" % keys), e == 0 and (keys is None or count == keys), "%d %s, keys: %s" % (e, s, count))
        c.call("CLOSE")

def check_random_bytes(c):
    """RANDOM_BYTES: довжина від 1 до 1048576."""
    for n in (1, 32, 1048576):
        e, s, r = c.call("RANDOM_BYTES", length=n)
        c.chk("RANDOM_BYTES: %d bytes" % n, e == 0 and len(base64.b64decode(r["bytes"])) == n, "%d %s" % (e, s))
    for n in (0, 1048577):
        e, s, r = c.call("RANDOM_BYTES", length=n)
        c.chk("RANDOM_BYTES: the length %d is refused" % n, (e, s) == (ERR_PARAMETER, "INVALID_PARAMETER") and not r, "%d %s" % (e, s))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--pkcs11")
    ap.add_argument("--pin")
    ap.add_argument("--mutations", type=int, default=1000)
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
        ca = Ca(c, wd); st = Store(c, wd); big = os.urandom(BIG)
        print("=== F. file keys")
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "encrypt.p12"), password="testpassword", mode="CREATE")
        if c.chk("create a storage", e == 0, "%d %s" % (e, s)):
            recipients = [x for x in (make_recipient(c, ca, *key, exports=True) for key in KEYS) if x]
            for r in recipients: check_recipient(st, r, big, False)
            check_several(st, recipients)
            for r in recipients:
                if r.name in ("X25519", "X448"): check_rfc8418(st, r)
            check_kdf_refusals(st, recipients)
            check_wrap_refusals(st, next(r for r in recipients if r.name == "DSTU 4145"))
            check_wrap_512(st, next(r for r in recipients if r.name == "ECDH P-256"))
            check_rsa_length(st, next(r for r in recipients if r.name == "RSA 2048"))
            check_content(st, next(r for r in recipients if r.name == "RSA 2048"), wd)
            check_mutations(st, next(r for r in recipients if r.name == "ECDH P-256"), args.mutations, wd)
            c.call("CLOSE")
        if args.pkcs11 and args.pin:
            print("=== T. keys on a token")
            e, s, r = c.call("STORAGES", provider="PKCS11")
            storages = r.get("storages", [])
            if c.chk("a token is present", e == 0 and len(storages) > 0, "%d %s" % (e, s)):
                print("token: %s, firmware %s" % (storages[0].get("model"), storages[0].get("firmwareVersion")))
                e, s, _ = c.call("OPEN", provider="PKCS11", storage=storages[0]["id"], password=args.pin, mode="RW")
                if c.chk("the token is opened with the PIN (no second attempt)", e == 0, "%d %s" % (e, s)):
                    token_checks(c, ca, st, big)
                    c.call("CLOSE")
        else:
            c.skip("T. keys on a token", "no --pkcs11 and --pin")
        print("=== H. data from outside")
        e, s, _ = c.call("OPEN", provider="PKCS12", storage=os.path.join(wd, "outside.p12"), password="testpassword", mode="CREATE")
        if c.chk("create a storage", e == 0, "%d %s" % (e, s)):
            dstu, ecdh = (make_recipient(c, ca, *key, exports=True) for key in KEYS[:2])
            onb = make_recipient(c, ca, "DSTU 4145 in the normal basis", DSTU4145_ONB, "1.2.804.2.1.1.1.1.3.1.2.2.3", KEY_AGREEMENT, False, [("DSTU 7564 KDF", {}, True)], exports=False)
            #  Ключі з ідентифікатором іншого порядку октетів
            pb_be = make_recipient(c, ca, "DSTU 4145 of the other octet order", DSTU4145_PB + ".1.1", "1.2.804.2.1.1.1.1.3.1.1.2.6", KEY_AGREEMENT, False, [("DSTU 7564 KDF", {}, True)], exports=False)
            onb_be = make_recipient(c, ca, "DSTU 4145 in the normal basis of the other octet order", DSTU4145_ONB + ".1.1", "1.2.804.2.1.1.1.1.3.1.2.2.3", KEY_AGREEMENT, False, [("DSTU 7564 KDF", {}, True)], exports=False)
            if dstu and onb and ecdh:
                check_originator_key(st, dstu, onb, ecdh, ca)
                if pb_be and onb_be: check_written_originator_key(st, [dstu, pb_be], [onb, onb_be], wd)
                check_gost_parameters(st, dstu)
                check_changed_keys(c, wd, dstu.p8)
            c.call("CLOSE")
        check_sample_envelopes(st)
        check_random_bytes(c)
    print("TOTAL: passed %d, failed %d, skipped %d" % (c.passed, c.failed, c.skipped))
    return 1 if c.failed else 0

def token_checks(c, ca, st, big):
    """Ключів на токені щоразу не більше трьох: кожна трійка видаляється до створення наступної."""
    ids = lambda: sorted(x["id"] for x in c.call("KEYS")[2].get("keys", []))
    before = ids()
    for i in range(0, len(KEYS), 3):
        try:
            recipients = [x for x in (make_recipient(c, ca, *key, exports=False) for key in KEYS[i:i + 3]) if x]
            for r in recipients:
                check_recipient(st, r, big, True)
                if r.name in ("X25519", "X448"): check_rfc8418(st, r)
            check_several(st, recipients)
        finally:
            for key_id in ids():
                if key_id in before: continue
                e, s, _ = c.call("DELETE_KEY", id=key_id)
                c.chk("a key of the test is deleted", e == 0, "%d %s" % (e, s))
    c.chk("the token has the keys it had before", ids() == before, "%d -> %d" % (len(before), len(ids())))

if __name__ == "__main__":
    sys.exit(main())
