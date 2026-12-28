#!/usr/bin/env python3
"""
Перевірка криптографічних перетворень бібліотеки uapkic, визначених стандартами NIST, на векторах ACVP
(https://github.com/usnistgov/ACVP-Server, gen-val/json-files/<набір>/internalProjection.json):
SHA-2, SHA-3, HMAC, AES (ECB, CBC, CTR, CFB, OFB, GCM, CCM, KW, KWP, CMAC), TDES (ECB, CBC), PBKDF2,
ECDSA (ключі, формування та перевіряння підпису), RSA (формування та перевіряння підпису), ECDH, X25519 і X448,
EdDSA (ключі, формування та перевіряння підпису, у тому числі з контекстом і з попереднім гешуванням).
Підпис RSA особистим ключем перевіряється на векторах CAVS 186-3rsatestvectors.zip.

Дані в режимах AES і TDES подаються ще й двома частинами: результат має бути той самий.

    python3 acvp.py --lib <libuapkic> --vectors <каталог з файлами <набір>.json> [--ldt]

Вектори з параметрами, яких бібліотека не має (довжина в бітах, не кратна 8; геш-функція SHA-512/256 тощо),
рахуються окремо як unsupported. --ldt додає гешування великих повідомлень (до 4 ГБ кожне).
Код завершення 0, якщо жоден вектор не дав неправильного результату.
"""
import argparse, ctypes, json, os, re, sys, zipfile

P = ctypes.c_void_p
N = ctypes.c_size_t
HASH = {"SHA-1": 5, "SHA2-224": 6, "SHA2-256": 7, "SHA2-384": 8, "SHA2-512": 9, "SHA2-512/224": 17, "SHA2-512/256": 18, "SHA3-224": 10, "SHA3-256": 11, "SHA3-384": 12, "SHA3-512": 13,
        "SHAKE-128": 15, "SHAKE-256": 16}
CURVE = {"P-192": 16, "P-224": 17, "P-256": 18, "P-384": 19, "P-521": 20, "B-163": 21, "B-233": 22, "B-283": 23, "B-409": 24, "B-571": 25,
         "K-163": 26, "K-233": 27, "K-283": 28, "K-409": 29, "K-571": 30}

class Lib:
    def __init__(self, path):
        self.c = ctypes.CDLL(path)
        for name in ("ba_alloc", "ba_alloc_from_uint8", "ba_get_buf", "aes_alloc", "des_alloc", "hmac_alloc", "hash_alloc", "rsa_alloc", "ec_alloc_default"):
            getattr(self.c, name).restype = P
        self.c.ba_get_len.restype = N
        self.c.ba_get_len.argtypes = [P]
        self.c.ba_get_buf.argtypes = [P]
        self.c.ba_free.argtypes = [P]
        self.c.ba_alloc_from_uint8.argtypes = [ctypes.c_char_p, N]
        self.keep = []
    def ba(self, data):
        p = self.c.ba_alloc_from_uint8(data, len(data)) if data else self.c.ba_alloc()
        self.keep.append(p)
        return P(p)
    def out(self, ref):
        if not ref.value: return None
        n = self.c.ba_get_len(ref)
        data = ctypes.string_at(self.c.ba_get_buf(ref), n) if n else b""
        self.c.ba_free(ref)
        return data
    def release(self):
        for p in self.keep: self.c.ba_free(P(p))
        self.keep = []
    def call(self, f, *args):
        """Функція бібліотеки з останнім параметром ByteArray**: результат або None"""
        o = P()
        r = f(*args, ctypes.byref(o))
        data = self.out(o)
        self.release()
        return data if r == 0 else None

def H(t, k):
    return bytes.fromhex(t.get(k, ""))

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

#  Кожна перевірка повертає: True - результат правильний, False - неправильний, None - параметрів немає в бібліотеці

def digest(L, alg, msg):
    return L.call(L.c.hash, alg, L.ba(msg))

def t_sha(L, alg, sha3, ldt, g, t):
    if g["testType"] == "AFT":
        if t["len"] % 8: return None
        return digest(L, alg, H(t, "msg")[:t["len"] // 8]) == H(t, "md")
    if g["testType"] == "MCT":
        seed = H(t, "msg"); n = len(seed)
        for res in t["resultsArray"]:
            if sha3:
                for _ in range(1000): seed = digest(L, alg, seed)
            elif g["mctVersion"] == "alternate":
                a = b = c = seed
                for _ in range(1000):
                    md = digest(L, alg, (a + b + c)[:n].ljust(n, b"\0"))
                    a, b, c = b, c, md
                seed = md
            else:
                a = b = c = seed
                for _ in range(1000):
                    a, b, c = b, c, digest(L, alg, a + b + c)
                seed = c
            if seed != bytes.fromhex(res["md"]): return False
        return True
    if not ldt: return None
    m = t["largeMsg"]
    chunk = bytes.fromhex(m["content"]) * (1 << 17)
    ctx = P(L.c.hash_alloc(alg)); part = L.ba(chunk); left = m["fullLength"] // 8
    while left >= len(chunk):
        L.c.hash_update(ctx, part); left -= len(chunk)
    L.c.hash_update(ctx, L.ba(chunk[:left]))
    md = L.call(L.c.hash_final, ctx)
    L.c.hash_free(ctx)
    return md == H(t, "md")

def t_hmac(L, alg, g, t):
    c = L.c
    if g["macLen"] % 8: return None
    ctx = P(c.hmac_alloc(alg))
    r = c.hmac_init(ctx, L.ba(H(t, "key"))) or c.hmac_update(ctx, L.ba(H(t, "msg")))
    mac = L.call(c.hmac_final, ctx)
    c.hmac_free(ctx)
    return r == 0 and mac is not None and mac[:g["macLen"] // 8] == H(t, "mac")

def aes_mct(L, init, mode, g, t):
    """Тест Монте-Карло (AESAVS, 6.4): 100 кроків по 1000 зашифрувань, ключ і вектор ініціалізації змінюються між кроками"""
    c = L.c; enc = g["direction"] == "encrypt"
    src, dst = ("pt", "ct") if enc else ("ct", "pt")
    crypt = c.aes_encrypt if enc else c.aes_decrypt
    key, iv, x = H(t, "key"), (None if mode == "ECB" else H(t, "iv")), H(t, src)
    ctx = P(c.aes_alloc())
    try:
        for res in t["resultsArray"]:
            if key != bytes.fromhex(res["key"]) or x != bytes.fromhex(res[src]): return False
            if init(ctx, key, iv) != 0: return None
            prev, y = iv, b""
            for j in range(1000):
                before = y
                y = L.call(crypt, ctx, L.ba(x))
                x = y if iv is None else (prev if j == 0 else before)
            if y != bytes.fromhex(res[dst]): return False
            tail = (before + y)[-len(key):]
            key = xor(key, tail)
            if iv is not None: iv, x = y, before
        return True
    finally:
        c.aes_free(ctx)

def t_block(L, name, g, t):
    c = L.c; enc = g["direction"] == "encrypt"
    tdes = name.startswith("ACVP-TDES")
    alloc, free = (c.des_alloc, c.des_free) if tdes else (c.aes_alloc, c.aes_free)
    encrypt, decrypt = (c.des3_encrypt, c.des3_decrypt) if tdes else (c.aes_encrypt, c.aes_decrypt)
    mode = name.split("-")[2]
    f = getattr(c, ("des" if tdes else "aes") + "_init_" + {"ECB": "ecb", "CBC": "cbc", "CTR": "ctr", "CFB128": "cfb", "OFB": "ofb"}[mode])
    init = (lambda ctx, key, iv: f(ctx, L.ba(key))) if mode == "ECB" else (lambda ctx, key, iv: f(ctx, L.ba(key), L.ba(iv)))
    if g["testType"] == "MCT":
        return None if tdes else aes_mct(L, init, mode, g, t)
    if t.get("payloadLen", 0) % 8: return None
    key = H(t, "key1") + H(t, "key2") + H(t, "key3") if tdes else H(t, "key")
    ctx = P(alloc())
    try:
        if init(ctx, key, H(t, "iv")) != 0: return None
        crypt, data, expected = encrypt if enc else decrypt, H(t, "pt" if enc else "ct"), H(t, "ct" if enc else "pt")
        if L.call(crypt, ctx, L.ba(data)) != expected: return False
        step = 1 if mode in ("CTR", "CFB128", "OFB") else 8 if tdes else 16
        for n in range(step, len(data), step):
            init(ctx, key, H(t, "iv"))
            if (L.call(crypt, ctx, L.ba(data[:n])) or b"") + (L.call(crypt, ctx, L.ba(data[n:])) or b"") != expected: return False
        return True
    finally:
        free(ctx)

def t_aead(L, init, g, t):
    c = L.c; enc = g["direction"] == "encrypt"
    if g["tagLen"] % 8 or g["ivLen"] % 8 or g["aadLen"] % 8 or g["payloadLen"] % 8: return None
    n = g["tagLen"] // 8
    key, iv, aad, pt, ct = (H(t, k) for k in ("key", "iv", "aad", "pt", "ct"))
    tag = H(t, "tag") if "tag" in t else ct[len(ct) - n:]
    if "tag" not in t: ct = ct[:len(ct) - n]
    ctx = P(c.aes_alloc())
    try:
        if init(ctx, L.ba(key), L.ba(iv), N(n)) != 0: return None
        if enc:
            mac, out = P(), P()
            r = c.aes_encrypt_mac(ctx, L.ba(aad), L.ba(pt), ctypes.byref(mac), ctypes.byref(out))
            mac, out = L.out(mac), L.out(out)
            return r == 0 and out == ct and mac == tag
        out = P()
        r = c.aes_decrypt_mac(ctx, L.ba(aad), L.ba(ct), L.ba(tag), ctypes.byref(out))
        out = L.out(out)
        return (r == 0 and out == pt) if t["testPassed"] else r != 0
    finally:
        c.aes_free(ctx)

def t_wrap(L, pad, g, t):
    c = L.c; enc = g["direction"] == "encrypt"
    ctx = P(c.aes_alloc())
    try:
        if g["kwCipher"] == "inverse": r = c.aes_init_wrap_inverse(ctx, L.ba(H(t, "key")), ctypes.c_bool(pad))
        else: r = c.aes_init_wrap_pad(ctx, L.ba(H(t, "key"))) if pad else c.aes_init_wrap(ctx, L.ba(H(t, "key")), None)
        if r != 0: return None
        if enc: return L.call(c.aes_encrypt, ctx, L.ba(H(t, "pt"))) == H(t, "ct")
        got = L.call(c.aes_decrypt, ctx, L.ba(H(t, "ct")))
        return got == H(t, "pt") if t["testPassed"] else got is None
    finally:
        c.aes_free(ctx)

def t_cmac(L, g, t):
    c = L.c
    if g["macLen"] % 8 or g["msgLen"] % 8: return None
    ctx = P(c.aes_alloc())
    try:
        if c.aes_init_cmac(ctx, L.ba(H(t, "key")), N(g["macLen"] // 8)) != 0: return None
        r = c.aes_update_mac(ctx, L.ba(H(t, "message")))
        mac = L.call(c.aes_final_mac, ctx)
        same = r == 0 and mac == H(t, "mac")
        return same if g["direction"] == "gen" or t["testPassed"] else not same
    finally:
        c.aes_free(ctx)

def t_pbkdf(L, g, t):
    if g["hmacAlg"] not in HASH or t["keyLen"] % 8: return None
    key = L.call(L.c.pbkdf2, ctypes.c_char_p(t["password"].encode()), L.ba(H(t, "salt")), N(t["iterationCount"]), N(t["keyLen"] // 8), HASH[g["hmacAlg"]])
    return key == H(t, "derivedKey")

def t_ecdsa_ver(L, g, t):
    c = L.c
    if g["hashAlg"] not in HASH: return None
    ctx = P(c.ec_alloc_default(CURVE[g["curve"]]))
    try:
        h = digest(L, HASH[g["hashAlg"]], H(t, "message"))
        r = c.ec_init_verify(ctx, L.ba(H(t, "qx")), L.ba(H(t, "qy"))) or c.ecdsa_verify(ctx, L.ba(h), L.ba(H(t, "r")), L.ba(H(t, "s")))
        return (r == 0) == t["testPassed"]
    finally:
        c.ec_free(ctx)

def t_ecdsa_key(L, g, t):
    c = L.c
    ctx = P(c.ec_alloc_default(CURVE[g["curve"]]))
    try:
        return (c.ec_init_verify(ctx, L.ba(H(t, "qx")), L.ba(H(t, "qy"))) == 0) == t["testPassed"]
    finally:
        c.ec_free(ctx)

def t_ecdsa_gen(L, g, t):
    """Відкритий ключ за особистим; за наявності повідомлення - перевірка підпису з набору і власного підпису"""
    c = L.c; sign = "message" in t
    if g.get("conformance") or (sign and g["hashAlg"] not in HASH): return None
    src = g if sign else t
    ctx = P(c.ec_alloc_default(CURVE[g["curve"]]))
    try:
        qx, qy, r, s = P(), P(), P(), P()
        if c.ecdsa_get_pubkey(ctx, L.ba(H(src, "d")), ctypes.byref(qx), ctypes.byref(qy)) != 0: return False
        qx, qy = L.out(qx), L.out(qy)
        if qx != H(src, "qx") or qy != H(src, "qy"): return False
        if not sign: return True
        h = L.ba(digest(L, HASH[g["hashAlg"]], H(t, "message")))
        if c.ec_init_sign(ctx, L.ba(H(g, "d"))) or c.ecdsa_sign(ctx, h, ctypes.byref(r), ctypes.byref(s)): return False
        r, s = L.out(r), L.out(s)
        h = L.ba(digest(L, HASH[g["hashAlg"]], H(t, "message")))
        return c.ec_init_verify(ctx, L.ba(qx), L.ba(qy)) == 0 and all(c.ecdsa_verify(ctx, h, L.ba(x), L.ba(y)) == 0 for x, y in ((H(t, "r"), H(t, "s")), (r, s)))
    finally:
        c.ec_free(ctx)

def t_xdh(L, kind, g, t):
    c = L.c; curve = 1 if g["curve"] == "Curve25519" else 2
    base = (bytes([9]) + bytes(31)) if curve == 1 else (bytes([5]) + bytes(55))
    if kind == "SSC": return L.call(c.xdh, curve, L.ba(H(t, "privateIut")), L.ba(H(t, "publicServer"))) == H(t, "z")
    if kind == "keyVer": return (L.call(c.xdh, curve, L.ba(H(t, "privateKey")), L.ba(H(t, "publicKey"))) is not None) == t["testPassed"]
    return L.call(c.xdh, curve, L.ba(H(t, "privateKey")), L.ba(base)) == H(t, "publicKey")

def t_ecdh(L, g, t):
    c = L.c
    ctx = P(c.ec_alloc_default(CURVE[g["curve"]]))
    try:
        zx, zy = P(), P()
        r = c.ec_dh(ctx, ctypes.c_bool(g["curve"][0] != "P"), L.ba(H(t, "privateIut")), L.ba(H(t, "publicServerX")), L.ba(H(t, "publicServerY")), ctypes.byref(zx), ctypes.byref(zy))
        got = L.out(zx); L.out(zy)
        return (r == 0 and got == H(t, "z")) == t["testPassed"]
    finally:
        c.ec_free(ctx)

def t_rsa_ver(L, g, t):
    c = L.c
    if g["hashAlg"] not in HASH or g["maskFunction"] not in ("none", "mgf1") or g["hashAlg"].startswith("SHAKE"): return None
    if g.get("conformance"): return None
    alg = HASH[g["hashAlg"]]
    ctx = P(c.rsa_alloc())
    try:
        n, e = L.ba(H(g, "n").lstrip(b"\0")), L.ba(H(g, "e").lstrip(b"\0"))
        r = c.rsa_init_verify_pss(ctx, alg, N(g["saltLen"]), n, e) if g["sigType"] == "pss" else c.rsa_init_verify_pkcs1_v1_5(ctx, alg, n, e)
        if r != 0: return None
        h = digest(L, alg, H(t, "message"))
        return (c.rsa_verify(ctx, L.ba(h), L.ba(H(t, "signature"))) == 0) == t.get("testPassed", True)
    finally:
        c.rsa_free(ctx)

def cavs_rsa(path, name):
    """Вектори CAVS SigGen15_186-3.txt і SigGenPSS_186-3.txt у вигляді наборів ACVP"""
    with zipfile.ZipFile(path) as z:
        text = z.read(next(n for n in z.namelist() if n.endswith(name))).decode()
    groups, t = [], None
    for k, v in re.findall(r"(\w+) = *(\w*)", text):
        if k == "n": groups.append({"n": v, "tests": []})
        elif k in ("e", "d"): groups[-1][k] = v
        elif k == "SHAAlg": t = {"tcId": len(groups[-1]["tests"]) + 1, "hashAlg": "SHA2-" + v[3:] if v != "SHA1" else "SHA-1"}; groups[-1]["tests"].append(t)
        elif k in ("Msg", "S", "SaltVal"): t[k] = v
    return {"testGroups": groups}

def t_rsa_sign(L, pss, g, t):
    """PKCS #1 v1.5: підпис особистим ключем збігається з вектором; PSS (сіль випадкова): вектор і власний підпис перевіряються"""
    c = L.c
    alg, salt = HASH[t["hashAlg"]], N(len(H(t, "SaltVal")) if t.get("SaltVal", "00") != "00" else 0)
    n, e, d, m, s = H(g, "n").lstrip(b"\0"), H(g, "e").lstrip(b"\0"), H(g, "d").lstrip(b"\0"), H(t, "Msg"), H(t, "S")
    ctx = P(c.rsa_alloc())
    try:
        h = digest(L, alg, m)
        r = c.rsa_init_sign_pss(ctx, alg, L.ba(n), L.ba(d)) if pss else c.rsa_init_sign_pkcs1_v1_5(ctx, alg, L.ba(n), L.ba(d))
        own = L.call(c.rsa_sign, ctx, L.ba(h)) if r == 0 else None
        if own is None: return None if r != 0 else False
        if not pss: return own == s
        if c.rsa_init_verify_pss(ctx, alg, salt, L.ba(n), L.ba(e)) or c.rsa_verify(ctx, L.ba(h), L.ba(s)): return False
        return c.rsa_init_verify_pss(ctx, alg, N(len(h)), L.ba(n), L.ba(e)) == 0 and c.rsa_verify(ctx, L.ba(h), L.ba(own)) == 0
    finally:
        c.rsa_free(ctx)

def t_eddsa(L, kind, g, t):
    c = L.c; curve = 1 if g["curve"] == "ED-25519" else 2
    if kind == "keyGen":
        return L.call(c.eddsa_get_pubkey, curve, L.ba(H(t, "d"))) == H(t, "q")
    ph = ctypes.c_bool(g["preHash"]); ctx = L.ba(H(t, "context")) if t.get("context") else None
    if kind == "sigGen":
        return L.call(c.eddsa_sign, curve, L.ba(H(g, "d")), ctx, ph, L.ba(H(t, "message"))) == H(t, "signature")
    r = c.eddsa_verify(curve, L.ba(H(t, "q")), ctx, ph, L.ba(H(t, "message")), L.ba(H(t, "signature")))
    return (r == 0) == t["testPassed"]

def suites(L, ldt):
    c = L.c
    for kind in ("KeyGen", "SigGen", "SigVer"):
        yield "EDDSA-%s-1.0" % kind, (lambda k: lambda g, t: t_eddsa(L, k[0].lower() + k[1:], g, t))(kind)
    for name in ("SHA2-256", "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256", "SHA3-256", "SHA3-384", "SHA3-512"):
        f = name.replace("/", "-")
        yield f + ("-2.0" if name[3] == "3" else "-1.0"), (lambda a, s: lambda g, t: t_sha(L, a, s, ldt, g, t))(HASH[name], name[3] == "3")
        yield "HMAC-" + f + "-1.0", (lambda a: lambda g, t: t_hmac(L, a, g, t))(HASH[name])
    yield "HMAC-SHA-1-1.0", lambda g, t: t_hmac(L, HASH["SHA-1"], g, t)
    for name in ("ACVP-AES-ECB", "ACVP-AES-CBC", "ACVP-AES-CTR", "ACVP-AES-CFB128", "ACVP-AES-OFB", "ACVP-TDES-ECB", "ACVP-TDES-CBC"):
        yield name + "-1.0", (lambda n: lambda g, t: t_block(L, n, g, t))(name)
    yield "ACVP-AES-GCM-1.0", lambda g, t: t_aead(L, c.aes_init_gcm, g, t)
    yield "ACVP-AES-CCM-1.0", lambda g, t: t_aead(L, c.aes_init_ccm, g, t)
    yield "ACVP-AES-KW-1.0", lambda g, t: t_wrap(L, False, g, t)
    yield "ACVP-AES-KWP-1.0", lambda g, t: t_wrap(L, True, g, t)
    yield "CMAC-AES-1.0", lambda g, t: t_cmac(L, g, t)
    yield "PBKDF-1.0", lambda g, t: t_pbkdf(L, g, t)
    yield "ECDSA-SigVer-FIPS186-5", lambda g, t: t_ecdsa_ver(L, g, t)
    yield "ECDSA-KeyVer-FIPS186-5", lambda g, t: t_ecdsa_key(L, g, t)
    yield "ECDSA-KeyGen-FIPS186-5", lambda g, t: t_ecdsa_gen(L, g, t)
    yield "ECDSA-SigGen-FIPS186-5", lambda g, t: t_ecdsa_gen(L, g, t)
    yield "RSA-SigVer-FIPS186-5", lambda g, t: t_rsa_ver(L, g, t)
    yield "RSA-SigGen-FIPS186-5", lambda g, t: t_rsa_ver(L, g, t)
    yield "SigGen15_186-3.txt", lambda g, t: t_rsa_sign(L, False, g, t)
    yield "SigGenPSS_186-3.txt", lambda g, t: t_rsa_sign(L, True, g, t)
    for kind in ("keyGen", "keyVer", "SSC"):
        yield "XECDH-%s-RFC7748" % kind, (lambda k: lambda g, t: t_xdh(L, k, g, t))(kind)
    yield "KAS-ECC-CDH-Component-Sp800-56Ar3", lambda g, t: t_ecdh(L, g, t)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--ldt", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    L = Lib(args.lib)
    total = [0, 0, 0]    #  passed, failed, unsupported
    files = 0
    for name, check in suites(L, args.ldt):
        cavs = name.endswith(".txt")
        path = os.path.join(args.vectors, "186-3rsatestvectors.zip" if cavs else name + ".json")
        if not os.path.exists(path):
            print("%-36s no file" % name); total[1] += 1; continue
        st = [0, 0, 0]; bad = []; unsup = {}
        for g in (cavs_rsa(path, name) if cavs else json.load(open(path)))["testGroups"]:
            for t in g["tests"]:
                res = check(g, t)
                L.release()
                if res is None:
                    st[2] += 1
                    why = ", ".join("%s=%s" % (k, g[k]) for k in ("testType", "curve", "hashAlg", "hmacAlg", "maskFunction", "kwCipher", "ivLen", "tagLen", "macLen") if k in g)
                    unsup[why] = unsup.get(why, 0) + 1
                elif res:
                    st[0] += 1
                else:
                    st[1] += 1
                    bad.append("tcId %d, group %s" % (t["tcId"], {k: v for k, v in g.items() if k != "tests" and not isinstance(v, (dict, list)) and len(str(v)) < 24}))
        files += 1
        print("%-36s passed %5d  failed %3d  unsupported %4d" % (name, st[0], st[1], st[2]))
        for why, n in sorted(unsup.items(), key=lambda x: -x[1])[:(100 if args.verbose else 4)]:
            print("    unsupported %4d: %s" % (n, why))
        for line in (bad if args.verbose else bad[:5]):
            print("    " + line)
        for i in range(3): total[i] += st[i]
    print("TOTAL: %d files, passed %d, failed %d, unsupported %d" % (files, total[0], total[1], total[2]))
    return 1 if total[1] or not files else 0

if __name__ == "__main__":
    sys.exit(main())
