#!/usr/bin/env python3
"""
Перевірка криптографічних перетворень бібліотеки uapkic на векторах Wycheproof
(https://github.com/C2SP/wycheproof): AES (GCM, CCM, CBC, CMAC, KW, KWP), HMAC, PBKDF2, ECDH, RSA
(OAEP, PKCS #1 v1.5 - розшифрування), ML-KEM, EdDSA (Ed25519, Ed448), X25519, X448.

Вектор valid має дати саме очікуваний результат; invalid - помилку (змінений шифротекст або імітовставка,
точка поза кривою, неправильне доповнення, непридатний ключ). Вектори з параметрами, яких бібліотека не має
(наприклад, нестандартна довжина вектора ініціалізації), рахуються окремо як unsupported.

    python3 wycheproof-prim.py --lib <libuapkic> --vectors <wycheproof/testvectors_v1> [--verbose]

Код завершення 0, якщо жоден вектор не дав неправильного результату.
"""
import argparse, ctypes, glob, json, os, sys

P = ctypes.c_void_p
HASH = {"SHA-512/224": 17, "SHA-512/256": 18, "SHA-1": 5, "SHA-224": 6, "SHA-256": 7, "SHA-384": 8, "SHA-512": 9, "SHA3-224": 10, "SHA3-256": 11, "SHA3-384": 12, "SHA3-512": 13}
HMAC = {"HMACSHA1": 5, "HMACSHA224": 6, "HMACSHA256": 7, "HMACSHA384": 8, "HMACSHA512": 9, "HMACSHA3-224": 10, "HMACSHA3-256": 11, "HMACSHA3-384": 12, "HMACSHA3-512": 13}
CURVE = {"secp256r1": (18, 32), "secp384r1": (19, 48), "secp521r1": (20, 66)}
MLKEM = {"ML-KEM-512": 1, "ML-KEM-768": 2, "ML-KEM-1024": 3}

class Lib:
    def __init__(self, path):
        self.c = ctypes.CDLL(path)
        for name in ("ba_alloc", "ba_alloc_from_uint8", "ba_get_buf", "aes_alloc", "hmac_alloc", "rsa_alloc", "ec_alloc_default"):
            getattr(self.c, name).restype = P
        self.c.ba_get_len.restype = ctypes.c_size_t
        self.c.ba_get_len.argtypes = [P]
        self.c.ba_get_buf.argtypes = [P]
        self.c.ba_free.argtypes = [P]
        self.c.ba_alloc_from_uint8.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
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

def H(t, k):
    return bytes.fromhex(t.get(k, ""))

#  Кожна перевірка повертає: True - результат правильний, False - неправильний, None - параметрів немає в бібліотеці

def t_aead(L, g, t, init):
    c = L.c; key, iv, aad, msg, ct, tag = (H(t, k) for k in ("key", "iv", "aad", "msg", "ct", "tag"))
    valid = t["result"] == "valid"
    ctx = P(c.aes_alloc())
    try:
        if init(ctx, L.ba(key), L.ba(iv), ctypes.c_size_t(len(tag))) != 0:
            return None if valid else True
        data = P()
        r = c.aes_decrypt_mac(ctx, L.ba(aad), L.ba(ct), L.ba(tag), ctypes.byref(data))
        got = L.out(data)
        if not valid: return r != 0
        if r != 0 or got != msg: return False
        if init(ctx, L.ba(key), L.ba(iv), ctypes.c_size_t(len(tag))) != 0: return False
        mac, enc = P(), P()
        r = c.aes_encrypt_mac(ctx, L.ba(aad), L.ba(msg), ctypes.byref(mac), ctypes.byref(enc))
        mac, enc = L.out(mac), L.out(enc)
        return r == 0 and enc == ct and mac == tag
    finally:
        c.aes_free(ctx)

def t_cbc(L, g, t):
    c = L.c; key, iv, msg, ct = (H(t, k) for k in ("key", "iv", "msg", "ct"))
    valid = t["result"] == "valid"
    ctx = P(c.aes_alloc())
    try:
        if c.aes_init_cbc(ctx, L.ba(key), L.ba(iv)) != 0: return None if valid else True
        dec, unp = P(), P()
        r = c.aes_decrypt(ctx, L.ba(ct), ctypes.byref(dec))
        if r == 0: r = c.make_pkcs7_unpadding(dec, ctypes.byref(unp))
        if dec.value: c.ba_free(dec)
        got = L.out(unp)
        #  Функція доповнення не знає довжини блока: що доповнення не довше за блок, перевіряє той, хто її викликає
        if r == 0 and got is not None and len(ct) - len(got) > 16: r = 1
        if not valid: return r != 0
        if r != 0 or got != msg: return False
        pad, enc = P(), P()
        if c.make_pkcs7_padding(L.ba(msg), ctypes.c_size_t(16), ctypes.byref(pad)) != 0: return False
        c.aes_init_cbc(ctx, L.ba(key), L.ba(iv))
        r = c.aes_encrypt(ctx, pad, ctypes.byref(enc)); c.ba_free(pad)
        return r == 0 and L.out(enc) == ct
    finally:
        c.aes_free(ctx)

def t_cmac(L, g, t):
    c = L.c; key, msg, tag = (H(t, k) for k in ("key", "msg", "tag"))
    valid = t["result"] == "valid"
    ctx = P(c.aes_alloc())
    try:
        if c.aes_init_cmac(ctx, L.ba(key), ctypes.c_size_t(g["tagSize"] // 8)) != 0: return None if valid else True
        mac = P()
        r = c.aes_update_mac(ctx, L.ba(msg)) or c.aes_final_mac(ctx, ctypes.byref(mac))
        got = L.out(mac)
        return (r == 0 and got == tag) if valid else (r != 0 or got != tag)
    finally:
        c.aes_free(ctx)

def t_wrap(L, g, t, pad):
    c = L.c; key, msg, ct = (H(t, k) for k in ("key", "msg", "ct"))
    valid = t["result"] == "valid"
    ctx = P(c.aes_alloc())
    init = (lambda: c.aes_init_wrap_pad(ctx, L.ba(key))) if pad else (lambda: c.aes_init_wrap(ctx, L.ba(key), None))
    try:
        if init() != 0: return None if valid else True
        dec = P()
        r = c.aes_decrypt(ctx, L.ba(ct), ctypes.byref(dec))
        got = L.out(dec)
        if not valid: return r != 0 or got != msg
        if r != 0 or got != msg: return False
        init(); enc = P()
        r = c.aes_encrypt(ctx, L.ba(msg), ctypes.byref(enc))
        return r == 0 and L.out(enc) == ct
    finally:
        c.aes_free(ctx)

def t_hmac(L, g, t, alg):
    c = L.c; key, msg, tag = (H(t, k) for k in ("key", "msg", "tag"))
    valid = t["result"] == "valid"
    ctx = P(c.hmac_alloc(alg))
    if not ctx.value: return None
    try:
        mac = P()
        r = c.hmac_init(ctx, L.ba(key)) or c.hmac_update(ctx, L.ba(msg)) or c.hmac_final(ctx, ctypes.byref(mac))
        got = L.out(mac)
        same = r == 0 and got is not None and got[:len(tag)] == tag
        return same if valid else not same
    finally:
        c.hmac_free(ctx)

def t_pbkdf2(L, g, t, alg):
    c = L.c; pw, salt, dk = H(t, "password"), H(t, "salt"), H(t, "dk")
    if b"\x00" in pw: return None      #  пароль бібліотеці передається рядком C
    key = P()
    r = c.pbkdf2(ctypes.c_char_p(pw), L.ba(salt), ctypes.c_size_t(t["iterationCount"]), ctypes.c_size_t(t["dkLen"]), alg, ctypes.byref(key))
    got = L.out(key)
    same = r == 0 and got == dk
    return same if t["result"] in ("valid", "acceptable") else not same

def t_ecdh(L, g, t):
    c = L.c; pid, n = CURVE[g["curve"]]
    pub, shared = H(t, "public"), H(t, "shared")
    valid = t["result"] == "valid"
    if len(pub) != 1 + 2 * n or pub[0] != 4:
        return None if valid else True      #  стиснута або неправильно закодована точка: розбирає шар вище
    d = int(t["private"], 16).to_bytes(n, "big")
    ctx = P(c.ec_alloc_default(pid))
    try:
        zx, zy = P(), P()
        r = c.ec_dh(ctx, ctypes.c_bool(False), L.ba(d), L.ba(pub[1:1 + n]), L.ba(pub[1 + n:]), ctypes.byref(zx), ctypes.byref(zy))
        got = L.out(zx); L.out(zy)
        same = r == 0 and got is not None and int.from_bytes(got, "big") == int.from_bytes(shared, "big") and len(shared) > 0
        return same if valid else not same
    finally:
        c.ec_free(ctx)

def t_rsa_dec(L, g, t, oaep):
    c = L.c; k = g["privateKey"]
    n, d = bytes.fromhex(k["modulus"]), bytes.fromhex(k["privateExponent"])
    n, d = n.lstrip(b"\x00"), d.lstrip(b"\x00")
    msg, ct = H(t, "msg"), H(t, "ct")
    valid = t["result"] == "valid"
    ctx = P(c.rsa_alloc())
    try:
        if oaep:
            if g["sha"] != g["mgfSha"] or g["sha"] not in HASH: return None
            label = H(t, "label")
            r = c.rsa_init_decrypt_oaep(ctx, HASH[g["sha"]], L.ba(label) if label else None, L.ba(n), L.ba(d))
        else:
            r = c.rsa_init_decrypt_pkcs1_v1_5(ctx, L.ba(n), L.ba(d))
        if r != 0: return None if valid else True
        dec = P()
        r = c.rsa_decrypt(ctx, L.ba(ct), ctypes.byref(dec))
        got = L.out(dec)
        same = r == 0 and got == msg
        return same if valid else not same
    finally:
        c.rsa_free(ctx)

def t_mlkem(L, g, t, kind):
    c = L.c; ps = MLKEM[g["parameterSet"]]
    valid = t["result"] == "valid"
    if kind in ("full", "keygen"):
        priv, pub = P(), P()
        r = c.mlkem_keypair_from_seed(ps, L.ba(H(t, "seed")), ctypes.byref(priv), ctypes.byref(pub))
        if r != 0:
            L.out(priv); L.out(pub); return not valid
        ek = L.out(pub)
        if kind == "keygen":
            dk = L.out(priv)
            return (ek == H(t, "ek") and dk == H(t, "dk")) if valid else True
        ss = P()
        r = c.mlkem_decapsulate(ps, priv, L.ba(H(t, "c")), ctypes.byref(ss)); c.ba_free(priv)
        got = L.out(ss)
        same = r == 0 and ek == H(t, "ek") and got == H(t, "K")
        return same if valid else not same
    if kind == "encaps":
        ct, ss = P(), P()
        r = c.mlkem_encapsulate(ps, L.ba(H(t, "ek")), L.ba(H(t, "m")), ctypes.byref(ct), ctypes.byref(ss))
        ct, ss = L.out(ct), L.out(ss)
        return (r == 0 and ct == H(t, "c") and ss == H(t, "K")) if valid else r != 0
    ss = P()
    r = c.mlkem_check_privkey(ps, L.ba(H(t, "dk"))) or c.mlkem_decapsulate(ps, L.ba(H(t, "dk")), L.ba(H(t, "c")), ctypes.byref(ss))
    got = L.out(ss)
    return (r == 0 and got == H(t, "K")) if valid else r != 0

def t_eddsa(L, g, t, curve):
    c = L.c
    r = c.eddsa_verify(curve, L.ba(bytes.fromhex(g["publicKey"]["pk"])), None, ctypes.c_bool(False), L.ba(H(t, "msg")), L.ba(H(t, "sig")))
    return (r == 0) == (t["result"] == "valid")

def t_xdh(L, g, t, curve):
    c = L.c
    out = P()
    r = c.xdh(curve, L.ba(H(t, "private")), L.ba(H(t, "public")), ctypes.byref(out))
    got = L.out(out)
    same = r == 0 and got == H(t, "shared")
    return same if t["result"] == "valid" else not same

def suites(L):
    c = L.c
    yield "ed25519_test.json", lambda g, t: t_eddsa(L, g, t, 1)
    yield "ed448_test.json", lambda g, t: t_eddsa(L, g, t, 2)
    yield "x25519_test.json", lambda g, t: t_xdh(L, g, t, 1)
    yield "x448_test.json", lambda g, t: t_xdh(L, g, t, 2)
    yield "aes_gcm_test.json", lambda g, t: t_aead(L, g, t, c.aes_init_gcm)
    yield "aes_ccm_test.json", lambda g, t: t_aead(L, g, t, c.aes_init_ccm)
    yield "aes_cbc_pkcs5_test.json", lambda g, t: t_cbc(L, g, t)
    yield "aes_cmac_test.json", lambda g, t: t_cmac(L, g, t)
    yield "aes_wrap_test.json", lambda g, t: t_wrap(L, g, t, False)
    yield "aes_kwp_test.json", lambda g, t: t_wrap(L, g, t, True)
    for name, alg in (("sha1", 5), ("sha256", 7), ("sha384", 8), ("sha512", 9), ("sha3_256", 11), ("sha3_384", 12), ("sha3_512", 13), ("sha512_224", HASH["SHA-512/224"]), ("sha512_256", HASH["SHA-512/256"])):
        yield "hmac_%s_test.json" % name, (lambda a: lambda g, t: t_hmac(L, g, t, a))(alg)
    for name, alg in (("sha1", 5), ("sha256", 7), ("sha384", 8), ("sha512", 9)):
        yield "pbkdf2_hmac%s_test.json" % name, (lambda a: lambda g, t: t_pbkdf2(L, g, t, a))(alg)
    for curve in ("secp256r1", "secp384r1", "secp521r1"):
        yield "ecdh_%s_ecpoint_test.json" % curve, lambda g, t: t_ecdh(L, g, t)
    yield "rsa_oaep_2048_sha*_mgf1sha*_test.json", lambda g, t: t_rsa_dec(L, g, t, True)
    yield "rsa_pkcs1_2048_test.json", lambda g, t: t_rsa_dec(L, g, t, False)
    for ps in ("512", "768", "1024"):
        yield "mlkem_%s_test.json" % ps, lambda g, t: t_mlkem(L, g, t, "full")
        yield "mlkem_%s_encaps_test.json" % ps, lambda g, t: t_mlkem(L, g, t, "encaps")
        yield "mlkem_%s_keygen_seed_test.json" % ps, lambda g, t: t_mlkem(L, g, t, "keygen")
        yield "mlkem_%s_semi_expanded_decaps_test.json" % ps, lambda g, t: t_mlkem(L, g, t, "decaps")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--vectors", required=True)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    L = Lib(args.lib)
    total = [0, 0, 0, 0]    #  passed, failed, acceptable, unsupported
    files = 0
    for pattern, check in suites(L):
        for path in sorted(glob.glob(os.path.join(args.vectors, pattern))):
            data = json.load(open(path, encoding="utf-8"))
            st = [0, 0, 0, 0]; bad = []; unsup = set()
            for g in data["testGroups"]:
                for t in g["tests"]:
                    if t["result"] == "acceptable" and not pattern.startswith("pbkdf2"):
                        st[2] += 1; continue
                    res = check(g, t)
                    L.release()
                    if res is None:
                        st[3] += 1
                        unsup.add(", ".join("%s=%s" % (k, g[k]) for k in ("keySize", "ivSize", "tagSize", "sha", "mgfSha") if k in g) or "password with a zero byte")
                    elif res:
                        st[0] += 1
                    else:
                        st[1] += 1
                        bad.append("tcId %d (%s, %s) %s" % (t["tcId"], t["result"], ",".join(t.get("flags", [])), t.get("comment", "")))
            files += 1
            print("%-48s passed %5d  failed %3d  acceptable (not checked) %3d  unsupported %3d" % (os.path.basename(path), st[0], st[1], st[2], st[3]))
            if unsup:
                print("    unsupported: " + "; ".join(sorted(unsup)[:8]) + (" ..." if len(unsup) > 8 else ""))
            for line in (bad if args.verbose else bad[:5]):
                print("    " + line)
            if len(bad) > 5 and not args.verbose:
                print("    ... %d more (--verbose)" % (len(bad) - 5))
            for i in range(4): total[i] += st[i]
    print("TOTAL: %d files, passed %d, failed %d, acceptable (not checked) %d, unsupported %d" % (files, total[0], total[1], total[2], total[3]))
    return 1 if total[1] or not files else 0

if __name__ == "__main__":
    sys.exit(main())
