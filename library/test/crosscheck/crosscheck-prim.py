#!/usr/bin/env python3
"""
Звірка перетворень бібліотеки uapkic з OpenSSL там, де немає векторів ACVP: SHA-1, SM3, SHA-224, SHA3-224 і HMAC з ними,
SHAKE, PBKDF2, DES і TDES в усіх режимах, лічильник AES-CTR і TDES-CTR у кінці свого діапазону, CBC-MAC. Окремо -
опубліковані приклади геш-функцій, HMAC і PBKDF2 та приклади для кривих і довжин ключа, яких немає в наборах ACVP
(ECDSA P-192 і K-233, SM2, ECDH B-163 і P-192, RSA 1024 PSS і OAEP).
Дані подаються цілими і двома частинами; перевіряється відмова для неправильних параметрів.

    python3 crosscheck-prim.py --lib <libuapkic> [--openssl <шлях до openssl>]

Код завершення 0, якщо немає жодної розбіжності.
"""
import argparse, ctypes, hashlib, hmac, os, random, subprocess, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "acvp"))
from acvp import Lib, P, N, xor

HASH = {"sha1": 5, "sha224": 6, "sha3-224": 10, "sm3": 14, "shake128": 15, "shake256": 16}
SHA1, SHA256, SM3 = 5, 7, 14

SIGNATURES = (              # ДСТУ ISO/IEC 14888-3:2019, повідомлення "abc" для ECDSA; d, Qx, Qy, r, s
    ("ECDSA P-192, F.6.3", SHA1, 16,
        "1A8D598FC15BF0FD89030B5CB1111AEB92AE8BAF5EA475FB",
        "62B12D60690CDCF330BABAB6E69763B471F994DD702D16A5",
        "63BF5EC08069705FFFF65E5CA5C0D69716DFCB3474373902",
        "885052380FF147B734C330C43D39B2C4A89F29B0F749FEAD",
        "E9ECC78106DEF82BF1070CF1D4D804C3CB390046951DF686"),
    ("ECDSA K-233, F.6.7", SHA256, 27,
        "8434613F4B799B4C26E4D7AB8E9481B04B09E648C94AFFD14B611A20",
        "017C9DD766AEFBE4DE4B15F46DB0671DC4CA0767ED51ECEA94757D9C662E",
        "01CDD726084837AE73C11C27D605C6EB2D5E31482358780305C2522B151B",
        "3EA7231662E6516F11E37D59D500D70F09E62D64FE6FF445C9B479C8B0",
        "2D72C73DA33A9B267F0BEC9E6CB6BECEED014F67D4A3D30006B3EBE2DC"),
    ("SM2 P-256, F.14.1", SM3, 42,
        "128B2FA8BD433C6C068C8D803DFF79792A519A55171B1B650C23661D15897263",
        "0AE4C7798AA0F119471BEE11825BE46202BB79E2A5844495E97C04FF4DF2548A",
        "7C0240F88F1CD4E16352A73C17B7F16F07353E53A176D684A9FE0C6BB798E857",
        "40F1EC59F793D9F49E09DCEF49130D4194F79FB1EED2CAA55BACDB49C4E755D1",
        "6FC6DAC32C5D5CF10C77DFB20F7C2EB667A457872FB09EC56327A67EC7DEEBE7"),
    ("SM2 B-257, F.14.2", SM3, 43,
        "771EF3DBFF5F1CDC32B9C572930476191998B2BF7CB981D7F5B39202645F0931",
        "0165961645281A8626607B917F657D7E9382F1EA5CD931F40F6627F357542653B2",
        "01686522130D590FB8DE635D8FCA715CC6BF3D05BEF3F75DA5D543454448166612",
        "6D3FBA26EAB2A1054F5D198332E335817C8AC453ED26D3391CD4439D825BF25B",
        "3124C5688D95F0A10252A9BED033BEC84439DA384621B6D6FAD77F94B74A9556"),)

ECDH = (                    # NIST CAVS, ecccdhtestvectors.zip; d, Qx, Qy, Z
    (21, "03EDAE173DE8FA0CF0412D6A7BDC81FDBD0617ADF8",
        "03A647BA32DAC71EC6780B0638A70CD24FC3BD4C8E",
        "02E69E961541844A4AA33769A7BCE710F6640A560C",
        "0100FB42D177FFE6C31378E2E04E0DA7376FFE8765"),
    (16, "F17D3FEA367B74D340851CA4270DCB24C271F445BED9D527",
        "42EA6DD9969DD2A61FEA1AAC7F8E98EDCC896C6E55857CC0",
        "DFBE5D7C61FAC88B11811BDE328E8A0D12BF01A9D204B523",
        "803D8AB2E5B6E6FCA715737C3A82F7CE3C783124F6D51CD0"))

PSS = (                     # ДСТУ ISO/IEC 14888-2:2015, C.1.1: SHA-1, сіль 20 октетів; n, e, повідомлення, підпис
    "ACD1CC46DFE54FE8F9786672664CA2690D0AD7E5003BC6427954D939EEE8B27152E6A94745050CC267883CD434875164"
    "5019AFD5873A8B11119FB93F0A31C654C3ECFF073233530C79BE90E026E2421DD378B88B40136C487D33075A1612AB90"
    "C5B75D332659A5D0B5C19576102D342431AC3BBBA8F98449BD58BC0B5E254633",
    "03",
    "859EEF2FD78ACA00308BDC471193BF55BF9D78DB8F8A672B484634F3C9C26E6478AE10260FE0DD8C082E53A5293AF217"
    "3CD50C6D5D354FEBF78B26021C25C02712E78CD4694C9F469777E451E7F8E9E04CD3739C6BBFEDAE487FB55644E9CA74"
    "FF77A53CB729802F6ED4A5FFA8BA159890FC",
    "0F624406FC3A216B23D44ECFF430C05A455B8218E22FE47B1FEA060C5A9CB2DEA698171780B5E60C50A567A558EF47B5"
    "FE28AF9BE029611C85A933459B0E610A064F45CCC1263A1067E5BFC0105BBFBC9225A4608385A417EB80587B470209F9"
    "381658A772739BA82DA018E14AAE564C0A749A05D0C1E61C93FDE7776D8248E6")

OAEP = (                    # RSA Laboratories, PKCS #1 test vectors, oaep-vect.txt, Example 1.1; n, d, дані, шифротекст
    "A8B3B284AF8EB50B387034A860F146C4919F318763CD6C5598C8AE4811A1E0ABC4C7E0B082D693A5E7FCED675CF46685"
    "12772C0CBC64A742C6C630F533C8CC72F62AE833C40BF25842E984BB78BDBF97C0107D55BDB662F5C4E0FAB9845CB514"
    "8EF7392DD3AAFF93AE1E6B667BB3D4247616D4F5BA10D4CFD226DE88D39F16FB",
    "53339CFDB79FC8466A655C7316ACA85C55FD8F6DD898FDAF119517EF4F52E8FD8E258DF93FEE180FA0E4AB29693CD83B"
    "152A553D4AC4D1812B8B9FA5AF0E7F55FE7304DF41570926F3311F15C4D65A732C483116EE3D3D2D0AF3549AD9BF7CBF"
    "B78AD884F84D5BEB04724DC7369B31DEF37D0CF539E9CFCDD3DE653729EAD5D1",
    "6628194E12073DB03BA94CDA9EF9532397D50DBA79B987004AFEFE34",
    "354FE67B4A126D5D35FE36C777791A3F7BA13DEF484E2D3908AFF722FAD468FB21696DE95D0BE911C2D3174F8AFCC201"
    "035F7B6D8E69402DE5451618C21A535FA9D7BFC5B8DD9FC243F8CF927DB31322D6E881EAA91A996170E657A05A266426"
    "D98C88003F8477C1227094A0D9FA1E8C4024309CE1ECCCB5210035D47AC72E8A")

HASH_EXAMPLES = (           # джерело, алгоритм, повідомлення, геш
    ("ДСТУ ISO/IEC 10118-3:2005, A.3.3", 5, b"abc", "A9993E364706816ABA3E25717850C26C9CD0D89D"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.3.6", 5, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "761C457BF73B14D27E9E9265C46F4B4DDA11F940"),
    ("RFC 3874, 3.1", 6, b"abc", "23097D223405D8228642A477BDA255B32AADBCE4BDA0B3F7E36C9DA7"),
    ("RFC 3874, 3.2", 6, b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "75388B16512776CC5DBA5DA1FD890150B0C6455CB4F58B1952522525"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.4.3", 7, b"abc", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.4.6", 7, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "DB4BFCBD4DA0CD85A60C3C37D3FBD8805C77F15FC6B1FDFE614EE0A7C8FDB4C0"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.6.3", 8, b"abc", "CB00753F45A35E8BB5A03D699AC65007272C32AB0EDED1631A8B605A43FF5BED8086072BA1E7CC2358BAECA134C825A7"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.6.6", 8, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "1761336E3F7CBFE51DEB137F026F89E01A448E3B1FAFA64039C1464EE8732F11A5341A6F41E0C202294736ED64DB1A84"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.5.3", 9, b"abc", 
        "DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD"
        "454D4423643CE80E2A9AC94FA54CA49F"),
    ("ДСТУ ISO/IEC 10118-3:2005, A.5.6", 9, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 
        "1E07BE23C26A86EA37EA810C8EC7809352515A970E9253C26F536CFC7A9996C45C8370583E0A78FA4A90041D71A4CEAB"
        "7423F19C71B9D5A3E01249F0BEBD5894"),
    ("GB/T 32905-2016, A.1", 14, b"abc", "66C7F0F462EEEDD9D1F2D46BDC10E4E24167C4875CF2F7A2297DA02B8F4BA8E0"),
    ("GB/T 32905-2016, A.2", 14, b"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd", "DEBE9FF92275B8A138604889C18E5A4D6FDB70E5387E5765293DCBA39C0C5732"),
    ("NIST, SHA512_224.pdf", 17, b"abc", "4634270F707B6A54DAAE7530460842E20E37ED265CEEE9A43E8924AA"),
    ("NIST, SHA512_256.pdf", 18, b"abc", "53048E2681941EF99B2E29B76B4C7DABE4C2D0C634FC6D46E0E2F13107E7AF23"),
)

HMAC_EXAMPLE = ("RFC 2202, HMAC-SHA-1, 7", 5, b"\xaa" * 80, b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", "E8E99D0F45237D786D6BBAA7965C7808BBFF1A91")
PBKDF2_EXAMPLE = ("RFC 6070", 5, b"password", b"salt", 2, "EA6C014DC72D6F8CCD1ED92ACE1D41F0D8DE8957")

class Check:
    def __init__(self, lib, openssl):
        self.L, self.openssl, self.passed, self.failed = Lib(lib), openssl, 0, 0
        for name in ("sm2dsa_hash_alloc", "des_alloc"): getattr(self.L.c, name).restype = P

    def ok(self, what, good):
        self.L.release()
        if good: self.passed += 1
        else: self.failed += 1; print("FAIL " + what)

    def run(self, args, data=b""):
        r = subprocess.run([self.openssl] + args, input=data, capture_output=True)
        if r.returncode: sys.exit("openssl %s: %s" % (" ".join(args), r.stderr.decode()))
        return r.stdout

LEGACY = ["-provider", "legacy", "-provider", "default"]
H = bytes.fromhex

def digest(K, alg, parts):
    L = K.L; ctx = P(L.c.hash_alloc(alg))
    bad = any(L.c.hash_update(ctx, L.ba(x)) for x in parts)
    out = L.call(L.c.hash_final, ctx)
    L.c.hash_free(ctx)
    return None if bad else out

def mac(K, alg, key, parts):
    L = K.L; ctx = P(L.c.hmac_alloc(alg))
    bad = L.c.hmac_init(ctx, L.ba(key)) or any(L.c.hmac_update(ctx, L.ba(x)) for x in parts)
    out = L.call(L.c.hmac_final, ctx)
    L.c.hmac_free(ctx)
    return None if bad else out

def mac_order(K, rnd):
    """Порядок викликів HMAC: новий ключ і hmac_reset посеред даних, виклики без ключа"""
    L = K.L; c = L.c
    for name in ("sha1", "sha256", "sha512"):
        alg = {"sha256": 7, "sha512": 9}.get(name) or HASH[name]
        ctx, k1, k2, m = P(c.hmac_alloc(alg)), rnd.randbytes(20), rnd.randbytes(200), rnd.randbytes(70)
        K.ok("HMAC-%s without a key" % name, c.hmac_update(ctx, L.ba(m)) != 0 and c.hmac_reset(ctx) != 0 and L.call(c.hmac_final, ctx) is None)
        for key in (k1, k2, b""):
            e = hmac.new(key, m, name).digest()
            c.hmac_init(ctx, L.ba(k2)); c.hmac_update(ctx, L.ba(m))
            c.hmac_init(ctx, L.ba(key)); c.hmac_update(ctx, L.ba(m))
            K.ok("HMAC-%s, a new key in the middle" % name, L.call(c.hmac_final, ctx) == e)
            K.ok("HMAC-%s after the end" % name, c.hmac_update(ctx, L.ba(m)) != 0 and L.call(c.hmac_final, ctx) is None)
            c.hmac_reset(ctx); c.hmac_update(ctx, L.ba(m[:9])); c.hmac_reset(ctx); c.hmac_update(ctx, L.ba(m))
            K.ok("HMAC-%s, reset in the middle" % name, L.call(c.hmac_final, ctx) == e)
        c.hmac_free(ctx)

def hashes(K, rnd, d):
    data = [rnd.randbytes(n) for n in [*range(0, 290), 1000, 4096, 100000]]
    files = []
    for i, x in enumerate(data):
        files.append(os.path.join(d, "%d" % i))
        with open(files[-1], "wb") as f: f.write(x)
    for name, alg in HASH.items():
        if name == "sm3" and subprocess.run([K.openssl, "dgst", "-sm3"], input=b"", capture_output=True).returncode:
            print("SKIP sm3: this OpenSSL has no SM3"); continue
        xof = {"shake128": ["-xoflen", "32"], "shake256": ["-xoflen", "64"]}.get(name, [])
        lines = K.run(["dgst", "-r", "-" + name] + xof + LEGACY + files).decode().split("\n")
        for x, line in zip(data, lines):
            e = H(line.split()[0])
            K.ok("%s, %d octets" % (name, len(x)), digest(K, alg, [x]) == e and digest(K, alg, [x[:len(x) // 3], x[len(x) // 3:]]) == e)
        if xof: continue
        for n in (1, 16, 20, 63, 64, 65, 144, 145, 200):
            key = rnd.randbytes(n)
            lines = K.run(["dgst", "-r", "-" + name, "-mac", "HMAC", "-macopt", "hexkey:" + key.hex()] + LEGACY + files[:290:17]).decode().split("\n")
            for x, line in zip(data[:290:17], lines):
                K.ok("HMAC-%s, key %d, %d octets" % (name, n, len(x)), mac(K, alg, key, [x[:7], x[7:]]) == H(line.split()[0]))
    for name in ("sha1", "sha224", "sm3"):
        if name not in hashlib.algorithms_available: continue
        for n in (1, 16, 20, 33, 100):
            salt, word = rnd.randbytes(n), b"password%d" % n
            key = K.L.call(K.L.c.pbkdf2, ctypes.c_char_p(word), K.L.ba(salt), N(1 + n), N(n), HASH[name])
            K.ok("PBKDF2-%s, %d" % (name, n), key == hashlib.pbkdf2_hmac(name, word, salt, 1 + n, n))

class Cipher:
    """mode(ключ, вектор) бібліотеки і той самий шифр OpenSSL"""
    def __init__(self, K, tdes, mode, crypt=""):
        c = K.L.c; self.K, self.mode = K, mode
        self.alloc, self.free = (c.des_alloc, c.des_free) if tdes else (c.aes_alloc, c.aes_free)
        self.init = getattr(c, ("des" if tdes else "aes") + "_init_" + mode)
        self.enc, self.dec = (getattr(c, crypt + x) for x in ("_encrypt", "_decrypt"))
    def __call__(self, encrypt, key, iv, parts):
        L = self.K.L; ctx = P(self.alloc())
        try:
            if self.init(ctx, *([L.ba(key)] + ([] if self.mode == "ecb" else [L.ba(iv)]))) != 0: return None
            out = [L.call(self.enc if encrypt else self.dec, ctx, L.ba(x)) for x in parts if x]
            return None if None in out else b"".join(out)
        finally:
            self.free(ctx)

def check_cipher(K, what, f, step, key, iv, m, c):
    K.ok(what + ", encrypt", f(True, key, iv, [m]) == c)
    K.ok(what + ", decrypt", f(False, key, iv, [c]) == m)
    K.ok(what + ", two parts", all(f(True, key, iv, [m[:i], m[i:]]) == c and f(False, key, iv, [c[:i], c[i:]]) == m for i in range(step, len(m), step)))
    K.ok(what + ", three parts", all(f(True, key, iv, [m[:i], m[i:2 * i], m[2 * i:]]) == c for i in range(step, len(m) // 2, step)))

def counter_stream(K, name, key, first, n, block, m):
    """Режим лічильника через простій режим заміни OpenSSL"""
    blocks = b"".join(((first + i) % (1 << 8 * block)).to_bytes(block, "big") for i in range(n))
    return xor(m, K.run(["enc", "-" + name, "-K", key.hex(), "-nopad"] + LEGACY, blocks))

def ciphers(K, rnd):
    for crypt, size, names in (("des", 8, "des-%s"), ("des3", 24, "des-ede3-%s"), ("des3", 16, "des-ede-%s")):
        for mode in ("ecb", "cbc", "cfb", "ofb"):
            f = Cipher(K, True, mode, crypt)
            for n in (8, 24, 80) + ((1, 7, 9, 23, 77) if mode in ("cfb", "ofb") else ()):
                key, iv, m = rnd.randbytes(size), rnd.randbytes(8), rnd.randbytes(n)
                name = names % mode if (size, mode) != (16, "ecb") else "des-ede"
                c = K.run(["enc", "-" + name, "-K", key.hex(), "-nopad"] + ([] if mode == "ecb" else ["-iv", iv.hex()]) + LEGACY, m)
                check_cipher(K, "%s, %d octets" % (name, n), f, 1 if mode in ("cfb", "ofb") else 8, key, iv, m, c)
        for first in (0, 1, 0xFF, 0xFFFFFFFF, (1 << 64) - 1, (1 << 64) - 2, 0xFEFFFFFFFFFFFFFF, rnd.getrandbits(64)):
            key, m = rnd.randbytes(size), rnd.randbytes(77)
            c = counter_stream(K, "des-ecb" if size == 8 else "des-ede3" if size == 24 else "des-ede", key, first, 10, 8, m) if size != 24 \
                else counter_stream(K, "des-ede3-ecb", key, first, 10, 8, m)
            check_cipher(K, "%s CTR of %X" % (crypt, first), Cipher(K, True, "ctr", crypt), 1, key, first.to_bytes(8, "big"), m, c)
    for size in (16, 24, 32):
        for first in (0, 0xFF, 0xFFFFFFFF, (1 << 64) - 1, (1 << 128) - 1, (1 << 128) - 2, (0xFE << 120) + (1 << 120) - 1, rnd.getrandbits(128)):
            key, iv, m = rnd.randbytes(size), first.to_bytes(16, "big"), rnd.randbytes(77)
            c = K.run(["enc", "-aes-%d-ctr" % (8 * size), "-K", key.hex(), "-iv", iv.hex()], m)
            check_cipher(K, "AES-%d CTR of %X" % (8 * size, first), Cipher(K, False, "ctr", "aes"), 1, key, iv, m, c)
        for padding in (1, 2):              # ISO/IEC 9797-1: нулі; одиничний біт і нулі
            for n in (0, 1, 15, 16, 17, 32, 45):
                key, m = rnd.randbytes(size), rnd.randbytes(n)
                p = m + b"\x80" if padding == 2 else m
                p = p.ljust(max(16, (len(p) + 15) // 16 * 16), b"\0")
                c = K.run(["enc", "-aes-%d-cbc" % (8 * size), "-K", key.hex(), "-iv", "00" * 16, "-nopad"], p)
                L = K.L; ctx = P(L.c.aes_alloc())
                bad = L.c.aes_init_cbc_mac(ctx, L.ba(key), padding, N(16)) or L.c.aes_update_mac(ctx, L.ba(m[:n // 2])) or L.c.aes_update_mac(ctx, L.ba(m[n // 2:]))
                K.ok("AES-%d CBC-MAC, padding %d, %d octets" % (8 * size, padding, n), not bad and L.call(L.c.aes_final_mac, ctx) == c[-16:])
                L.c.aes_free(ctx)

def parameters(K, rnd):
    """Довжини ключа, вектора ініціалізації та даних; контекст без ключа; HMAC і вироблення ключа з SHAKE"""
    L = K.L; c = L.c
    for name in ("shake128", "shake256"):
        K.ok("HMAC-%s is refused" % name, not c.hmac_alloc(HASH[name]))
        K.ok("PBKDF2 with %s is refused" % name, L.call(c.pbkdf2, b"password", L.ba(b"salt"), N(2), N(32), HASH[name]) is None)
        K.ok("PKCS #12 KDF with %s is refused" % name, L.call(c.pbkdf1, b"password", L.ba(b"salt"), ctypes.c_uint8(1), N(2), N(32), HASH[name]) is None)
    for tdes, crypt, keys, block in ((True, "des", (8, 16, 24), 8), (False, "aes", (16, 24, 32), 16)):
        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
            f = Cipher(K, tdes, mode, "des3" if tdes else crypt)
            K.ok("%s-%s: lengths of the key" % (crypt, mode), all((f(True, bytes(n), bytes(block), [bytes(block)]) is not None) == (n in keys) for n in range(0, 70) if n != 8))
            if mode != "ecb":
                K.ok("%s-%s: lengths of the iv" % (crypt, mode), all((f(True, bytes(keys[-1]), bytes(n), [bytes(block)]) is not None) == (n == block) for n in range(0, 70)))
            if mode in ("ecb", "cbc"):
                K.ok("%s-%s: lengths of the data" % (crypt, mode), all((f(e, bytes(keys[-1]), bytes(block), [bytes(n)]) is not None) == (n % block == 0) for n in range(1, 70) for e in (True, False)))
        for call in ("encrypt", "decrypt"):
            ctx = P(f.alloc())
            K.ok("%s: no key" % crypt, K.L.call(getattr(K.L.c, crypt + "_" + call), ctx, K.L.ba(bytes(block))) is None)
            f.free(ctx)

def examples(K):
    L = K.L; c = L.c
    for what, alg, m, h in HASH_EXAMPLES: K.ok(what, digest(K, alg, [m]) == H(h))
    what, alg, key, m, h = HMAC_EXAMPLE
    K.ok(what, mac(K, alg, key, [m]) == H(h))
    what, alg, password, salt, n, key = PBKDF2_EXAMPLE
    K.ok(what, L.call(c.pbkdf2, password, L.ba(salt), ctypes.c_size_t(n), N(len(H(key))), alg) == H(key))
    for what, alg, curve, d, x, y, r, s in SIGNATURES:
        sm2 = what.startswith("SM2")
        ctx, qx, qy = P(c.ec_alloc_default(curve)), P(), P()
        r0 = (c.sm2dsa_get_pubkey if sm2 else c.ecdsa_get_pubkey)(ctx, L.ba(H(d)), ctypes.byref(qx), ctypes.byref(qy))
        K.ok(what + ", public key", r0 == 0 and L.out(qx) == H(x) and L.out(qy) == H(y))
        if sm2:
            h = P(c.sm2dsa_hash_alloc(ctx, alg, L.ba(b"ALICE123@YAHOO.COM"), L.ba(H(x)), L.ba(H(y))))
            c.hash_update(h, L.ba(b"message digest")); m = L.call(c.hash_final, h); c.hash_free(h)
        else:
            m = digest(K, alg, [b"abc"])
        verify = c.sm2dsa_verify if sm2 else c.ecdsa_verify
        K.ok(what + ", signature", c.ec_init_verify(ctx, L.ba(H(x)), L.ba(H(y))) == 0 and verify(ctx, L.ba(m), L.ba(H(r)), L.ba(H(s))) == 0)
        K.ok(what + ", other data", verify(ctx, L.ba(bytes([m[0] ^ 1]) + m[1:]), L.ba(H(r)), L.ba(H(s))) != 0)
        c.ec_free(ctx)
    for curve, d, x, y, z in ECDH:
        ctx, zx, zy = P(c.ec_alloc_default(curve)), P(), P()
        r0 = c.ec_dh(ctx, ctypes.c_bool(True), L.ba(H(d)), L.ba(H(x)), L.ba(H(y)), ctypes.byref(zx), ctypes.byref(zy)); L.out(zy)
        K.ok("ECDH on the curve %d" % curve, r0 == 0 and L.out(zx) == H(z))
        c.ec_free(ctx)
    ctx = P(c.rsa_alloc())
    n, e, m, s = map(H, PSS); h = digest(K, SHA1, [m])
    K.ok("RSA-1024 PSS", c.rsa_init_verify_pss(ctx, SHA1, N(20), L.ba(n), L.ba(e)) == 0 and c.rsa_verify(ctx, L.ba(h), L.ba(s)) == 0)
    K.ok("RSA-1024 PSS, changed", c.rsa_verify(ctx, L.ba(h), L.ba(s[:-1] + bytes([s[-1] ^ 1]))) != 0)
    n, d, m, x = map(H, OAEP)
    K.ok("RSA-%d OAEP" % (8 * len(n)), c.rsa_init_decrypt_oaep(ctx, SHA1, None, L.ba(n), L.ba(d)) == 0 and L.call(c.rsa_decrypt, ctx, L.ba(x)) == m)
    K.ok("RSA-%d OAEP, changed" % (8 * len(n)), c.rsa_init_decrypt_oaep(ctx, SHA1, None, L.ba(n), L.ba(d)) == 0 and L.call(c.rsa_decrypt, ctx, L.ba(x[:-1] + bytes([x[-1] ^ 1]))) is None)
    c.rsa_free(ctx)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    ap.add_argument("--openssl", default="openssl")
    args = ap.parse_args()
    K, rnd = Check(args.lib, args.openssl), random.Random(1)
    with tempfile.TemporaryDirectory() as d: hashes(K, rnd, d)
    mac_order(K, rnd)
    ciphers(K, rnd)
    parameters(K, rnd)
    examples(K)
    print("passed %d, failed %d" % (K.passed, K.failed))
    return 1 if K.failed else 0

if __name__ == "__main__":
    sys.exit(main())
