#!/usr/bin/env python3
"""
RSASSA-PSS: довжина солі в підписі, який створює бібліотека.

FIPS 186-5, 5.4 (g): довжина солі sLen задовольняє 0 <= sLen <= hLen, де hLen - довжина геш-значення. Бібліотека бере
sLen = hLen, а для модуля, у який така сіль не вміщається, - найдовшу можливу (RFC 8017, 9.1.1: emLen >= hLen + sLen + 2).
Довжину тут визначено з самого підпису, як велить той самий підпункт для перевірки: підпис підноситься до степеня e,
з EM знімається маска MGF1 (RFC 8017, 9.1.2), сіль - октети після першого ненульового октета DB (0x01).

    python3 crosscheck-pss-salt.py --lib <libuapkic>

Код завершення 0, якщо немає жодної розбіжності.
"""
import argparse, hashlib, os, random, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "acvp"))
from acvp import Lib, P

#  Номери геш-функцій бібліотеки (HashAlg) і їхні назви в hashlib
HASHES = ((5, "sha1"), (6, "sha224"), (7, "sha256"), (8, "sha384"), (9, "sha512"),
          (10, "sha3_224"), (11, "sha3_256"), (12, "sha3_384"), (13, "sha3_512"))

def is_prime(n, rnd):
    if any(n % p == 0 for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)): return False
    r, s = n - 1, 0
    while r % 2 == 0: r //= 2; s += 1
    for _ in range(40):
        x = pow(rnd.randrange(2, n - 1), r, n)
        if x in (1, n - 1): continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True

def rsa_key(bits, rnd):
    """Ключ лише для цієї перевірки: (n, e, d)."""
    e = 65537
    def prime():
        while True:
            p = rnd.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if p % e != 1 and is_prime(p, rnd): return p
    p, q = prime(), prime()
    while q == p: q = prime()
    return p * q, e, pow(e, -1, (p - 1) * (q - 1))

def salt_length(sig, n, e, name):
    """Довжина солі в підписі (RFC 8017, 9.1.2, кроки 4 - 10); None, якщо EM складено не так."""
    h = lambda x: hashlib.new(name, x).digest()
    hlen, em_bits = len(h(b"")), n.bit_length() - 1
    em = pow(int.from_bytes(sig, "big"), e, n).to_bytes((em_bits + 7) // 8, "big")
    if em[-1] != 0xBC: return None
    masked, H = em[:-hlen - 1], em[-hlen - 1:-1]
    mask = b"".join(h(H + i.to_bytes(4, "big")) for i in range(len(masked) // hlen + 1))
    db = bytearray(a ^ b for a, b in zip(masked, mask))
    db[0] &= 0xFF >> (8 * len(em) - em_bits)
    ps = len(db) - len(bytes(db).lstrip(b"\0"))
    return len(db) - ps - 1 if ps < len(db) and db[ps] == 1 else None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True)
    args = ap.parse_args()
    L = Lib(args.lib); c = L.c
    rnd = random.Random(186)
    passed = failed = 0
    for bits in (1024, 2048):
        n, e, d = rsa_key(bits, rnd)
        nb, db = (x.to_bytes((x.bit_length() + 7) // 8, "big") for x in (n, d))
        em_len = (bits - 1 + 7) // 8
        for alg, name in HASHES:
            hlen = hashlib.new(name).digest_size
            digest = hashlib.new(name, b"UAPKI cross-check").digest()
            ctx = P(c.rsa_alloc())
            r = c.rsa_init_sign_pss(ctx, alg, L.ba(nb), L.ba(db))
            sig = L.call(c.rsa_sign, ctx, L.ba(digest)) if r == 0 else None
            c.rsa_free(ctx)
            slen = salt_length(sig, n, e, name) if sig else None
            ok = slen == min(hlen, em_len - hlen - 2)
            passed += ok; failed += not ok
            if not ok: print("FAIL  RSA-%d, %s: the salt has %s octets, the hash %d" % (bits, name, slen, hlen))
    print("passed %d, failed %d" % (passed, failed))
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
