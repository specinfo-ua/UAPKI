#!/usr/bin/env python3
"""DSTU 7624:2014 (Kalyna) written straight from the text of the standard, independently of uapkic.

    python3 dstu7624-ref.py > dstu7624.txt

Implements clause 6 (the block transformation and the key schedule), clauses 7 - 15 (all the modes),
annex A (substitutions) and annex B (padding).  Before printing anything it reproduces the examples of
annex V kept in dstu7624-examples.txt, so a wrong line here cannot pass unnoticed.

A line of the output is nine fields, "-" stands for an absent one:

    mode  parameters  key  iv  authenticated-only data  data  result  mac  ok | bad

parameters: block (ecb, kw), q (cfb, gcm), block:q (cmac, gmac), q:Nmax (ccm); all in octets but Nmax.
bad      the input is damaged, decryption has to refuse it
mct-ecb  10000 encryptions in a row, each of the previous result
all-X    mode X for the first n octets of the data, every n up to the whole length; the result is SHA-256 of
         everything the mode gave (ciphertext, then mac, n after n)
sbox-X   mode X with the substitutions of the line "sbox"
"""
import hashlib, os

# annex A: pi0 .. pi3 (the same substitutions are printed in annex B of DSTU 8845:2019)
PI = [bytes.fromhex(s) for s in (
    "A8435F066B756C5971DF879517F0D809"
    "6DF31DCBC94D2CAF79E097FD6F4B4539"
    "3EDDA34FB4B69A0E1FBF15E149D293C6"
    "92729E61D163FAEEF419D5AD58A4BBA1"
    "DCF2833742E47A329CCCAB4A8F6E0427"
    "2EE7E25A9616232BC265660FBCA94741"
    "3448FCB76A88A55386F95BDB387BC31E"
    "2233242836C7B23B8E77BAF5149F0855"
    "9B4CFE605CDA1846CD7D21B03F1B89FF"
    "EB84693A9DD7D3706740B5DE5D3091B1"
    "781101E5006898A0C502A6742D0BA276"
    "B3BECEBDAEE98A311CECF19994AAF626"
    "2FEFE88C3503D47FFB05C15E90203D82"
    "F7EA0A0D7EF8501AC40757B83C62E3C8"
    "AC526410D0D9130C122951B9CFD6738D"
    "8154C0ED4E44A72A8525E6CA7C8B5680",

    "CEBBEB92EACB13C1E93AD6B2D29017F8"
    "421556B4651C8843C55C36BAF557678D"
    "31F664589EF422AA750F02B1DF6D734D"
    "7C262EF7085D443E9F14C8AE5410D8BC"
    "1A6B69F3BD33ABFAD19B684E169591EE"
    "4C638E5BCC3C19A181497BD96F3760CA"
    "E72B48FD9645FC41120D79E5898CE320"
    "30DCB76C4AB53F97D4622D06A4A5835F"
    "2ADAC9007EA255BF11D59CCF0E0A3D51"
    "7D931BFEC44709860B8F9D6A07B9B098"
    "1832714BEF3B70A0E440FFC3A9E678F9"
    "8B46801E38E1B8A8E00C23761D252405"
    "F16E94289A84E8A34F77D385E252F282"
    "507A2F7453B361AF3935DECD1F99ACAD"
    "722CDDD087BE5EA6EC04C60334FBDB59"
    "B6C201F05AEDA766217F8A27C7C029D7",

    "93D99AB5982245FCBA6ADF029FDC5159"
    "4A172BC294F4BBA362E471D4CD7016E1"
    "493CC0D85C9BAD8553A17AC82DE0D172"
    "A62CC4E37678B7B4093B0E414CDEB290"
    "25A5D7031100C32E92EF4E129D7DCB35"
    "10D54F9E4DA955C6D07B1897D336E648"
    "56818F77CC9CB9E2ACB82F15A47CDA38"
    "1E0B05D6146E6C7E66FDB1E560AF5E33"
    "87C9F05D6D3F888DC7F71DE9ECED8029"
    "27CF99A8500F3724283095D23E5B4083"
    "B369571F071C8ABC20EBCE8EABEE31A2"
    "73F9CA3A1AFB0DC1FEFAF26FBD96DD43"
    "52B608F3AEBE19893226B0EA4B648482"
    "6BF579BF015F75631B233D682A65E891"
    "F6FF1358F1470A7FC5A7E7615A064644"
    "4204A0DB398654AA8C34218BF80C7467",

    "688DCA4D734B4E2AD45226B3541E191F"
    "2203463D2D4A5383138AB7D52579F5BD"
    "582F0D02ED519E11F23E555ED1163C66"
    "705DF34540CCE8945608CE1A3AD2E1DF"
    "B5386E0EE5F4F986E94FD68523CF3299"
    "3114AEEEC848D330A19241B118C42C71"
    "724415FD37BE5FAA9B88D8AB899CFA60"
    "EABC620C24A6A8EC6720DB7C28DDAC5B"
    "347E10F17B8F63A0059A437721BF2709"
    "C39FB6D729C2EBC0A48B8C1DFBFFC1B2"
    "972EF865F67507044933E4D9B9D042C7"
    "6C90008E6F5001C5DA473FCD69A2E27A"
    "A7C6930F0A06E62B96A31CAF6A128439"
    "E7B082F7FE9D875C8135DEB4A5FC80EF"
    "CBBB6B76BA5A7D780B95E3AD74983B36"
    "646DDCF059A94C177F91B8C9571BE061")]

U = (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)            # 6.3.5
U_INV = (0xAD, 0x95, 0x76, 0xA8, 0x2F, 0x49, 0xD7, 0xCA)        # 6.4.5
POLY = {128: (7, 2, 1, 0), 256: (10, 5, 2, 0), 512: (8, 5, 2, 0)}   # clause 4
M64 = (1 << 64) - 1

def gf8(a, b):                                                  # GF(2^8), x^8 + x^4 + x^3 + x^2 + 1 (6.3.5)
    r = 0
    while b:
        if b & 1: r ^= a
        a = (a << 1) ^ (0x11D if a & 0x80 else 0)
        b >>= 1
    return r

def matrix(u):                                                  # MUL[i][x]: what octet x of row i adds to its column
    return [[sum(gf8(u[(i - r) % 8], x) << (8 * r) for r in range(8)) for x in range(256)] for i in range(8)]

MUL, MUL_INV = matrix(U), matrix(U_INV)

class Kalyna:
    """The state is a list of c columns, a column is a number, row 0 is its lowest octet (6.2)."""

    def __init__(self, key, block, pi=PI):
        self.block, self.c, k = block, block // 8, len(key) // 8
        self.t = {(2, 2): 10, (2, 4): 14, (4, 4): 14, (4, 8): 18, (8, 8): 18}[self.c, k]     # table 6.1
        self.shift = [i * block * 8 // 512 for i in range(8)]                               # 6.3.4
        self.sub = [[MUL[i][pi[i % 4][x]] for x in range(256)] for i in range(8)]           # 6.3.3 with 6.3.5
        self.inv_pi = [bytes(p.index(x) for x in range(256)) for p in pi]
        self.expand([int.from_bytes(key[i:i + 8], 'little') for i in range(0, len(key), 8)])

    def round(self, s):                                         # 6.3.3 - 6.3.5
        out = [0] * self.c
        for j in range(self.c):
            for i in range(8):
                out[(j + self.shift[i]) % self.c] ^= self.sub[i][s[j] >> (8 * i) & 0xFF]
        return out

    def unround(self, s):
        out = [0] * self.c
        for j in range(self.c):
            w = 0
            for i in range(8): w ^= MUL_INV[i][s[j] >> (8 * i) & 0xFF]
            for i in range(8): out[(j - self.shift[i]) % self.c] |= self.inv_pi[i % 4][w >> (8 * i) & 0xFF] << (8 * i)
        return out

    def expand(self, k):                                        # 6.5
        c, wide = self.c, len(k) != self.c
        ka, kw = k[:c], k[-c:]
        s = [(8 * self.block + 64 * len(k)) // 64 + 1] + [0] * (c - 1)
        s = self.round([a + b & M64 for a, b in zip(s, ka)])
        s = self.round([a ^ b for a, b in zip(s, kw)])
        kt = self.round([a + b & M64 for a, b in zip(s, ka)])
        n, bits = int.from_bytes(b''.join(w.to_bytes(8, 'little') for w in k), 'little'), 64 * len(k)
        self.keys = [None] * (self.t + 1)
        for i in range(0, self.t + 1, 2):
            r = [w + (0x0001000100010001 << i // 2) & M64 for w in kt]                      # phi_i (6.5.2)
            turn = 32 * i if not wide else 16 * i if i % 4 == 0 else 64 * (i // 4)
            x = (n >> turn % bits | n << bits - turn % bits) & (1 << bits) - 1
            x = [x >> 64 * j & M64 for j in range(len(k))]
            x = x[:c] if not wide or i % 4 == 0 else x[c:]
            s = self.round([a + b & M64 for a, b in zip(x, r)])
            s = self.round([a ^ b for a, b in zip(s, r)])
            self.keys[i] = [a + b & M64 for a, b in zip(s, r)]
        for i in range(1, self.t, 2):                           # 6.5.3: rotation by l/4 + 24 bits
            b = b''.join(w.to_bytes(8, 'little') for w in self.keys[i - 1])
            z = self.block // 4 + 3
            b = b[z:] + b[:z]
            self.keys[i] = [int.from_bytes(b[j:j + 8], 'little') for j in range(0, len(b), 8)]

    def enc(self, x):                                           # 6.3.1
        s = [int.from_bytes(x[i:i + 8], 'little') for i in range(0, self.block, 8)]
        s = [a + b & M64 for a, b in zip(s, self.keys[0])]
        for v in range(1, self.t): s = [a ^ b for a, b in zip(self.round(s), self.keys[v])]
        return b''.join((a + b & M64).to_bytes(8, 'little') for a, b in zip(self.round(s), self.keys[self.t]))

    def dec(self, x):                                           # 6.4.1
        s = [int.from_bytes(x[i:i + 8], 'little') for i in range(0, self.block, 8)]
        s = self.unround([a - b & M64 for a, b in zip(s, self.keys[self.t])])
        for v in range(self.t - 1, 0, -1): s = self.unround([a ^ b for a, b in zip(s, self.keys[v])])
        return b''.join((a - b & M64).to_bytes(8, 'little') for a, b in zip(s, self.keys[0]))

def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def cut(m, n): return [m[i:i + n] for i in range(0, len(m), n)]
def pad(m, n): return m + b'\x80' + bytes(-(len(m) + 1) % n)     # B.2

def gf_mul(a, b, n):                                            # GF(2^l), the lowest bit is the coefficient of x^0 (clause 4)
    l = 8 * n; f = sum(1 << e for e in POLY[l]); r = 0
    a, b = int.from_bytes(a, 'little'), int.from_bytes(b, 'little')
    while b:
        if b & 1: r ^= a
        a <<= 1
        if a >> l: a = a & (1 << l) - 1 ^ f
        b >>= 1
    return r.to_bytes(n, 'little')

def ecb(K, m): return b''.join(K.enc(x) for x in cut(m, K.block))

def ctr(K, s, m):                                               # 7.2: the lower half of s0 counts
    s0, h, out = K.enc(s), K.block // 2, b''
    for i, x in enumerate(cut(m, K.block), 1):
        n = (int.from_bytes(s0[:h], 'little') + i) % (1 << 8 * h)
        out += xor(x, K.enc(n.to_bytes(h, 'little') + s0[h:]))
    return out

def cfb(K, s, m, q):                                            # 8.2: c = m + R(g), g = T(L(g) || c)
    g, out = K.enc(s), b''
    for x in cut(m, q):
        c = xor(x, g[K.block - len(x):])
        out += c
        g = K.enc(g[:K.block - q] + c) if len(c) == q else None
    return out

def cmac(K, o, q, padded=False):                                # 9.2; padded: o is padded already
    n = K.block; c = bytes(n)
    if len(o) % n: o, padded = pad(o, n), True
    kd = K.enc(bytes([padded]) + bytes(n - 1))
    *blocks, last = cut(o, n)
    for x in blocks: c = K.enc(xor(c, x))
    return K.enc(xor(xor(c, last), kd))[:q]

def cbc(K, s, m):                                               # 10.2
    out = b''
    for x in cut(m, K.block): s = K.enc(xor(s, x)); out += s
    return out

def ofb(K, s, m):                                               # 11.2
    g, out = K.enc(s), b''
    for x in cut(m, K.block): out += xor(x, g); g = K.enc(g)
    return out

def ghash(K, o, c, q):                                          # 12.2, 12.5
    n = K.block; h = K.enc(bytes(n)); b = bytes(n)
    for part in (o, c):
        if len(part) % n: part = pad(part, n)
        for x in cut(part, n): b = gf_mul(xor(x, b), h, n)
    lens = (8 * len(o)).to_bytes(n // 2, 'little') + (8 * len(c)).to_bytes(n // 2, 'little')
    return K.enc(xor(b, lens))[:q]

def gcm(K, s, o, m, q): c = ctr(K, s, m); return c, ghash(K, o, c, q)

def ccm(K, s, o, m, q, nmax):                                   # 13.2, 13.3
    n = K.block; nb = (nmax - 3) // 8 + 1
    flags = (0x80 if o else 0) | {8: 2, 16: 3, 32: 4, 48: 5, 64: 6}[q] << 4 | nb - 1        # tables 13.2, 13.3
    g1 = s[:n - nb - 1] + len(m).to_bytes(nb, 'little') + bytes([flags])
    if o:
        b = bytes(n)
        for x in cut(g1 + (len(o).to_bytes(nb, 'little') + bytes((-len(o) - nb) % n)) + o, n): b = K.enc(xor(b, x))
    else:
        b = g1
    for x in cut(m if len(m) % n == 0 else pad(m, n), n): b = K.enc(xor(b, x))
    return ctr(K, s, m + b[:q]), b[:q]

def xts_tweaks(K, s):                                           # a^i * s0, i = 1, 2, ... (14.2)
    t = K.enc(s)
    while True:
        t = gf_mul(t, b'\x02' + bytes(K.block - 1), K.block)
        yield t

def xts(K, s, m):                                               # 14.2, 14.4
    n = K.block; tw = xts_tweaks(K, s); blocks = cut(m, n); out = []
    for x in blocks[:len(m) // n]: t = next(tw); out.append(xor(K.enc(xor(x, t)), t))
    if len(m) % n:
        r = len(m) % n; last = out.pop(); t = next(tw)
        out += [xor(K.enc(xor(blocks[-1] + last[r:], t)), t), last[:r]]
    return b''.join(out)

def kw(K, m):                                                   # 15.2, 15.4
    n = K.block; h = n // 2
    if len(m) % n: m = pad(m + (8 * len(m)).to_bytes(h, 'little'), n)
    b, *r = cut(m + bytes(n), h)
    for j in range(1, 6 * (len(r)) + 1):
        x = K.enc(b + r[0])
        r = r[1:] + [x[:h]]
        b = xor(x[h:], j.to_bytes(h, 'little'))
    return b + b''.join(r)

def kw_check(K, c):                                             # 15.3: is the last half of the block zero
    h = K.block // 2
    b, *r = cut(c, h)
    for j in range(6 * len(r), 0, -1):
        x = K.dec(r[-1] + xor(b, j.to_bytes(h, 'little')))
        b, r = x[:h], [x[h:]] + r[:-1]
    return b''.join([b] + r)[-K.block:] == bytes(K.block)

def hx(s): return b'' if s == '-' else bytes.fromhex(s)

def compute(mode, par, key, iv, o, m):
    p = [int(x) for x in par.split(':')] if par != '-' else []
    pi = PI
    if mode.startswith('sbox-'): mode, pi = mode[5:], PI[1:] + PI[:1]
    K = Kalyna(key, len(iv) or p[0], pi)
    if mode == 'ecb': return ecb(K, m), b''
    if mode == 'mct-ecb':
        for _ in range(10000): m = K.enc(m)
        return m, b''
    if mode == 'cbc': return cbc(K, iv, m), b''
    if mode == 'ctr': return ctr(K, iv, m), b''
    if mode == 'cfb': return cfb(K, iv, m, p[0]), b''
    if mode == 'ofb': return ofb(K, iv, m), b''
    if mode == 'cmac': return b'', cmac(K, m, p[1])
    if mode == 'cmac-padded': return b'', cmac(K, m, p[1], True)
    if mode == 'gmac': return b'', ghash(K, m, b'', p[1])
    if mode == 'gcm': return gcm(K, iv, o, m, p[0])
    if mode == 'ccm': return ccm(K, iv, o, m, *p)
    if mode == 'xts': return xts(K, iv, m), b''
    if mode == 'kw': return kw(K, m), b''
    raise ValueError(mode)

def rnd(label, n): return hashlib.shake_256(label.encode()).digest(n)     # test data: any, but always the same
def text(x): return x.hex().upper() or '-'

def line(mode, par, key, iv=b'', o=b'', m=b'', name=None):
    out, mac = compute(mode, str(par), key, iv, o, m)
    print(name or mode, par, text(key), text(iv), text(o), text(m), text(out), text(mac), 'ok')
    return out, mac

def every_length(mode, par, key, iv, m, first):
    s = hashlib.sha256()
    for n in range(first, len(m) + 1):
        for x in compute(mode, str(par), key, iv, m[:n] if mode in ('gcm', 'ccm') else b'', m[:n]): s.update(x)
    print('all-' + mode, par, text(key), text(iv), '-', text(m), s.hexdigest().upper(), '-', 'ok')

def bad(mode, par, key, iv, o, c, mac):
    K = Kalyna(key, len(iv) or par)
    if mode == 'gcm': wrong = ghash(K, o, c, par) != mac
    if mode == 'ccm':
        q, nmax = map(int, par.split(':'))
        m = ctr(K, iv, c)
        wrong = not m[-q:] == mac == ccm(K, iv, o, m[:-q], q, nmax)[1]
    if mode == 'kw': wrong = len(c) % par != 0 or len(c) < 2 * par or not kw_check(K, c)
    assert wrong
    print(mode, par, text(key), text(iv), text(o), text(c), '-', text(mac), 'bad')

def flip(x, i): i %= len(x); return x[:i] + bytes([x[i] ^ 1]) + x[i + 1:]
def bit(n, i): return bytes(0x80 >> i % 8 if j == i // 8 else 0 for j in range(n))

def main():
    for s in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dstu7624-examples.txt')):
        f = s.split()
        assert compute(f[0], f[1], *map(hx, f[2:6])) == (hx(f[6]), hx(f[7])), s

    print('sbox - - - -', text(b''.join(PI[1:] + PI[:1])), '- - ok')
    for b, k in ((16, 16), (16, 32), (32, 32), (32, 64), (64, 64)):
        name = '%d/%d ' % (b, k)
        key, iv, m = rnd(name + 'key', k), rnd(name + 'iv', b), rnd(name + 'data', 1024)
        K = Kalyna(key, b)
        qs = [q for q in (8, 16, 32, 48, 64) if q <= b]
        wrap = K.dec(b'\xFE' + b'\xFF' * (b // 2 - 1) + iv[b // 2:])       # the counter passes 2^(l/2) in the second block
        around = (1, b - 1, b, b + 1, 2 * b - 1, 2 * b, 2 * b + 1, 5 * b + 3)

        for i in range(0, 8 * k, 7): line('ecb', b, bit(k, i), m=bytes(b))
        for i in range(0, 8 * b, 7): line('ecb', b, bytes(k), m=bit(b, i))
        for x in (0, 255): line('ecb', b, bytes([x]) * k, m=bytes([x]) * b)
        for n in (1, 2, 3, 5, 10):
            line('ecb', b, key, m=m[:n * b])
            line('cbc', '-', key, iv, m=m[:n * b])
        line('mct-ecb', b, key, m=m[:b])
        for n in around:
            line('ctr', '-', key, iv, m=m[:n])
            line('ofb', '-', key, iv, m=m[:n])
            for q in (1, 8, 16, 32, 64):
                if q <= b: line('cfb', q, key, iv, m=m[:n])
            for q in qs: line('cmac', '%d:%d' % (b, q), key, m=m[:n])
            for q in (8, 13, b): line('gmac', '%d:%d' % (b, q), key, m=m[:n])
            if n >= b: line('xts', '-', key, iv, m=m[:n]); line('kw', b, key, m=m[:n])
        line('ctr', '-', key, wrap, m=m[:4 * b])
        for no, n in ((0, 1), (0, b), (1, b - 1), (b - 1, b + 1), (b, 2 * b), (b + 1, 2 * b + 1), (3 * b, 5 * b + 3)):
            for q in (8, 13, b): line('gcm', q, key, iv, m[512:512 + no], m[:n])
        line('gcm', b, key, wrap, m[512:520], m[:4 * b])
        for nmax in (8, 16, 32, 64):
            nb = nmax // 8
            for no, n in ((0, 1), (0, b), (1, b - 1), (b - nb, b + 1), (b - nb + 1, 2 * b), (b, 2 * b + 1), (2 * b + 3, 3 * b)):
                if n + no < 256 or nb > 1: line('ccm', '%d:%d' % (qs[nb % len(qs)], nmax), key, iv, m[512:512 + no], m[:n])
        for q in qs: line('ccm', '%d:32' % q, key, wrap, m[512:520], m[:4 * b])
        for mode, par, first in (('ctr', '-', 1), ('ofb', '-', 1), ('cfb', b, 1), ('cmac', '%d:%d' % (b, b), 1), ('gmac', '%d:%d' % (b, b), 1),
                                 ('gcm', b, 1), ('ccm', '%d:32' % b, 1), ('xts', '-', b), ('kw', b, b)):
            every_length(mode, par, key, b'' if mode in ('cmac', 'gmac', 'kw') else iv, m[:256], first)

        other = rnd(name + 'other key', k)
        for mode, par in (('gcm', b), ('gcm', 8), ('ccm', '%d:32' % b), ('ccm', '8:32')):
            for n in (1, b, 2 * b + 1):
                o = m[512:512 + n]
                c, mac = compute(mode, str(par), key, iv, o, m[:n])
                for x in (0, n // 2, -1): bad(mode, par, key, iv, o, flip(c, x), mac)
                for x in (0, -1):
                    bad(mode, par, key, iv, o, c, flip(mac, x))
                    bad(mode, par, key, iv, flip(o, x), c, mac)
                    if mode == 'ccm': bad(mode, par, key, flip(iv, x), o, c, mac)    # the mac of GCM does not depend on the iv (12.2)
                bad(mode, par, key, iv, o + b'\0', c, mac)
                bad(mode, par, key, iv, b'', c, mac)
                bad(mode, par, other, iv, o, c, mac)
                if n > 1: bad(mode, par, key, iv, o, c[:-1], mac)
        for n in (b, b + 1, 3 * b):
            c = kw(K, m[:n])
            for x in (0, b // 2, len(c) // 2, len(c) - b // 2, -1): bad('kw', b, key, b'', b'', flip(c, x), b'')
            bad('kw', b, other, b'', b'', c, b'')
            bad('kw', b, key, b'', b'', c[b:], b'')
            bad('kw', b, key, b'', b'', c[:-b], b'')
            bad('kw', b, key, b'', b'', c[:-1], b'')
            bad('kw', b, key, b'', b'', c + bytes(b), b'')
            bad('kw', b, key, b'', b'', c[b:] + c[:b], b'')

        for n in (b, 3 * b): line('sbox-ecb', b, key, m=m[:n])
        line('sbox-gcm', b, key, iv, m[512:520], m[:2 * b + 1])
        line('sbox-kw', b, key, m=m[:2 * b])

if __name__ == '__main__':
    main()
