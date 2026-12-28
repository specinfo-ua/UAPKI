#!/usr/bin/env python3
"""GOST 28147, the hash function of RFC 5831 (GOST 34.311) and the national key wrap, written straight from
the texts of RFC 5830, RFC 5831 and RFC 4357, independently of uapkic.

    python3 gost-ref.py > gost.txt

Before printing anything it reproduces the known examples kept in gost-examples.txt.

A line of the output is eight fields, "-" stands for an absent one:

    mode  s-box  key  iv  data  result  comment  ok | bad

mode: ecb, ctr, cfb, mac, hash, hmac, wrap (GOST28147Wrap), wrap7624 (Dstu7624Wrap); all-ctr, all-cfb,
all-mac, all-hash: the results for data[:0], data[:1] ... data[:len] one after another, given by their SHA-256;
mct: 10000 encryptions of a block one after another; mct-hash: 1000 hashes, each of the previous one.
s-box: number of the table in gost28147.h or the table itself (128 octets, K1 first).
iv of a hash is its starting vector.  For wrap the key is the key encryption key.
"""
import hashlib, hmac, importlib.util, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('dstu7624_ref', os.path.join(HERE, 'dstu7624-ref.py'))
dstu7624 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dstu7624)

def rfc4357(text):                                      # clause 11: 16 rows of eight digits, K1 ... K8
    d = [int(x, 16) for x in text.replace(' ', '')]
    return [d[j::8] for j in range(8)]

A = rfc4357("93EEB31B 67475ADA 3E6A1D2F 292C9C95 88BD8170 BA31D2AC 1FD3F06E 70890B08"
            "A5C0E786 42F245C2 E65B2943 FCA43459 CB0FC8F1 04787F37 DD15AEBD 519666E4")
SBOX = {
    # The long-term key No. 1 of the national instruction No. 114; the text of the instruction was not at
    # hand, the table is confirmed by the examples of the key wrap and of the hash below
    1: [[int(x, 16) for x in row] for row in (
        "A9D6EB45F13C7082", "80C4967B231F5EAD", "F658EBA4C037291D", "38D96BF025CA4E17",
        "F8E9720DC615B43A", "28975F0BC1DEA364", "38B564EA2C179FD0", "123E6DB8FAC57904")],
    11: rfc4357("4E5764D1 AB8DCBBF 941A7A4D 2CD11010 D6A05735 8D38F2F7 0F49D15A EA2F8D94"
                "62EE4309 B3F4A6A2 18C698E3 C17CE57E 706B0966 F7023C8B 5595BF28 39B32ECC"),
    12: rfc4357("4CDE389C 2989EFB6 FFEB56C5 5EC29B02 9875613B 113F8960 03970C79 8AA1D55D"
                "E210AD43 375DB38E B42C77E7 CD46CAFA D66A201F 70F41EA4 AB03F221 65B844D8"),
    13: A,
    14: rfc4357("80E72850 41C57324 B200C2AB 1AADF6BE 349B9498 5D265D13 05D1AEC7 9CB2BB31"
                "29731C7A E75A4142 A38C07D9 CFFFDF06 DB346A6F 686E80FD 7619E985 FE4835EC"),
    15: rfc4357("10838CA7 B126D994 C750BB60 2D010185 9B4548DA D49D5EE2 05FA122F F2A8240E"
                "483B97FC 5E723336 8FC9C651 ECD7E5BB A96E6A4D 7AEFF019 661CAFC3 33B47D78"),
    16: rfc4357("FB110831 C6C5C00A 23BE8F66 A40C93F8 6CFAD21F 4FE725EB 5E60AE90 025DBB24"
                "77A671DC 9DD23A83 E84B64C5 D0845749 15994CB7 BA33E9AD 897FFD52 3128167E"),
    17: rfc4357("A57477D1 4FFA66E3 54C7424A 60ECB419 82909D75 1D4FC90B 3B122F54 7908A0AF"
                "D13E1A38 C7B181C6 E6560587 0325EBFE 9C6DF86D 2EABDE20 BA893C92 F8D353BC"),
    18: A[::-1],                                        # CryptoPro-A with the rows in the opposite order
}

M32 = 0xFFFFFFFF
def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))
def cut(m, n): return [m[i:i + n] for i in range(0, len(m), n)]
def pair(b): return int.from_bytes(b[:4], 'little'), int.from_bytes(b[4:], 'little')
def octets(a, b): return a.to_bytes(4, 'little') + b.to_bytes(4, 'little')

class Gost:                                             # RFC 5830
    def __init__(self, key, k):
        self.x, self.k = [int.from_bytes(key[i:i + 4], 'little') for i in range(0, 32, 4)], k

    def rounds(self, block, order):                     # 5.1; returns N1, N2
        a, b = pair(block)
        for j in order:
            s = a + self.x[j] & M32
            s = sum(self.k[i][s >> 4 * i & 15] << 4 * i for i in range(8))      # K, then R
            a, b = b ^ (s << 11 | s >> 21) & M32, a
        return a, b

    def enc(self, block):                               # the last round does not exchange N1 and N2
        a, b = self.rounds(block, [*range(8)] * 3 + [*range(7, -1, -1)])
        return octets(b, a)

    def dec(self, block):                               # 5.2
        a, b = self.rounds(block, [*range(8)] + [*range(7, -1, -1)] * 3)
        return octets(b, a)

    def ecb(self, m): return b''.join(self.enc(x) for x in cut(m, 8))
    def unecb(self, m): return b''.join(self.dec(x) for x in cut(m, 8))

    def ctr(self, s, m):                                # 6.1
        y, z = pair(self.enc(s))
        out = b''
        for x in cut(m, 8):
            y = y + 0x01010101 & M32                    # CM3 with C2
            z += 0x01010104                             # CM4 with C1: modulo 2^32 - 1
            if z > M32: z -= M32
            out += xor(x, self.enc(octets(y, z)))
        return out

    def cfb(self, s, m):                                # 7.1
        out = b''
        for x in cut(m, 8):
            s = xor(x, self.enc(s))
            out += s
        return out

    def uncfb(self, s, m):                              # 7.2
        out = b''
        for x in cut(m, 8):
            out += xor(x, self.enc(s))
            s = x
        return out

    def mac(self, m):                                   # 8: 16 rounds, l = 32
        n = bytes(8)
        for x in cut(m, 8): n = octets(*self.rounds(xor(n, x.ljust(8, b'\0')), [*range(8)] * 2))
        return n[:4]

# RFC 5831; a vector is a number, the lowest bit is b[1]; octets come in the order of the lowest first
C = (0, 0, int("FF00FFFF000000FFFF0000FF00FFFF0000FF00FF00FF00FFFF00FF00FF00FF00", 16), 0)
M64, M256 = (1 << 64) - 1, (1 << 256) - 1

def tr_a(x):                                            # A(X) = (x1 xor x2) || x4 || x3 || x2
    return ((x & M64) ^ (x >> 64 & M64)) << 192 | x >> 64

def tr_p(x):                                            # P: xi[phi(i + 1 + 4 (k - 1))] = 8 i + k
    b, out = x.to_bytes(32, 'little'), bytearray(32)
    for i in range(4):
        for k in range(1, 9): out[i + 4 * (k - 1)] = b[8 * i + k - 1]
    return bytes(out)

def psi(x, n):                                          # PSI applied n times
    for _ in range(n):
        e = [x >> 16 * i & 0xFFFF for i in range(16)]
        x = (e[0] ^ e[1] ^ e[2] ^ e[3] ^ e[12] ^ e[15]) << 240 | x >> 16
    return x

def chi(m, h, k):                                       # 5: the step function
    u, v, keys = h, m, []
    for i in range(4):                                  # 5.1
        if i: u, v = tr_a(u) ^ C[i], tr_a(tr_a(v))
        keys.append(tr_p(u ^ v))
    s = b''.join(Gost(q, k).enc(x) for q, x in zip(keys, cut(h.to_bytes(32, 'little'), 8)))    # 5.2
    return psi(h ^ psi(m ^ psi(int.from_bytes(s, 'little'), 12), 1), 61)                        # 5.3

def digest(m, k, h0=bytes(32)):                         # 6
    h, sigma, l = int.from_bytes(h0, 'little'), 0, 0
    while len(m) > 32:
        x, m = int.from_bytes(m[:32], 'little'), m[32:]
        h, l, sigma = chi(x, h, k), l + 256, sigma + x & M256
    x = int.from_bytes(m, 'little')
    l, sigma = l + 8 * len(m), sigma + x & M256
    for y in (x, l, sigma): h = chi(y, h, k)
    return h.to_bytes(32, 'little')

def mac_hash(key, m, k):                                # RFC 4357, 3: HMAC with B = 32, L = 32
    if len(key) > 32: key = digest(key, k)
    key = key.ljust(32, b'\0')
    return digest(bytes(x ^ 0x5C for x in key) + digest(bytes(x ^ 0x36 for x in key) + m, k), k)

# The national key wrap: CFB of iv | CFB(key | mac), the octets turned round between the two
WRAP_IV = bytes.fromhex("4ADDA22C79E82105")
WRAP7624_IV = bytes.fromhex("6973271D6E611D06616715046C65504C2020004F6D68011F65610C0C73734714")

def wrap(kek, iv, key, k):
    g = Gost(kek, k)
    return g.cfb(WRAP_IV, (iv + g.cfb(iv, key + g.mac(key)))[::-1])

def wrap7624(kek, iv, key):
    g = dstu7624.Kalyna(kek, 32)
    return dstu7624.cfb(g, WRAP7624_IV, (iv + dstu7624.cfb(g, iv, key + dstu7624.cmac(g, key, 32), 32))[::-1], 32)

def compute(mode, k, key, iv, m):
    if mode == 'ecb': return Gost(key, k).ecb(m)
    if mode == 'ctr': return Gost(key, k).ctr(iv, m)
    if mode == 'cfb': return Gost(key, k).cfb(iv, m)
    if mode == 'mac': return Gost(key, k).mac(m)
    if mode == 'hash': return digest(m, k, iv or bytes(32))
    if mode == 'hmac': return mac_hash(key, m, k)
    if mode == 'wrap': return wrap(key, iv, m, k)
    if mode == 'wrap7624': return wrap7624(key, iv, m)
    if mode.startswith('all-'):
        return hashlib.sha256(b''.join(compute(mode[4:], k, key, iv, m[:n]) for n in range(len(m) + 1))).digest()
    if mode == 'mct':
        g = Gost(key, k)
        for _ in range(10000): m = g.enc(m)
        return m
    if mode == 'mct-hash':
        for _ in range(1000): m = digest(m, k)
        return m
    raise ValueError(mode)

def table(name):
    if len(name) < 3: return SBOX[int(name)]
    b = bytes.fromhex(name)
    return [list(b[16 * i:16 * i + 16]) for i in range(8)]

def out(mode, s, key, iv, m, r, note, verdict='ok'):
    print(mode, s, *((x.hex().upper() or '-') for x in (key, iv, m, r)), note, verdict)

def main():
    seen = 0
    for n, line in enumerate(open(os.path.join(HERE, 'gost-examples.txt'), encoding='utf-8'), 1):
        if line.startswith('#') or not line.strip(): continue
        mode, s, *f, note, verdict = line.split()
        key, iv, m, r = (b'' if x == '-' else bytes.fromhex(x) for x in f)
        if compute(mode, table(s), key, iv, m) != r: sys.exit('gost-examples.txt, line %d: %s does not match' % (n, note))
        seen += 1
    print('%d examples reproduced' % seen, file=sys.stderr)

    rnd = random.Random(28147)
    rb = rnd.randbytes
    custom = ''.join('%02X' % x for _ in range(8) for x in rnd.sample(range(16), 16))
    def vec(mode, s, key, iv, m, note): out(mode, s, key, iv, m, compute(mode, table(str(s)), key, iv, m), note)

    zero, ones, k0 = bytes(8), b'\xFF' * 8, bytes(32)
    for i in range(0, 256): vec('ecb', 1, (1 << i).to_bytes(32, 'big'), b'', zero, 'variable-key')
    for i in range(0, 64): vec('ecb', 1, k0, b'', (1 << i).to_bytes(8, 'big'), 'variable-text')
    for s in [*SBOX, custom]:
        for i in range(1, 9): vec('ecb', s, rb(32), b'', rb(8 * i), 'random')
        vec('mct', s, rb(32), b'', rb(8), 'monte-carlo')
        for mode in ('ctr', 'cfb', 'mac'):
            for n in (1, 7, 8, 9, 16, 23, 24, 25, 40, 64, 77): vec(mode, s, rb(32), b'' if mode == 'mac' else rb(8), rb(n), 'random')
        if s == custom: continue                        # the library hashes with the numbered tables only
        for n in (0, 1, 31, 32, 33, 63, 64, 65, 200): vec('hash', s, b'', b'', rb(n), 'random')
        vec('mct-hash', s, b'', b'', rb(32), 'monte-carlo')
    for mode in ('ctr', 'cfb', 'mac'): vec('all-' + mode, 1, rb(32), b'' if mode == 'mac' else rb(8), rb(200), 'every-length')
    vec('all-hash', 1, b'', b'', rb(200), 'every-length')
    vec('all-hash', 11, b'', b'', rb(200), 'every-length')
    # the counter: the two adders before and after their moduli
    for y in (M32, M32 - 0x01010101, M32 - 0x01010100, 0):
        for z in (M32, M32 - 1, M32 - 0x01010104, M32 - 0x01010103, M32 - 0x01010105, M32 - 2 * 0x01010104, 0):
            key = rb(32)
            vec('ctr', 1, key, Gost(key, SBOX[1]).dec(octets(y, z)), rb(80), 'counter-overflow')
    # the hash: the carry of the sum through all the octets, a starting vector, a length over 16 bits
    vec('hash', 1, b'', b'', b'\xFF' * 96, 'sum-carry')
    vec('hash', 1, b'', b'', b'\xFF' * 32 + b'\x01' + bytes(31), 'sum-carry')
    vec('hash', 1, b'', b'', b'\xFF' * 32 + b'\x01', 'sum-carry')
    vec('hash', 1, b'', b'', bytes(8192), 'long')
    vec('hash', 1, b'', b'', bytes(8191), 'long')
    for n in (0, 5, 32, 100): vec('hash', 11, b'', rb(32), rb(n), 'starting-vector')
    for n in (1, 31, 32, 33, 64, 100):
        for m in (0, 1, 32, 65): vec('hmac', 1, rb(n), b'', rb(m), 'random')
    for s in (1, custom):
        for _ in range(8): vec('wrap', s, rb(32), rb(8), rb(32), 'random')
    for n in (32, 32, 32, 32, 32, 64, 64, 64): vec('wrap7624', 1, rb(n), rb(32), rb(32), 'random')
    # refused: every octet of a wrapped key changed, a wrong length, the fixed iv put in front
    for mode, iv_len, fixed in (('wrap', 8, WRAP_IV), ('wrap7624', 32, WRAP7624_IV)):
        kek, r = rb(32), None
        r = compute(mode, SBOX[1], kek, rb(iv_len), rb(32))
        for i in range(len(r)):
            b = bytearray(r); b[i] ^= 1 << rnd.randrange(8)
            out(mode, 1, kek, b'', b'', bytes(b), 'changed', 'bad')
        for b, note in ((r[:-1], 'short'), (r[1:], 'short'), (r + b'\0', 'long'), (r + bytes(iv_len), 'long'),
                        (fixed + r, 'fixed-iv-in-front'), (r[:iv_len], 'short'), (b'', 'empty')):
            out(mode, 1, kek, b'', b'', b, note, 'bad')
        out(mode, 1, rb(32), b'', b'', r, 'other-key', 'bad')

if __name__ == '__main__': main()
