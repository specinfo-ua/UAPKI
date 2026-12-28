#!/usr/bin/env python3
"""Boundary cases of DSTU 8961:2019 for dstu8961-edge.c, computed here from the text of the
standard and independently of dstu8961.c: only the hash function (DSTU 7564) and the generator
(DSTU 8845) are taken from the library, the scheme is written below by clauses 6 - 8.

    python3 dstu8961-edge-vectors.py LIBUAPKIC dstu8961.txt > dstu8961-edge.txt

The keys are those of the examples of the standard (dstu8961.txt).  Lines:

    D mode name expected E          Decrypt (7.3) of E, step by step
    K mode name expected Cc         DecodeKem (8.6) of Cc, step by step
    E mode name pk m b expected     Encrypt (7.2) with the given b
    C mode name b Cc SKey           CodeKem (8.4) with the given b and the key of the example

expected: OK:octets, FAIL, RETRY (step 17 of 7.2 does not take this b), ANY:octets where the
steps of 7.3 return octets for a string that Encrypt can never give (the test takes a refusal too).
A ciphertext that passes some checks of 7.3 and fails one is made by steps 12 - 22 of 7.2 from a
chosen buffer M and a chosen r.
"""
import ctypes, sys

lib = ctypes.CDLL(sys.argv[1])
lib.ba_alloc_from_uint8.restype = ctypes.c_void_p
lib.ba_alloc_from_uint8.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
lib.ba_get_buf_const.restype = ctypes.c_void_p
lib.ba_get_buf_const.argtypes = [ctypes.c_void_p]
lib.ba_free.argtypes = [ctypes.c_void_p]
lib.dstu7564_alloc.restype = ctypes.c_void_p
lib.dstu7564_init.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
lib.dstu7564_update.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
lib.dstu7564_final.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
lib.dstu7564_free.argtypes = [ctypes.c_void_p]
lib.dstu8845_alloc.restype = ctypes.c_void_p
lib.dstu8845_init.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
lib.dstu8845_crypt.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

def ba(data):
    return lib.ba_alloc_from_uint8(bytes(data), len(data))

def octets(p, n):
    return ctypes.string_at(lib.ba_get_buf_const(p), n)

def kupyna(data, n):
    ctx, src, out = lib.dstu7564_alloc(), ba(data), ctypes.c_void_p()
    assert lib.dstu7564_init(ctx, n) == 0 and (len(data) == 0 or lib.dstu7564_update(ctx, src) == 0)
    assert lib.dstu7564_final(ctx, ctypes.byref(out)) == 0
    h = octets(out, n)
    lib.ba_free(src); lib.ba_free(out); lib.dstu7564_free(ctx)
    return h

class Rand:
    """7.1.1: the sequence of DSTU 8845, the key and the vector are numbers written from the last
    octet, a 64-bit word of the sequence goes from its highest octet."""
    def __init__(self, key, iv):
        self.ctx, k, v, self.buf = lib.dstu8845_alloc(), ba(key[::-1]), ba(iv[::-1]), bytearray()
        assert lib.dstu8845_init(self.ctx, k, v) == 0
        lib.ba_free(k); lib.ba_free(v)
    def octet(self, at):
        while len(self.buf) <= at:
            word = ba(bytes(8))
            assert lib.dstu8845_crypt(self.ctx, word) == 0
            self.buf += octets(word, 8)[::-1]
            lib.ba_free(word)
        return self.buf[at]
    def drop(self, n):
        if n > 0:
            self.octet(n - 1)
            del self.buf[:n]

class Bits:
    """Numbers of the sequence from the given octet, the left bit first (6.4.2)."""
    def __init__(self, rnd, at):
        self.rnd, self.at, self.acc, self.have = rnd, at, 0, 0
    def get(self, width):
        while self.have < width:
            self.acc = (self.acc << 8) | self.rnd.octet(self.at)
            self.at += 1; self.have += 8
        self.have -= width
        return (self.acc >> self.have) & ((1 << width) - 1)

def to_bits(values, width):
    bits = "".join(format(v, "0%db" % width) for v in values)
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big") if bits else b""

def from_bits(os, width, count):
    bits = format(int.from_bytes(os, "big"), "0%db" % (8 * len(os))) if os else ""
    return [int(bits[i * width:(i + 1) * width], 2) for i in range(count)]

def trit(x):
    return (x + 1) % 3 - 1

class Mode:
    TABLE = {1: (881, 159, 7673, 256), 2: (1201, 192, 9227, 384), 3: (1471, 255, 12269, 512)}     # annex A
    OID = bytes([0, 0, 1])                                                                        # table 7.4
    M_KEM = bytes(c ^ 0xFF for c in b"IIT Encapsulate\0")

    def __init__(self, mode):
        self.n, self.t, self.q, lam = Mode.TABLE[mode]
        self.qbits, self.cbits = (self.q - 1).bit_length(), (self.n - 1).bit_length() + 1        # table 7.3
        self.lb = lam // 8
        self.buffer = (((self.n - 1) // 2) * 3 + 7) // 8
        self.max_msg = self.buffer - self.lb - 1
        self.enc = (self.qbits * self.n + 7) // 8
        self.mgf_len = (self.n + 3) // 4
        self.key_len = 32 if lam == 256 else 64
        self.c_len = 32 if lam == 256 else 64
        self.signs_len = (2 * self.t + 7) // 8
        self.r3_len = self.signs_len + (self.n + 15) // 16 * 2

    def centre(self, x):
        return x - self.q if x > self.q // 2 else x

    def prand(self, sdata):                             # 7.1.1, example 2
        return Rand(kupyna(sdata, self.key_len), kupyna(self.OID + sdata[-1:] + bytes(28), 32))

    def r3gen(self, rnd, count):                        # 7.1.2.2; what follows starts at (sigSize + indSize) / 8 * 8
        n, sig, need = self.n, count // 8, 2 * count
        used = (sig + (need * self.cbits + 7) // 8) // 8 * 8
        signs, index, a, i, top = Bits(rnd, 0), Bits(rnd, sig + 1), [0] * n, n - count, 1 << self.cbits
        while True:
            j = 0
            while i < n and j < need:
                ind = index.get(self.cbits); j += 1
                if ind < top - top % i:
                    ind %= i
                    a[i] = a[ind]
                    a[ind] = 1 if signs.get(1) else -1
                    i += 1
            if i == n:
                break
            need, index = 2 * (n - i), Bits(rnd, used)
            used += (need * self.cbits + 7) // 8
        rnd.drop(used)
        return a

    def bpgm(self, m, b, pk):                           # 7.4.1
        return self.r3gen(self.prand(self.OID + m + b + pk[:self.lb]), 2 * self.t)

    def mgf(self, seed):                                # 7.4.2
        rnd, a, at = self.prand(seed), [], 0
        while len(a) < self.n:
            number = rnd.octet(at); at += 1
            if number < 243:
                for _ in range(5):
                    a.append(trit(number % 3)); number //= 3
        return a[:self.n]

    def mul(self, a, small):                            # 6.2.3: a * small in R/q, x^n = x + 1
        n, acc = self.n, [0] * (2 * self.n)
        for i, s in enumerate(small):
            if s:
                acc[i:i + n] = [x + s * y for x, y in zip(acc[i:i + n], a)]
        for i in range(2 * n - 2, n - 1, -1):
            acc[i - n + 1] += acc[i]; acc[i - n] += acc[i]
        return [x % self.q for x in acc[:n]]

    def rqos(self, a):                                  # 6.3.3
        return to_bits(a, self.qbits)

    def osrq(self, os):                                 # 6.3.4: a number above q / 2 is the number minus q
        return [self.centre(v) % self.q for v in from_bits(os, self.qbits, self.n)]

    def rqos4(self, a):                                 # 6.3.5
        return to_bits([self.centre(x) & 3 for x in a], 2)

    def code3to2(self, os):                             # 6.3.6
        a = []
        for v in from_bits(os, 3, 8 * len(os) // 3):
            a += [trit(v // 3), trit(v % 3)]
        return (a + [0] * self.n)[:self.n]

    def code2to3(self, a):                              # 6.3.7; None for the pair -1, -1
        a = [x % 3 for x in a] + [0] * (len(a) % 2)
        groups = [3 * a[i] + a[i + 1] for i in range(0, len(a), 2)]
        return None if 8 in groups else to_bits(groups, 3)

    def r3os(self, a):                                  # 6.3.1
        return (to_bits([1 if x == 1 else 0 for x in a if x], 1).ljust(self.signs_len, b"\0")
                + to_bits([1 if x else 0 for x in a], 1).ljust(self.r3_len - self.signs_len, b"\0"))

    def osr3(self, os):                                 # 6.3.2
        signs, nz = Bits(None, 0), from_bits(os[self.signs_len:], 1, self.n)
        signs.acc, signs.have = int.from_bytes(os[:self.signs_len], "big"), 8 * self.signs_len
        return [(1 if signs.get(1) else -1) if x else 0 for x in nz]

    def weights_fit(self, a):                           # 7.2 steps 16, 17
        zeros = a.count(0)
        return self.n - zeros >= 2 * self.t and zeros >= self.t

    def finish(self, pk, mtrin, r):                     # 7.2 steps 12 - 22; None when step 17 refuses
        R = self.mul(self.osrq(pk), r)
        mask = self.mgf(self.rqos4(R))
        mp = [trit(x + y) for x, y in zip(mtrin, mask)]
        return self.rqos([(x + y) % self.q for x, y in zip(R, mp)]) if self.weights_fit(mp) else None

    def buffer_of(self, m, b):                          # 7.2 steps 6 - 8
        return (b + bytes([len(m)]) + m).ljust(self.buffer, b"\0")

    def encrypt(self, pk, m, b):                        # 7.2 with the given b; also r for CodeKem
        r = self.bpgm(m, b, pk)
        return self.finish(pk, self.code3to2(self.buffer_of(m, b)), r), r

    def decrypt(self, sk, E):                           # 7.3 step by step; the message and r' or None
        pk = sk[self.r3_len:]
        F, e = self.osr3(sk), self.osrq(E)
        a = [self.centre((x + 3 * y) % self.q) for x, y in zip(e, self.mul(e, F))]
        mp = [trit(x) for x in a]
        if not self.weights_fit(mp):
            return None
        Rp = [(x - y) % self.q for x, y in zip(e, mp)]
        mask = self.mgf(self.rqos4(Rp))
        M = self.code2to3([trit(x - y) for x, y in zip(mp, mask)])
        if M is None:
            return None
        b, m_len = M[:self.lb], M[self.lb]
        if m_len > self.max_msg:
            return None
        m = M[self.lb + 1:self.lb + 1 + m_len]
        if any(M[self.lb + 1 + m_len:self.buffer]):
            return None
        r = self.bpgm(m, b, pk)
        return (m, r) if self.mul(self.osrq(pk), r) == Rp else None

    def kem_hashes(self, r):                            # 8.4 steps 26 - 36
        os = self.r3os(r)
        if self.c_len == 32:
            h = kupyna(os, 64)
            return h[:32], h[32:]
        return kupyna(os + b"\1", 64), kupyna(os + b"\2", 64)[:self.lb]

    def encapsulate(self, pk, b, m_kem=None):           # 8.4 with the given b
        c, r = self.encrypt(pk, self.M_KEM if m_kem is None else m_kem, b)
        if c is None:
            return None
        C, skey = self.kem_hashes(r)
        return C + c, skey

    def decapsulate(self, sk, Cc):                      # 8.6 step by step; SKey of lambda / 8 octets or None
        made = self.decrypt(sk, Cc[self.c_len:])
        if made is None or made[0] != self.M_KEM:
            return None
        C, skey = self.kem_hashes(made[1])
        return skey if C == Cc[:self.c_len] else None

def hexs(os):
    return os.hex().upper() or "-"

def d_line(mode, name, m, sk, E, encryptable=True):
    made = m.decrypt(sk, E)
    print("D", mode, name, "FAIL" if made is None else ("OK:" if encryptable else "ANY:") + made[0].hex().upper(), hexs(E))
    sys.stdout.flush()
    return made

def k_line(mode, name, m, sk, Cc):
    skey = m.decapsulate(sk, Cc)
    print("K", mode, name, "FAIL" if skey is None else "OK:" + skey.hex().upper(), hexs(Cc))
    sys.stdout.flush()
    return skey

for text in open(sys.argv[2]):
    f = text.split()
    mode = int(f[0])
    pk, sk, msg, b, E, kb, Cc, skey = [bytes.fromhex(x) for x in f[2:10]]
    m = Mode(mode)

    # the examples of the standard by this code
    assert m.encrypt(pk, msg, b)[0] == E and m.decrypt(sk, E)[0] == msg
    made = m.encapsulate(pk, kb)
    assert made[0] == Cc and made[1][:len(skey)] == skey and m.decapsulate(sk, Cc) == made[1]

    b2 = bytes((17 * i + mode) & 0xFF for i in range(m.lb))

    # table 7.3: the longest message is bufferLenBytes - lambda / 8 - 1 octets
    longest = bytes((7 * i + 1) & 0xFF for i in range(m.max_msg - 1)) + b"\xA8"
    made, _ = m.encrypt(pk, longest, b2)
    assert made is not None
    d_line(mode, "longest-message-of-table-7.3", m, sk, made)
    made, _ = m.encrypt(pk, b"\xFF" * m.max_msg, b2)
    assert made is not None
    d_line(mode, "longest-message-of-ones", m, sk, made)

    # 7.3 step 16: the length octet is above maxMsgLenBytes
    M = bytearray(m.buffer_of(longest, b2)); M[m.lb] = m.max_msg + 1
    made = m.finish(pk, m.code3to2(bytes(M)), m.bpgm(longest, b2, pk))
    assert made is not None and d_line(mode, "length-above-the-longest", m, sk, made, False) is None

    # 7.3 step 20: not zero after the message
    short = b"edge"
    M = bytearray(m.buffer_of(short, b2)); M[m.buffer - 2] = 1
    made = m.finish(pk, m.code3to2(bytes(M)), m.bpgm(short, b2, pk))
    assert made is not None and d_line(mode, "not-zero-after-the-message", m, sk, made, False) is None

    # 7.3 step 11: the pair -1, -1 has no code
    mtrin = m.code3to2(m.buffer_of(short, b2)); mtrin[10] = mtrin[11] = -1
    made = m.finish(pk, mtrin, m.bpgm(short, b2, pk))
    assert made is not None and d_line(mode, "pair-without-a-code", m, sk, made, False) is None

    # 7.3 step 27: r is not the one of the message and b
    made = m.finish(pk, m.code3to2(m.buffer_of(short, b2)), m.bpgm(short, b, pk))
    assert made is not None and d_line(mode, "another-r", m, sk, made, False) is None

    # the last coefficient of e, one more and one less; a coefficient written as itself plus q;
    # a bit of the padding of the last octet
    e = from_bits(E, m.qbits, m.n)
    for name, delta in (("last-coefficient-plus-1", 1), ("last-coefficient-minus-1", -1)):
        e2 = list(e); e2[-1] = (e2[-1] + delta) % m.q
        d_line(mode, name, m, sk, to_bits(e2, m.qbits), False)
    at = next(i for i, v in enumerate(e) if v + m.q < (1 << m.qbits))
    e2 = list(e); e2[at] += m.q
    d_line(mode, "coefficient-plus-q", m, sk, to_bits(e2, m.qbits), False)
    assert m.qbits * m.n % 8
    d_line(mode, "padding-bit", m, sk, E[:-1] + bytes([E[-1] | 1]), False)
    d_line(mode, "zeros", m, sk, bytes(m.enc), False)
    d_line(mode, "ones", m, sk, b"\xFF" * m.enc, False)

    # 8.6: the message is not m_kem (steps 21, 23), C is not the one of r (step 45)
    for name, other in (("another-message", m.M_KEM[:-1] + b"\0"), ("shorter-message", m.M_KEM[:-1]),
                        ("longer-message", m.M_KEM + b"\0")):
        made = m.encapsulate(pk, b2, other)
        assert made is not None and k_line(mode, name, m, sk, made[0]) is None
    one, two = m.encapsulate(pk, b2), m.encapsulate(pk, b)
    assert one is not None and two is not None
    assert k_line(mode, "made-here", m, sk, one[0]) == one[1]
    assert k_line(mode, "C-of-another-r", m, sk, two[0][:m.c_len] + one[0][m.c_len:]) is None

    # 7.2, 8.4 with b of zeros and of ones
    for name, bx in (("b-of-zeros", bytes(m.lb)), ("b-of-ones", b"\xFF" * m.lb)):
        made, _ = m.encrypt(pk, b"", bx)
        print("E", mode, name, hexs(pk), "-", hexs(bx), "RETRY" if made is None else hexs(made))
        made = m.encapsulate(pk, bx)
        print("C", mode, name, hexs(bx), *(("RETRY", "-") if made is None else (hexs(made[0]), hexs(made[1]))))
    # 7.2 has no check of the public key; the library refuses the key of zeros: it would not protect the message
    print("E", mode, "public-key-of-zeros", hexs(bytes(m.enc)), hexs(short), hexs(b2), "BAD-KEY")
