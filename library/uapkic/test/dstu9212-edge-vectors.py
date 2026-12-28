#!/usr/bin/env python3
"""Boundary cases of DSTU 9212:2023 for dstu9212-edge.c, computed here from the text of the
standard and independently of dstu9212.c: only the hash function (DSTU 7564) and the generator
(DSTU 8845) are taken from the library, the signature scheme is written below by clauses 6 - 8.

    python3 dstu9212-edge-vectors.py LIBUAPKIC dstu9212.txt > dstu9212-edge.txt

A line: mode, name of the case, what ds_verify of clause 8.1 returns step by step (OK or FAIL;
ANY where 8.1 returns OK for a string that ds_sign of clause 7.1 can never give), the message,
the signature.  The keys are those of the examples of the standard (dstu9212.txt); with the
private key of an example a signature is made from a chosen masking vector y (steps 9 - 17 of
7.1), which is how a coefficient of z is put exactly on its bound.
"""
import ctypes, random, sys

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
lib.dstu9212_sign.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]

def ba(data):
    return lib.ba_alloc_from_uint8(bytes(data), len(data))

def octets(p, n):
    return ctypes.string_at(lib.ba_get_buf_const(p), n)

def kupyna(data, n):
    ctx, src, out = lib.dstu7564_alloc(), ba(data), ctypes.c_void_p()
    assert lib.dstu7564_init(ctx, n) == 0 and lib.dstu7564_update(ctx, src) == 0
    assert lib.dstu7564_final(ctx, ctypes.byref(out)) == 0
    h = octets(out, n)
    lib.ba_free(src); lib.ba_free(out); lib.dstu7564_free(ctx)
    return h

def hash_(data, n):
    """B.4: 48 octets are octets 8..55 of the 512-bit hash, 96 and 128 - the hash and its hash."""
    if n == 32:
        return kupyna(data, 32)
    h = kupyna(data, 64)
    return h[8:56] if n == 48 else h if n == 64 else h + kupyna(h, n - 64)

class Gen:
    """B.5.2.1: DSTU 8845 with the key hash(src || 0) and the vector hash32(src || 1)."""
    def __init__(self, src, key_len):
        key, iv = hash_(src + b"\0", key_len)[::-1], hash_(src + b"\1", 32)[::-1]
        self.ctx, k, v = lib.dstu8845_alloc(), ba(key), ba(iv)
        assert lib.dstu8845_init(self.ctx, k, v) == 0
        lib.ba_free(k); lib.ba_free(v)
    def read(self, n):
        buf = ba(bytes(n))
        assert lib.dstu8845_crypt(self.ctx, buf) == 0
        out = octets(buf, n)
        lib.ba_free(buf)
        return out

Q, G1, G2 = 8380417, 523776, 261888

class Mode:
    # annex A: n, k, l, eta, d, SEED_OCTETS, HASH_OCTETS, omega, wc, beta; then beta of the header of the example
    TABLE = {1: (256, 5, 4, 5, 14, 32, 32, 96, 60, 275, 275), 2: (256, 9, 8, 2, 14, 32, 64, 184, 60, 120, 144),
             3: (512, 7, 5, 5, 13, 48, 96, 286, 77, 62, 100), 4: (512, 9, 8, 2, 13, 64, 128, 368, 118, 74, 74)}
    def __init__(self, mode):
        (self.n, self.k, self.l, self.eta, self.d, self.seed, self.hash, self.omega, self.wc, self.beta,
            self.beta_example) = Mode.TABLE[mode]
        self.key_len = 32 if self.hash <= 64 else 64
        self.eta_bits = 4 if self.eta == 5 else 3
        self.hint_len = self.omega + self.k * (1 if self.n == 256 else 4)
        root, bits = (1753, 8) if self.n == 256 else (10730, 9)
        self.z = [pow(root, int(format(i, "0%db" % bits)[::-1], 2), Q) for i in range(self.n)]
        self.n_inv = pow(self.n, Q - 2, Q)

    def ntt(self, a):                                   # B.2.1.4.1
        a, f, g = list(a), 1, self.n // 2
        while g > 0:
            for s in range(0, self.n, 2 * g):
                zeta = self.z[f]; f += 1
                for j in range(s, s + g):
                    t = zeta * a[j + g] % Q
                    a[j + g] = (a[j] - t) % Q
                    a[j] = (a[j] + t) % Q
            g //= 2
        return a

    def intt(self, a):                                  # B.2.1.4.2
        a, f, g = list(a), self.n, 1
        while g < self.n:
            for s in range(0, self.n, 2 * g):
                f -= 1; zeta = Q - self.z[f]
                for j in range(s, s + g):
                    t = a[j]
                    a[j] = (t + a[j + g]) % Q
                    a[j + g] = zeta * (t - a[j + g]) % Q
            g *= 2
        return [x * self.n_inv % Q for x in a]

    def pack(self, a, bits, base=None):                 # 6.2.7.1, B.3.4: the first number in the lowest bits
        acc = 0
        for i, x in enumerate(a):
            acc |= (x if base is None else (base - x) % Q) << (bits * i)
        return acc.to_bytes(len(a) * bits // 8, "little")

    def unpack(self, os, bits, base=None):              # 6.2.7.2, B.3.4
        acc = int.from_bytes(os, "little")
        v = [(acc >> (bits * i)) & ((1 << bits) - 1) for i in range(self.n)]
        return v if base is None else [(base - x) % Q for x in v]

    def expand_a(self, rho):                            # 6.2.4, in the NTT form
        gen, a, buf, pos = Gen(rho, self.key_len), [], b"", 0
        for p in range(self.k * self.l):
            poly = []
            while len(poly) < self.n:
                if pos == len(buf):
                    buf, pos = gen.read(384), 0
                t = int.from_bytes(buf[pos:pos + 3], "little") & 0x7FFFFF
                pos += 3
                if t < Q:
                    poly.append(t)
            a.append(poly)
        return a

    def gen_c(self, seed):                              # 7.2.3
        n, h, olen_sign = self.n, self.n // 256, (self.wc + 7) // 8
        total = (n * self.wc // 128 + olen_sign + 127) // 128 * 128
        gen = Gen(seed, self.key_len)
        dest = gen.read(total)
        signs, pos, c = dest[:olen_sign], (olen_sign + h - 1) // h * h, [0] * n
        for bit, i in enumerate(range(n - self.wc, n)):
            r = n
            while r > i:
                if pos + h > total:
                    dest, total, pos = gen.read(128), 128, 0
                r = dest[pos] if h == 1 else (dest[pos] | dest[pos + 1] << 8) % n
                pos += h
            c[i] = c[r]
            c[r] = Q - 1 if (signs[bit >> 3] >> (bit & 7)) & 1 else 1
        return c

    def high_low(self, x):                              # 6.2.6 with base = 2 * gamma2
        low = x % (2 * G2)
        if low > G2:
            low -= 2 * G2
        if x - low != Q - 1:
            return (x - low) // (2 * G2), low
        return 0, low - 1

    def commit(self, mu, w1):                           # 7.2.2: four bits for a coefficient of w1
        return hash_(mu + b"".join(self.pack(p, 4) for p in w1), self.seed)

    def mu(self, pk, msg):                              # 7.1 step 3, 8.1 steps 4, 5
        return hash_(hash_(pk, self.hash) + msg, self.hash)

    def unpack_hints(self, os):                         # 7.2.6.3.2, step by step
        n, om, h = self.n, self.omega, [[0] * self.n for _ in range(self.k)]
        j = 0
        for i in range(self.k):
            if n == 256:
                parts = [(os[om + i], 0)]
            else:
                parts = [(os[om + 4 * i] + os[om + 4 * i + 1] * 256, 0), (os[om + 4 * i + 2] + os[om + 4 * i + 3] * 256, 256)]
            for cnt, shift in parts:
                while j < cnt:
                    h[i][os[j] + shift] = 1             # IndexError: the counter points past the string
                    j += 1
        return h

    def verify(self, pk, msg, ds):                      # 8.1 step by step: no check of the norm of z or of omega
        n, k, l = self.n, self.k, self.l
        if len(ds) != self.seed + l * n * 20 // 8 + self.hint_len:
            return False
        zlen, t1len = n * 20 // 8, n * (23 - self.d) // 8
        seed = ds[:self.seed]
        z = [self.ntt(self.unpack(ds[self.seed + i * zlen:self.seed + (i + 1) * zlen], 20, G1)) for i in range(l)]
        try:
            h = self.unpack_hints(ds[self.seed + l * zlen:])
        except IndexError:
            return False
        a, c = self.expand_a(pk[:self.seed]), self.ntt(self.gen_c(seed))
        w1 = []
        for i in range(k):
            t1 = self.unpack(pk[self.seed + i * t1len:self.seed + (i + 1) * t1len], 23 - self.d)
            t1 = self.ntt([x << self.d for x in t1])
            az = self.intt([(sum(a[i * l + j][x] * z[j][x] for j in range(l)) - c[x] * t1[x]) % Q for x in range(n)])
            row = []
            for x in range(n):
                hi, low = self.high_low(az[x])
                if h[i][x]:
                    hi = (hi + 1 if low > 0 else hi - 1) % 16
                row.append(hi)
            w1.append(row)
        return self.commit(self.mu(pk, msg), w1) == seed

    def centred(self, x):
        return x - Q if x > Q // 2 else x

    def sign_with_y(self, sk, mu, y, beta):
        """Steps 9 - 17 of 7.1 for the given y; the check of z (step 11) is left to the caller.
        Returns the signature and the largest |coefficient of z|, or None if steps 13 - 16 refuse."""
        n, k, l = self.n, self.k, self.l
        slen, t0len, off = n * self.eta_bits // 8, n * self.d // 8, 2 * self.seed + self.hash
        s1 = [self.ntt(self.unpack(sk[off + i * slen:off + (i + 1) * slen], self.eta_bits, self.eta)) for i in range(l)]
        off += l * slen
        s2 = [self.ntt(self.unpack(sk[off + i * slen:off + (i + 1) * slen], self.eta_bits, self.eta)) for i in range(k)]
        off += k * slen
        t0 = [self.ntt(self.unpack(sk[off + i * t0len:off + (i + 1) * t0len], self.d, 1 << (self.d - 1))) for i in range(k)]
        a, yh = self.expand_a(sk[:self.seed]), [self.ntt(p) for p in y]
        w = [self.intt([sum(a[i * l + j][x] * yh[j][x] for j in range(l)) % Q for x in range(n)]) for i in range(k)]
        w1 = [[self.high_low(x)[0] for x in p] for p in w]
        seed = self.commit(mu, w1)
        c = self.ntt(self.gen_c(seed))
        z = [[(u + v) % Q for u, v in zip(self.intt([c[x] * s1[i][x] % Q for x in range(n)]), y[i])] for i in range(l)]
        hints, total = [], 0
        for i in range(k):
            cs2 = self.intt([c[x] * s2[i][x] % Q for x in range(n)])
            ct0 = self.intt([c[x] * t0[i][x] % Q for x in range(n)])
            row = []
            for x in range(n):
                r = (w[i][x] - cs2[x]) % Q
                r1, r0 = self.high_low(r)
                if abs(r0) >= G2 - beta or abs(self.centred(ct0[x])) >= G2 or r1 != w1[i][x]:
                    return None
                row.append(1 if self.high_low((r + ct0[x]) % Q)[0] != r1 else 0)
            hints.append(row)
            total += sum(row)
        if total > self.omega:
            return None
        ds = seed + b"".join(self.pack(p, 20, G1) for p in z) + self.pack_hints(hints)
        return ds, max(abs(self.centred(x)) for p in z for x in p)

    def pack_hints(self, h):                            # 7.2.6.3.1
        os, t = bytearray(self.hint_len), 0
        for i in range(self.k):
            for half in range(self.n // 256):
                for j in range(256):
                    if h[i][256 * half + j]:
                        os[t] = j; t += 1
                if self.n == 256:
                    os[self.omega + i] = t
                else:
                    os[self.omega + 4 * i + 2 * half] = t % 256
                    os[self.omega + 4 * i + 2 * half + 1] = t // 256
        return bytes(os)

    def forge(self, sk, mu, target, beta, rng):
        """A signature whose largest |coefficient of z| is exactly target: one coefficient of y
        is put next to the target, the others far below it, until c * s1 brings it there."""
        while True:
            y = [[rng.randrange(-G1 // 4, G1 // 4) % Q for _ in range(self.n)] for _ in range(self.l)]
            y[0][0] = (target + rng.randrange(-3 * self.eta, 3 * self.eta + 1)) % Q
            made = self.sign_with_y(sk, mu, y, beta)
            if made is not None and made[1] == target:
                return made[0]

MSG = bytes.fromhex("61616100")
rng = random.Random(9212)

def line(mode, name, pk, msg, ds, m, valid=True):
    """valid: ds_sign of 7.1 can give this string.  ANY marks what 8.1 accepts though 7.1 never gives it."""
    ok = m.verify(pk, msg, ds)
    print(mode, name, ("OK" if valid else "ANY") if ok else "FAIL", msg.hex().upper() or "-", ds.hex().upper())
    sys.stdout.flush()
    return ok

def flip(ds, at, mask=1):
    out = bytearray(ds); out[at] ^= mask
    return bytes(out)

for text in open(sys.argv[2]):
    f = text.split()
    mode, pk, sk, ds = int(f[0]), bytes.fromhex(f[2]), bytes.fromhex(f[3]), bytes.fromhex(f[4])
    m = Mode(mode)
    zoff, hoff = m.seed, m.seed + m.l * m.n * 20 // 8
    hint = bytearray(ds[hoff:])
    used = hint[m.omega + m.k - 1] if m.n == 256 else hint[m.omega + 4 * m.k - 2] + 256 * hint[m.omega + 4 * m.k - 1]

    assert line(mode, "example", pk, MSG, ds, m)
    for name, at in (("seed-first", 0), ("seed-last", m.seed - 1), ("z-first", zoff), ("z-middle", (zoff + hoff) // 2),
                     ("z-last", hoff - 1), ("hint-first-index", hoff), ("hint-last-count", len(ds) - 1)):
        line(mode, "bit-" + name, pk, MSG, flip(ds, at), m, False)
    line(mode, "zeros", pk, MSG, bytes(len(ds)), m, False)
    line(mode, "ones", pk, MSG, b"\xff" * len(ds), m, False)

    # 7.2.6: a coefficient of z is in [-gamma1 + 1, gamma1], that is the written number is at most 2 * gamma1 - 1
    line(mode, "z-number-above-range", pk, MSG, ds[:zoff] + bytes([0xFF, 0xFF, ds[zoff + 2] | 0x0F]) + ds[zoff + 3:], m, False)

    # 7.2.6.3: the hints
    def with_hint(h):
        return ds[:hoff] + bytes(h)
    h = bytearray(hint); h[0], h[1] = h[1], h[0]                    # the first two columns of row 0 in the other order
    first_row = hint[m.omega] if m.n == 256 else hint[m.omega] + 256 * hint[m.omega + 1]
    assert first_row >= 2
    line(mode, "hint-columns-not-increasing", pk, MSG, with_hint(h), m, False)
    h = bytearray(hint); h[1] = h[0]                                # the same column twice
    line(mode, "hint-column-twice", pk, MSG, with_hint(h), m, False)
    h = bytearray(hint); h[0] ^= 1                                  # a hint at another column
    line(mode, "hint-other-column", pk, MSG, with_hint(h), m, False)
    if used < m.omega:
        h = bytearray(hint); h[m.omega - 1] = 1                     # not zero after the last column
        line(mode, "hint-padding-not-zero", pk, MSG, with_hint(h), m, False)
    h = bytearray(hint)                                             # more than omega ones: the last counter is omega + 1
    if m.n == 256:
        h[m.omega + m.k - 1] = m.omega + 1
    else:
        h[m.omega + 4 * m.k - 2], h[m.omega + 4 * m.k - 1] = (m.omega + 1) % 256, (m.omega + 1) // 256
    line(mode, "hint-more-than-omega", pk, MSG, with_hint(h), m, False)
    h = bytearray(hint)                                             # the counters go down
    if m.n == 256:
        h[m.omega + 1] = h[m.omega] - 1
    else:
        h[m.omega + 2] = h[m.omega] - 1; h[m.omega + 3] = h[m.omega + 1]
    line(mode, "hint-counters-decrease", pk, MSG, with_hint(h), m, False)
    h = bytearray(hint)                                             # one hint less: the last counter is one less
    if m.n == 256:
        h[m.omega + m.k - 1] -= 1
    else:
        h[m.omega + 4 * m.k - 2] -= 1
    h[used - 1] = 0
    line(mode, "hint-one-less", pk, MSG, with_hint(h), m, False)

    # 7.1 step 11, 7.2.4: the largest |coefficient of z| is less than gamma1 - beta
    mu = m.mu(pk, MSG)
    assert line(mode, "z-largest-allowed", pk, MSG, m.forge(sk, mu, G1 - m.beta_example - 1, m.beta_example, rng), m)
    if m.beta != m.beta_example:
        assert line(mode, "z-largest-allowed-annex-a", pk, MSG, m.forge(sk, mu, G1 - m.beta - 1, m.beta, rng), m)
    line(mode, "z-on-the-bound", pk, MSG, m.forge(sk, mu, G1 - m.beta, m.beta, rng), m, False)

    # 7.1 step 16: omega ones in h is allowed; such a signature is looked for with the library
    # and is checked here by 8.1 (mode 1 only: in the other modes omega is out of reach)
    if mode == 1:
        key = ba(sk)
        for i in range(200000):
            msg = b"omega %d" % i
            src, none, out = ba(msg), ba(b""), ctypes.c_void_p()
            assert lib.dstu9212_sign(mode, key, src, none, ctypes.byref(out)) == 0
            made = octets(out, len(ds))
            lib.ba_free(src); lib.ba_free(none); lib.ba_free(out)
            if made[-1] == m.omega:
                assert line(mode, "hint-omega-ones", pk, msg, made, m)
                break
        lib.ba_free(key)
