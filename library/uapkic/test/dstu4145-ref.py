#!/usr/bin/env python3
"""
ДСТУ 4145-2002 у поліноміальному базисі, записаний прямо з тексту стандарту, незалежно від бібліотеки:
поле (В.3), точки кривої (В.8), слід і напівслід (6.5, 6.6), квадратне рівняння (6.7), стискання й
відновлення точки (6.9, 6.10), перетворення геш-коду та елемента поля (5.9, 5.8), ключі (9), підпис (11, 12),
перевіряння (13), перевіряння відкритого ключа (10.1).

    python3 dstu4145-ref.py vectors > dstu4145-edge.txt     граничні випадки для dstu4145-edge.c
    dstu4145-edge dstu4145-edge.txt | python3 dstu4145-ref.py check
                                                            підписи, які зробила бібліотека, перевіряє цей файл

Спершу програма перевіряє саму себе на прикладі Б.1 стандарту й на кривих додатка Г (n просте, nP = O).
Числа у файлі векторів - шістнадцяткові, старший розряд зліва, як у стандарті.
"""
import random, sys

#  таблиця 1: степені членів примітивного многочлена; таблиця Г.1: A, B, n
CURVES = {
    163: ((7, 6, 3), 1, 0x5FF6108462A2DC8210AB403925E638A19C1455D21, 0x400000000000000000002BEC12BE2262D39BCF14D),
    167: ((6,), 1, 0x6EE3CEEB230811759F20518A0930F1A4315A827DAC, 0x3FFFFFFFFFFFFFFFFFFFFFB12EBCC7D7F29FF7701F),
    173: ((10, 2, 1), 0, 0x108576C80499DB2FC16EDDF6853BBB278F6B6FB437D9, 0x800000000000000000000189B4E67606E3825BB2831),
    233: ((9, 4, 1), 1, 0x06973B15095675534C7CF7E64A21BD54EF5DD3B8A0326AA936ECE454D2C, 0x1000000000000000000000000000013E974E72F8A6922031D2603CFE0D7),
    257: ((12,), 0, 0x1CEF494720115657E18F938D7A7942394FF9425C1458C57861F9EEA6ADBE3BE10, 0x800000000000000000000000000000006759213AF182E987D3E17714907D470D),
    431: ((5, 3, 1), 1, 0x03CE10490F6A708FC26DFE8C3D27C4F94E690134D5BFF988D8D28AAEAEDE975936C66BAC536B18AE2DC312CA493117DAA469C640CAF3,
          0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBA3175458009A8C0A724F02F81AA8A1FCBAF80D90C7A95110504CF),
}
#  приклад Б.1
B1 = dict(P=(0x72D867F93A93AC27DF9FF01AFFE74885C8C540420, 0x0224A9C3947852B97C5599D5F4AB81122ADC3FD9B),
          d=0x183F60FDF7951FF47D67193F8D073790C1C9B5A3E,
          Q=(0x057DE7FDE023FF929CB6AC785CE4B79CF64ABDC2DA, 0x3E85444324BCF06AD85ABF6AD7B5F34770532B9AA),
          H=0x09C9C44277910C9AAEE486883A2EB95B7180166DDF73532EEB76EDAEF52247FF,
          h=0x03A2EB95B7180166DDF73532EEB76EDAEF52247FF,
          e=0x1025E40BD97DB012B7A1D79DE8E12932D247F61C6,
          r=0x274EA2C0CAA014A0D80A424F59ADE7A93068D08A7, s=0x2100D86957331832B8E8C230F5BD6A332B3615ACA)

class Curve:
    def __init__(self, m):
        ks, self.A, self.B, self.n = CURVES[m]
        self.m, self.ks = m, ks
        self.f = (1 << m) | 1
        for k in ks: self.f |= 1 << k
        self.P = None

    #  В.3: множення многочленів і зведення за модулем примітивного многочлена
    def mul(self, a, b):
        r = 0
        while b:
            if b & 1: r ^= a
            a <<= 1; b >>= 1
        for i in range(r.bit_length() - 1, self.m - 1, -1):
            if r >> i & 1: r ^= self.f << (i - self.m)
        return r
    def sqr(self, a): return self.mul(a, a)
    def inv(self, c):
        #  узагальнений алгоритм Евкліда (В.3)
        u, v, g1, g2 = c, self.f, 1, 0
        while u != 1:
            j = u.bit_length() - v.bit_length()
            if j < 0: u, v, g1, g2, j = v, u, g2, g1, -j
            u ^= v << j; g1 ^= g2 << j
        return g1
    def tr(self, x):                                   #  6.5
        t = x
        for _ in range(self.m - 1): t = self.sqr(t) ^ x
        return t
    def htr(self, x):                                  #  6.6
        t = x
        for _ in range((self.m - 1) // 2): t = self.sqr(self.sqr(t)) ^ x
        return t
    def sqrt(self, w):
        for _ in range(self.m - 1): w = self.sqr(w)
        return w
    def quadratic(self, u, w):
        """6.7: z^2 + uz = w; розв'язок або None"""
        if u == 0: return self.sqrt(w)
        if w == 0: return 0
        v = self.mul(w, self.sqr(self.inv(u)))
        if self.tr(v) == 1: return None
        return self.mul(self.htr(v), u)

    #  В.8: точки; O - це None
    def on_curve(self, P):
        x, y = P
        return self.sqr(y) ^ self.mul(x, y) == self.mul(self.sqr(x), x) ^ (self.sqr(x) if self.A else 0) ^ self.B
    def neg(self, P): return None if P is None else (P[0], P[0] ^ P[1])
    def add(self, P, Q):
        if P is None: return Q
        if Q is None: return P
        if P == Q: return self.dbl(P)
        if P == self.neg(Q): return None
        l = self.mul(P[1] ^ Q[1], self.inv(P[0] ^ Q[0]))
        x = self.sqr(l) ^ l ^ P[0] ^ Q[0] ^ self.A
        return (x, self.mul(l, P[0] ^ x) ^ x ^ P[1])
    def dbl(self, P):
        if P is None or P[0] == 0: return None
        x = self.sqr(P[0]) ^ self.mul(self.B, self.inv(self.sqr(P[0])))
        return (x, self.sqr(P[0]) ^ self.mul(P[0] ^ self.mul(P[1], self.inv(P[0])), x) ^ x)
    def times(self, k, P):
        Q = None
        for i in range(k.bit_length() - 1, -1, -1):
            Q = self.dbl(Q)
            if k >> i & 1: Q = self.add(Q, P)
        return Q
    def random_point(self, rnd):                       #  6.8
        while True:
            u = rnd.getrandbits(self.m)
            z = self.quadratic(u, self.mul(self.sqr(u), u) ^ (self.sqr(u) if self.A else 0) ^ self.B) if u else None
            if z is not None: return (u, z)
    def base_point(self, rnd):
        #  7.3 бере випадкові точки, доки nP = O; тут випадкова точка множиться на кофактор - те саме
        cof = 2 if self.A else 4
        while True:
            P = self.times(cof, self.random_point(rnd))
            if P is not None: return P

    def compress(self, P):                             #  6.9
        if P[0] == 0: return 0
        return (P[0] & ~1) | self.tr(self.mul(P[1], self.inv(P[0])))
    def decompress(self, c):                           #  6.10
        if c == 0: return (0, self.sqrt(self.B))
        k = c & 1; x = c & ~1
        if self.tr(x) != self.A: x |= 1
        w = self.mul(self.sqr(x), x) ^ (self.sqr(x) if self.A else 0) ^ self.B
        z = self.quadratic(1, self.mul(w, self.inv(self.sqr(x))))
        if z is None: return None
        return (x, self.mul(z if self.tr(z) == k else z ^ 1, x))

    def L(self): return self.n.bit_length()
    def h_of(self, H, LH):                             #  5.9, і крок 7 розділу 12: h = 0 -> h = 1
        h = H & ((1 << min(self.m, LH)) - 1)
        return h or 1
    def to_int(self, y): return y & ((1 << (self.L() - 1)) - 1)     #  5.8
    def public(self, d): return self.neg(self.times(d, self.P))    #  9.2: Q = -dP
    def sign(self, d, H, LH, e):                       #  11, 12; None там, де стандарт бере інше e
        R = self.times(e, self.P)
        if R is None or R[0] == 0: return None
        r = self.to_int(self.mul(self.h_of(H, LH), R[0]))
        s = (e + d * r) % self.n
        return (r, s) if r and s else None
    def key_ok(self, Q):                               #  10.1
        return Q is not None and max(Q).bit_length() <= self.m and self.on_curve(Q) and self.times(self.n, Q) is None
    def verify(self, Q, H, LH, r, s):                  #  13, кроки 8 - 15
        if not (0 < r < self.n and 0 < s < self.n): return False
        R = self.add(self.times(s, self.P), self.times(r, Q))
        if R is None: return False                     #  у O немає координати x
        return self.to_int(self.mul(self.h_of(H, LH), R[0])) == r

#  приклад Б.2 (оптимальний нормальний базис, m = 173, A = 0, перша крива таблиці Г.2)
B2 = dict(B=0x043D7E139319F43BA00944915740E1E6651B06E278C7, n=0x800000000000000000000189B4E67606E3825BB2831,
          P=(0x1D26E5282C2647E1B0327CB4F6087932A0A1F006A89F, 0x0322218E4551CF8F6E3345644A10B2408F5DF19EC2C7),
          d=0x49FF09C848613AEA23699F78C960D5174617311ADCC,
          Q=(0x16C1FF796B32D6D2FC83CA9530B368B322F7874B2D01, 0x1F253334197826B6ADAE44EDEAA7EA281D1C5E597A37),
          H=0x2A681ECE118389B27A108137187EA862117EF1484289470ECAC802C5A651FDA8,
          r=0x477ECC260F390FB6D0AE4AE3B7A78120F8EC458EF9A, s=0x472EA56AE478F95F1EC9F628FF43857E168B50FB819)

def onb(out):
    """Оптимальний нормальний базис: арифметики цього базису тут немає, тому очікувані значення - лише з прикладу Б.2
    і з властивостей, які випливають з тексту (5.3: одиничний елемент - рядок з m одиниць)"""
    b = B2; Q = "%X %X" % b["Q"]; ones = (1 << 173) - 1
    out.append("onb 173onb 0 %X %X %X %X" % (b["B"], b["n"], b["P"][0], b["P"][1]))
    out.append("pub 173onb %X %s Б.2:відкритий_ключ" % (b["d"], Q))
    out.append("key 173onb %s OK Б.2:відкритий_ключ" % Q)
    out.append("key 173onb %X %X ERR 10.1.3:не_на_кривій" % (b["Q"][0], b["Q"][1] ^ 2))
    for H, ok, why in ((b["H"], True, "Б.2:приклад_стандарту"), (b["H"] ^ 1 << 173, True, "5.9:розряд_m_геш-коду_не_враховується"),
                       (b["H"] ^ 1 << 255, True, "5.9:старший_розряд_геш-коду_не_враховується"), (b["H"] ^ 1 << 172, False, "5.9:змінено_розряд_m-1_геш-коду"),
                       (b["H"] ^ 1, False, "5.9:змінено_розряд_0_геш-коду")):
        out.append("ver 173onb %s 256 %X %X %X %s %s" % (Q, H, b["r"], b["s"], "OK" if ok else "ERR", why))
    out.append("ver 173onb %s 256 %X %X %X ERR 5.11:r_і_s_переставлено" % (Q, b["H"], b["s"], b["r"]))
    out.append("eqv 173onb %X 256 %X 0 OK 13.8,5.3:h=0_як_одиничний_елемент_(m_одиниць)" % (b["d"], ones))
    out.append("eqv 173onb %X 256 0 %X OK 12.7,5.3:підпис_для_h=0_дійсний_для_одиничного_елемента" % (b["d"], ones | 1 << 200))
    out.append("eqv 173onb %X 256 1 0 ERR 5.3:рядок_0...01_в_ОНБ_не_одиничний_елемент" % b["d"])

def is_prime(n, rnd):
    if n % 2 == 0: return False
    j, k = n - 1, 0
    while j % 2 == 0: j //= 2; k += 1
    for _ in range(30):
        b = pow(rnd.randrange(2, n - 1), j, n)
        if b in (1, n - 1): continue
        for _ in range(k - 1):
            b = b * b % n
            if b == n - 1: break
        else: return False
    return True

def curves(rnd):
    out = {}
    for m in CURVES:
        c = Curve(m)
        c.P = B1["P"] if m == 163 else c.base_point(rnd)
        assert is_prime(c.n, rnd) and c.on_curve(c.P) and c.times(c.n, c.P) is None, "крива %d" % m
        out[m] = c
    c = out[163]
    assert c.public(B1["d"]) == B1["Q"] and c.h_of(B1["H"], 256) == B1["h"], "приклад Б.1: ключ, геш-код"
    assert c.sign(B1["d"], B1["H"], 256, B1["e"]) == (B1["r"], B1["s"]), "приклад Б.1: підпис"
    assert c.verify(B1["Q"], B1["H"], 256, B1["r"], B1["s"]), "приклад Б.1: перевіряння"
    return out

def X(v): return "%X" % v

def vectors():
    rnd = random.Random(4145)
    cs = curves(rnd)
    out = []
    def ver(c, Q, LH, H, r, s, ok, why): out.append("ver %d %s %s %d %s %s %s %s %s" % (c.m, X(Q[0]), X(Q[1]), LH, X(H), X(r), X(s), "OK" if ok else "ERR", why))
    for m, c in cs.items():
        out.append("curve %d %s %d %s %s %s %s" % (m, ",".join(map(str, c.ks)), c.A, X(c.B), X(c.n), X(c.P[0]), X(c.P[1])))
    c = cs[163]
    ver(c, B1["Q"], 256, B1["H"], B1["r"], B1["s"], True, "Б.1:приклад_стандарту")
    out.append("pub 163 %s %s %s Б.1:відкритий_ключ" % (X(B1["d"]), X(B1["Q"][0]), X(B1["Q"][1])))
    out.append("eqv 163 %s 256 1 0 OK 13.8:у_поліноміальному_базисі_h=0_як_рядок_0...01" % X(B1["d"]))
    out.append("eqv 163 %s 256 2 0 ERR 13.8" % X(B1["d"]))
    onb(out)

    for m, c in cs.items():
        n, Lm = c.n, c.L() - 1
        d = rnd.randrange(1, n); Q = c.public(d)
        def signed(H, LH):
            while True:
                sig = c.sign(d, H, LH, rnd.randrange(1, n))
                if sig: return sig
        #  9.1, 9.2, 10.2: особистий ключ 0 < d < n, Q = -dP
        out.append("pub %d %s %s %s 9.2:Q=-dP" % (m, X(d), X(Q[0]), X(Q[1])))
        out.append("pub %d 1 %s %s 9.2:d=1,Q=-P" % (m, X(c.neg(c.P)[0]), X(c.neg(c.P)[1])))
        out.append("pub %d %s %s %s 9.2:d=n-1,Q=P" % (m, X(n - 1), X(c.P[0]), X(c.P[1])))
        for bad, why in ((0, "9.1:d=0"), (n, "4:d=n"), (n + 1, "4:d>n")):
            out.append("pub %d %s ERR ERR %s" % (m, X(bad), why))
        #  10.1: відкритий ключ
        T = (0, c.sqrt(c.B))                            #  єдина точка порядку 2 (В.7)
        out.append("key %d %s %s OK 10.1:правильний_ключ" % (m, X(Q[0]), X(Q[1])))
        out.append("key %d 0 0 ERR 10.1.2:Q=O" % m)
        out.append("key %d %s %s ERR 10.1.3:не_на_кривій" % (m, X(Q[0]), X(Q[1] ^ 2)))
        out.append("key %d %s %s ERR 10.1.1:координата_поза_полем" % (m, X(Q[0] | 1 << m), X(Q[1])))
        out.append("key %d %s %s ERR 10.1.4:точка_порядку_2" % (m, X(T[0]), X(T[1])))
        Q2 = c.add(Q, T)
        assert c.on_curve(Q2) and c.times(n, Q2) == T
        out.append("key %d %s %s ERR 10.1.4:точка_порядку_2n" % (m, X(Q2[0]), X(Q2[1])))
        #  6.9, 6.10: стискання й відновлення
        out.append("cmp %d %s %s %s 6.9" % (m, X(Q[0]), X(Q[1]), X(c.compress(Q))))
        out.append("cmp %d %s %s %s 6.9:протилежна_точка" % (m, X(Q[0]), X(Q[0] ^ Q[1]), X(c.compress(c.neg(Q)))))
        assert c.decompress(c.compress(Q)) == Q and c.decompress(c.compress(c.neg(Q))) == c.neg(Q)
        out.append("dec %d %s %s %s 6.10" % (m, X(c.compress(Q)), X(Q[0]), X(Q[1])))
        while True:
            x = rnd.getrandbits(m) & ~1
            if c.decompress(x) is None: break
        out.append("dec %d %s ERR ERR 6.10.5:рівняння_без_розв'язку" % (m, X(x)))
        out.append("dec %d %s ERR ERR 5.3:поза_полем" % (m, X(c.compress(Q) | 1 << m)))

        for LH in (256, 384, 512):
            k = min(m, LH)
            H = rnd.getrandbits(LH) | 1 << (LH - 1) | 1 << (k - 1)
            r, s = signed(H, LH)
            ver(c, Q, LH, H, r, s, True, "13:правильний_підпис")
            #  5.9: з геш-коду беруться k = min(m, LH) молодших розрядів
            ver(c, Q, LH, H ^ 1, r, s, False, "5.9:змінено_розряд_0_геш-коду")
            ver(c, Q, LH, H ^ 1 << (k - 1), r, s, False, "5.9:змінено_розряд_k-1_геш-коду")
            if LH > m:
                ver(c, Q, LH, H ^ 1 << m, r, s, True, "5.9:розряд_m_геш-коду_не_враховується")
                ver(c, Q, LH, H ^ 1 << (LH - 1), r, s, True, "5.9:старший_розряд_геш-коду_не_враховується")
                ver(c, Q, LH, H & ((1 << m) - 1), r, s, True, "5.9:геш-код_без_розрядів_вище_m")
            #  12.7, 13.8: h = 0 замінюється на h = 1
            zero = (rnd.getrandbits(LH) >> k << k) | (1 << (LH - 1) if LH > m else 0)
            r0, s0 = signed(1, LH)
            ver(c, Q, LH, zero, r0, s0, True, "13.8:h=0_як_h=1,підпис_для_h=1")
            ver(c, Q, LH, 0, r0, s0, True, "13.8:нульовий_геш-код,підпис_для_h=1")
            ver(c, Q, LH, 2, r0, s0, False, "13.8:h=2_не_h=1")
            r1, s1 = signed(zero, LH)
            ver(c, Q, LH, 1, r1, s1, True, "12.7:підпис_для_h=0_дійсний_для_h=1")
            ones = (1 << LH) - 1
            r2, s2 = signed(ones, LH)
            ver(c, Q, LH, ones, r2, s2, True, "5.9:геш-код_з_самих_одиниць")
        LH = 256; H = rnd.getrandbits(LH); r, s = signed(H, LH)
        #  13.10, 13.11: 0 < r < n, 0 < s < n; числа не зводяться за модулем n
        for rr, ss, why in ((0, s, "13.10:r=0"), (r, 0, "13.11:s=0"), (n, s, "13.10:r=n"), (r, n, "13.11:s=n"), (r + n, s, "13.10:r+n"),
                            (r, s + n, "13.11:s+n"), (r, n - s, "13:n-s"), (r ^ 1, s, "13.15:змінено_r"), (r, s ^ 1, "13.15:змінено_s"),
                            (s, r, "5.11:r_і_s_переставлено")):
            ver(c, Q, LH, H, rr, ss, False, why)
        #  5.8: r має не більше L(n) - 1 розрядів
        big = (1 << Lm) | (r & ((1 << (Lm - 8)) - 1))
        if big < n: ver(c, Q, LH, H, big, s, False, "5.8:r_з_розрядом_L(n)-1")
        ver(c, Q, LH, H, n - 1, s, False, "5.8:r=n-1")
        #  13.12: sP + rQ = O, коли s = rd mod n; у точки O немає координати x
        ver(c, Q, LH, H, r, r * d % n, False, "13.12:sP+rQ=O")
        ver(c, Q, LH, H, 1, d, False, "13.12:sP+rQ=O,r=1")
        #  інший ключ, підпис чужим ключем
        d2 = rnd.randrange(1, n)
        ver(c, c.public(d2), LH, H, r, s, False, "13:інший_відкритий_ключ")
        ver(c, c.neg(Q), LH, H, r, s, False, "13:ключ_-Q")
        #  підпис робить бібліотека, перевіряє цей файл
        for H in (rnd.getrandbits(256), 0, 1, (1 << 256) - 1, rnd.getrandbits(256) >> m << m if m < 256 else 1 << 255):
            out.append("sig %d %s 256 %s" % (m, X(d), X(H)))
        out.append("sig %d %s 384 %s" % (m, X(d), X(rnd.getrandbits(384))))
        out.append("sig %d %s 512 %s" % (m, X(d), X(rnd.getrandbits(512) | 1 << 511)))
    print("\n".join(out))

def check():
    cs = curves(random.Random(4145))
    good = bad = 0
    for line in sys.stdin:
        w = line.split()
        if not w or w[0] != "sig":
            if line.strip(): print(line.rstrip())
            continue
        c = cs[int(w[1])]
        d, LH, H, r, s = int(w[2], 16), int(w[3]), int(w[4], 16), int(w[5], 16), int(w[6], 16)
        ok = 0 < r < 1 << (c.L() - 1) and c.verify(c.public(d), H, LH, r, s)
        good += ok; bad += not ok
        if not ok: print("FAIL підпис бібліотеки не проходить перевіряння за стандартом: крива %s, геш-код %s" % (w[1], w[4]))
    print("підписи бібліотеки, перевірені за стандартом: %d passed, %d failed" % (good, bad))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(vectors() if sys.argv[1:] == ["vectors"] else check())
