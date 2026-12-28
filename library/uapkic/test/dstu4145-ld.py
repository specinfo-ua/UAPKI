#!/usr/bin/env python3
"""
ДСТУ 4145-2002: довжина цифрового підпису LD (5.7, 5.10, 5.11, крок 3 розділу 13) - на рівні методу
VERIFY бібліотеки uapki, де підпис є рядком октетів, а не парою чисел.

    python3 dstu4145-ld.py <каталог з libuapki і libuapkic>

Підпис робить dstu4145-ref.py (незалежно від бібліотеки) на кривій M163 з додатка Г і базовій точці,
яку бібліотека має для цієї кривої; геш-код (ДСТУ 7564, 256 бітів) рахує uapkic.
Код завершення 0, якщо всі результати - як вимагає стандарт.
"""
import base64, ctypes, glob, importlib.util, json, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ref", os.path.join(HERE, "dstu4145-ref.py"))
ref = importlib.util.module_from_spec(spec); spec.loader.exec_module(ref)

P = ctypes.c_void_p
class BA(ctypes.Structure): _fields_ = [("buf", ctypes.POINTER(ctypes.c_ubyte)), ("len", ctypes.c_size_t)]

def lib(folder, name):
    pattern = name + ".dll" if os.name == "nt" else "lib%s.*" % name
    return ctypes.CDLL(sorted(glob.glob(os.path.join(folder, "**", pattern), recursive=True) + glob.glob(os.path.join(folder, pattern)))[0])

def der(tag, body): return bytes([tag]) + (bytes([len(body)]) if len(body) < 128 else bytes([0x81, len(body)])) + body
def oid(text):
    a = [int(x) for x in text.split(".")]; out = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        s = bytes([v & 127]); v >>= 7
        while v: s = bytes([v & 127 | 128]) + s; v >>= 7
        out += s
    return der(6, out)

def main():
    c = lib(sys.argv[1], "uapkic"); u = lib(sys.argv[1], "uapki")
    c.ec_alloc_default.restype = P; c.ba_alloc_from_uint8.restype = P
    u.process.restype = P; u.process.argtypes = [ctypes.c_char_p]; u.json_free.argtypes = [P]
    def data(p): b = ctypes.cast(p, ctypes.POINTER(BA)).contents; return ctypes.string_at(b.buf, b.len)
    def call(method, **params):
        p = u.process(json.dumps({"method": method, "parameters": params}).encode())
        j = json.loads(ctypes.string_at(p).decode()); u.json_free(p)
        return j["errorCode"], j.get("result", {})
    b64 = lambda b: base64.b64encode(b).decode()

    e, _ = call("INIT", offline=True)
    if e: print("INIT", e); return 2

    #  базова точка, яку бібліотека має для M163 (у стандарті її немає); що це точка порядку n на кривій додатка Г,
    #  перевіряє dstu4145-ref.py
    rnd = random.Random(163)
    cv = ref.Curve(163)
    out = [P() for _ in range(7)]; ft = ctypes.c_int()
    ctx = P(c.ec_alloc_default(1))
    assert c.ec_get_params(ctx, ctypes.byref(ft), *[ctypes.byref(x) for x in out]) == 0
    px, py = data(out[5]), data(out[6])
    cv.P = next(pt for pt in ((int.from_bytes(px, o), int.from_bytes(py, o)) for o in ("little", "big")) if cv.on_curve(pt))
    assert cv.times(cv.n, cv.P) is None

    msg = b"DSTU 4145, LD"
    h = P(); assert c.hash(1, P(c.ba_alloc_from_uint8(msg, len(msg))), ctypes.byref(h)) == 0
    H = int.from_bytes(data(h), "little")              #  геш-код як число: перший октет - молодший
    d = rnd.randrange(1, cv.n); Q = cv.public(d)
    alg = der(0x30, oid("1.2.804.2.1.1.1.1.3.1.1") + der(0x30, oid("1.2.804.2.1.1.1.1.3.1.1.2.0")))
    spki = der(0x30, alg + der(3, b"\0" + der(4, cv.compress(Q).to_bytes(21, "little"))))

    def verify(sig):
        e, r = call("VERIFY", signature={"bytes": b64(sig), "content": b64(msg)}, signParams={"signAlgo": "1.2.804.2.1.1.1.1.3.6.1"}, signerPubkey={"spki": b64(spki)})
        return e == 0 and r.get("statusSignature") == "VALID"
    def signed(limit):
        while True:
            sig = cv.sign(d, H, 256, rnd.randrange(1, cv.n))
            if sig and max(sig) < limit: return sig
    def D(r, s, half): return r.to_bytes(half, "little") + s.to_bytes(half, "little")     #  5.10: D = S || R, R - молодша половина

    r, s = signed(cv.n)
    assert cv.verify(Q, H, 256, r, s)
    small = signed(1 << 160)                           #  r і s, що вміщаються у 20 октетів
    cases = [
        ("5.10: LD = 336 = 2 * 168, найменше кратне 16, не менше 2L(n) = 326", D(r, s, 21), True),
        ("5.10: LD = 352, r і s доповнено нулями", D(r, s, 22), True),
        ("5.10: LD = 512, r і s доповнено нулями", D(r, s, 32), True),
        ("13.3: LD не кратне 16 - до підпису дописано нульовий октет", D(r, s, 21) + b"\0", False),
        ("13.3: LD не кратне 16 - до підпису дописано довільний октет", D(r, s, 21) + b"\xA5", False),
        ("13.3: LD = 320 < 2L(n) = 326, хоча r і s вміщаються", D(*small, 20), False),
        ("5.10: той самий підпис з LD = 336", D(*small, 21), True),
        ("5.11: r і s переставлено", D(s, r, 21), False),
        ("13.3: порожній підпис", b"", False),
        ("13.3: підпис з двох октетів", b"\1\1", False),
        ("13: змінено молодший розряд r", D(r ^ 1, s, 21), False),
    ]
    bad = 0
    for name, sig, expected in cases:
        got = verify(sig)
        if got != expected: bad += 1
        print("%-4s %s: %s" % ("ok" if got == expected else "FAIL", name, "дійсний" if got else "недійсний"))
    print("%d passed, %d failed" % (len(cases) - bad, bad))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
