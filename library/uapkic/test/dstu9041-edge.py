#!/usr/bin/env python3
"""
DSTU 9041:2020 boundary cases: an independent model written from the text of the standard - curve (1), the
addition law B.4, square root 6.7, scalar multiplication 6.12, encryption (clause 11) and decryption (clause 12) -
is compared with the library.  The block cipher and the hash function come from dstu7624-ref.py and dstu7564-ref.py.

- parameters of all 20 curves: conditions of 7.1, 7.2 and 8.3, primality 6.10, the MOV condition 6.11;
- keys: the range 1 < e < n - 1, points of the wrong order, outside the curve, not reduced, the neutral point;
- encryption: every message length of every size of the field, the boundaries of the one-time key;
- decryption of ciphertexts made to reach every step of clause 12: r = 0, 1, p - 1, +-sqrt(a/d), a non-residue in
  step 4, r out of the field, points of any order, a wrong hash identifier, hash, length and padding.

The examples of annex G are used up to step 13 (Q, r, x(T), hash): their t is one block longer than table 2 and
clause 15 of DSTU 7624 give, the question is with the authority; the library follows the text.

    python3 dstu9041-edge.py <libuapkic>
"""
import ctypes, importlib.util, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

kalyna, kupyna = load('dstu7624_ref', 'dstu7624-ref.py'), load('dstu7564_ref', 'dstu7564-ref.py')

A = 2                                                           # a of curve (1): x^2 + a y^2 = d x^2 y^2 + 1
CURVES = (                                                      # l(p), 2^l(p) - p, d, n, base point (annex V)
    (256, 435, 24,
     "4000000000000000000000000000000029e26087789bc2815bdff97093543ccf",
     "91f5d0e7e2d417e3108b13b075cdc7756045f8424479fcfe8f23d27250a0883f",
     "742f27a268641c9d7ddf69892be3df3d8f9cc52260b89a4953c8379c7c0a212b"),
    (256, 587, 672,
     "3fffffffffffffffffffffffffffffffb99844ff43b7a9435320a8d19d9c043f",
     "2845cbb60a38c03d484ba09942e63d8f3d7407f17409f7f5e07e90a934d1ea17",
     "324b41de7f36bd8ae59f911eba978e5954d25ed40c1a2f944bd2d7f25d25792a"),
    (256, 923, 107,
     "400000000000000000000000000000001e1d14b6ed53005c107434a962152593",
     "62e70eab243c5cb882e35e8bb99268736430b4e7e479d97a6d978874ebe5b1b7",
     "9ce446260cb1dab3a777a255036ff042f616aa43d60150cb818989491ec015fa"),
    (256, 1299, 68,
     "4000000000000000000000000000000026ad0ce5a034e9970a0131edd7919957",
     "dabb64dc63418a9366db2ce2a3bf1a9f032a2aa3c714b98f26423a106b6b7729",
     "1261ed0b35aa220c974ec82bd3748e1e97a5f7ca982e6cf6f67b0167b8bfa1c6"),
    (256, 1539, 368,
     "40000000000000000000000000000000412e994309d80e83afa4642085233f05",
     "d9d411c794bc01f7a07dec0ecd314f8de16720623df9ba1ae4e08339e067e746",
     "cc4a085c63f3f5a59306af8b234f1dfa9a177a62922967d7250b99f797f4faf9"),
    (384, 2147, 532,
     "4000000000000000000000000000000000000000000000000af905b73674ac7d4af38c53331dc208a517dcb3f340eecf",
     "f5fc151b6264cb53a4b879aa9a1f4a5156bbf063b56aaa912617c0e4ceff15d2df497d9aef12374a22d22c3b402b2c71",
     "a9027207e88074f4afa3d44d4590dd04bafbf6ae3d321091f500c783f4707940b7f5ebdd93325c5391843f9a78526bb1"),
    (384, 3819, 168,
     "400000000000000000000000000000000000000000000000231c4f8d91a6b595eaa0789f9ccff3c7fa9f05f6c028eacf",
     "45df45f8020ca03a0de417410bda8bfb795a653450104321344efb9a1c5086b25a970ec79ed51dca9d362aff9a86f528",
     "89fd5124bbcfc2fbfa908a0a2f8d46e9a443ea0d34a8101cc28ea068c32eea2a49466ecedd25e2dabecbde0b016c8acd"),
    (384, 4283, 67,
     "400000000000000000000000000000000000000000000000169bd1b903298994262820e2a3e73b4aa252fb924d3974a1",
     "25da67a2bca7b317923bd7537e3f781e433eb28f0224070701bbdf3df0d63d26ba5409747d7ab030e2bb6fe78593c0c8",
     "20520fb9fcabb124725d8ff3ad5b2004dc296b245a1d57c689962b2a9d0eabcfd94cc4157e7cd0809055711eb35deb5a"),
    (384, 7275, 772,
     "40000000000000000000000000000000000000000000000050bfe5aee2f9642045cba3b5673ec7020317a99b7a2a7f97",
     "f108bbc769e3358598060f9c1c5eb79c6492860f58967ac7d7e50b23b21767b3d8a360c346b2aa22a801e0dd652cad2a",
     "8242f49fa453b08e85b033a3399c0eecfb57522496a9dfe1fc8423c009951649dd1ff90f9b49aa9c6e28ad374a67b632"),
    (384, 7467, 276,
     "4000000000000000000000000000000000000000000000007269fd2518a6ac30a3fa9f3931a347fa8bac4843ecf19b5f",
     "e44a4a622daa298b94a167989e99adff06180d11eaa618386d7b173c82c4c1e9822c47b7c7f5b26663c8bf3074c4762c",
     "535e607abf5739c3e5a946f9ad44c899c33bf00b04cae695080d622b28da64ca0b55ab041bf971382d956739a3aae176"),
    (512, 875, 269,
     "400000000000000000000000000000000000000000000000000000000000000028a3ce52209e2bd4952882d5574165192c46c0d0311fea6bf9fece70ee63b59f",
     "5230a1ee747050a072bd7319741586ea520388b6b53094571c821a2fc9a9e83d56665346b5db04c43e75261dbda512728faafac48ae9260a5a184e2933e3a400",
     "053a0d50cc63c9219762f451978aef214dbcfcc3a5cb5ef27124991a86b42b3a1a832724a0e6b930fdd1da2e27a540d6b675e4422c444f529c508f0bae7d0a85"),
    (512, 1827, 377,
     "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc46e59ce4cbbb6248cfe7bb582e1f490fd5f9f74433ae745efe6351254bcda5",
     "a9297ac52d51ef4745e5e558f6217b302052a39544dfe6dc04fe427850225e232bc379e11f6c51fdb0c9d0c2511bc3e945e25b9829b00c4dd92843328606adfb",
     "a51291e6175265f4c5755445cf271e51e9248c728d01cc388c3938e477f3a94c69f21873f7cb97c64ae7d33a1056b41bb0e95436f88a03555c72911f313331ef"),
    (512, 3459, 175,
     "40000000000000000000000000000000000000000000000000000000000000002dd8135044f2810d554443f2e2bd624d526c8798402ab63951bfa991e6087f7b",
     "a8b673c87778ee5d31b9a404334ab9b5a572c8eb536c2c91443f112f8961b1e1bbe4e7ac851e8aa509f0b9ad2d9c203a816b67e0796ad7ff29726d262ea957b8",
     "81177507f05f730d44d26b9d14b0ffac6558f6834314f0414a9d6a9e48608c5f08507d8273af1326abd50a49b901462f3be8005b63fc8ff851b853ff48b31b7b"),
    (512, 4475, 969,
     "4000000000000000000000000000000000000000000000000000000000000000153ed5cab52ecfb1e3832493dd7a1c06617a6790626b88dfac45d806a147b99b",
     "54123c034d18682f739a011463ee02332b35825602c853a8ede6dd1657894a47c2d6e1d2ef39dc434504051db60a690faffa10b9053e37268d3af352f18b423a",
     "ab0076944360c99551ae3ab73e24473ad55987dfd6378dd3a6d89a4b2c88576f837341d4141e791b512483b6aeed65e09f68a64ce5b3b78af16924634c2bcf13"),
    (512, 6579, 85,
     "400000000000000000000000000000000000000000000000000000000000000017f1ef80af949ecb3ac390d869e51acd0e05576a5b2f6a96416b8365c69b687b",
     "ff87729ef99568229871ac58e64867874334f44b071650877091558128573484a502da64bdbcc347084b79a4f4a895d73d47fe32d0512e0796f1788c0a3084ce",
     "0b950d70e217e95b5ad76310129d34f735ae5cdb08dc80befd144c83b9e1159726bcffde8e806c46852123673fd81541fb0cedf946e055cfaa4fbda6aaf2bc51"),
    (768, 9659, 604,
     "400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000443a2ec4a0ee2aa34439ff2239b2e0a486e21a23ccbf0266b649f83b9c234f6a0ff7785dace4c8f581d4d96c68345e43",
     "7a4301399505745d99dc7f4fc4e931300e4dc193df1e7ba1b579abde4d2e32bebfb593b148406544d16d5585df369a7af65c2d6258f48fc8c5d0e42d51ebe8b250b3b1dab47fc3698fcaaa86c62ccfe83e887850d0995a58d41471ab9285bed8",
     "8e507cb7494e04a4624223110a0fdbd63cdc40376e4786ff960b8d39b25e949c96ea40bbc4a59cb9dd902ccffee583baa7d0fce6e0d9f75742b08a13e29068e39dce12816e52fa1411d89c76476012c979d93a863268d0d096cc98ee9a894d23"),
    (768, 10923, 1590,
     "4000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002d53dc8d2f1fc7cb83e33d94852d3ee414186d796a86d35a580e5dbaccc74e280bb2c0e44353d97ce1bfd24110542dcd",
     "fdffc92ce4be1b293e4a7b2704709b63b285f97ff072a28118a7a927b695f91871c3ea91b0503fcdd0c566cc4f05dbb38589569c711a2e17db7e70fe34aa92b8e03da1e977dfc73d6743d8a487cee06b9f960116980b66630ca3af257df435bc",
     "e9b840caad47c510b54efff4785577f18308f04d91ca92838072c162e18824ba395e2902993040db7c2584db1adde382a2dfaec5ff23dd7814ab592452fc387bc032182a0dca6bc7c6c089016173824516daf4d6ad3ced3794140a11e4b2d106"),
    (768, 12963, 759,
     "40000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000019307fdf78eea1d089460a6bd798e03a0e6acefb1335695599829531a05ea69449290be0671be46140e0f45945dcb667",
     "cab4b564e23da773cbab0253493d7a3b86b3bb0e37ac4016c01fbde375dc3385047e5151f4f4f033c9b32600f1f7e6c3c1b6aa6e00f4e0919063cee8658d9bfd8c199a63aafde6e71c53782600e72ee4f6c92c75fd6af4fedf385ccb8f5ac0af",
     "c5a9126b7300c113878313ae14f28fa3f0ede0976353f8eaf1951abc09c708dfb73586a6b04cac4a243e6b3a213f1e131adf53335a05b4ef879ea145f24028c52896b383114723e0268864cd18a2ff72b6819f1e355e4baf46c4e961fc205b41"),
    (768, 15963, 1123,
     "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9e89fc12b0fa8cf0c1b7f9863b4f6be4401ce25414828c3ed6b47fde5ad47d69adb14b80f47bef0640deb581217c9c0f",
     "0a9798a3c1ef33a7eee16acbf1b82f6f44240da21e7ceac3bd619c666fa51eb25b5b4260e095ec74204fec48fe786f7ac074776d596f56fa049905b51741e9c6688951ef053661c4a4418bf874f04cb0e55cfb958731ec1019c72829776a33de",
     "41812102c2aed66f1a5e26fa0efc9cbeb5b1b506d7eedd42509975cce5309741b38321a96bd9e83c2922335ab72e25dd085fa6fc3769f583d228bf9763083826ee8d3b6c222eef6a26edd625935c85db76c111105f9673a0260d2eb28779d7a5"),
    (768, 22467, 117,
     "4000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005616fd85445e620b96ce7b9971b100de2945cf2fc4359cf343b1cd6c8c58c87b26689c5528d69695a2b88620afbf775f",
     "0ee0b664bacf7fd2f1a6403c3d496bfaa51dcd180bb32862fa937c8dfb449997de6d2edcee3490421a159a3b7031d85b2a4958541eae286a61f0cf5963d98fce7e2aff75576e803d9d1222695e233fc467f30d95b3028b4dfb33a41856ce330b",
     "48001fa5fcc83a5b1012ded30675ce30f3e1d4037f15ed8849d948badcb52412dff3a4e436b67cd9cd0a3f58c515770c9c618bb42da89ea9d3ff885d4802495f28b4b412b0c286314a8d22ef1974526a3dbe4f09e920a64bb195b4430788a246"),
)
EXAMPLES = (                                                    # annex G: curve, message, Q, r, x(T), hash; e = 25 (hex), eps = 7
    (1, "00" * 15 + "07",
     "19EB06BEA98AC21EFC739590179433B9B68DEDF3CE2F1571755616A4B3E4932F"
     "AB2DFB4ECB2A536BE738FD47BCDBC181B4D792C0BB7B12E7664FA669B6097851",
     "94B65E516E115E1491D7504065287770916401727EA6E82E128F9A9951E136BE",
     "0C2E58C96E3E9135181BCEA59972C376545B499B1B80E8F78B6FFE6ADFD69265", "BF8B8620"),
    (6, "00" * 31 + "07",
     "A1CEAAC37594B34668E9EB6990099048A60FEF7EE85A9629F4AC3F613201D2A14DE2F755199DA9CCB11BE0EC4985D752"
     "1FA6D7AD65274DE5BD21B95FD5662EC9FC6C33CE5FEAB7FA644CF06E352E2389A0939F956DD10E23DB30CDA43548EB43",
     "68DAE99E63CAEBD09A8BFCC872C26BA2D5295D8C9CC892BBFA290DC9D19E59E18818200C5E62608F7107C39954CE2F0C",
     "A7F84E927B831606F276894FF23317B908DFBF9F39AC501934EBE0287CB44DC8C98E361392A1B083E056882556C352B9", "774E8653DD48D732"),
    (11, "00" * 31 + "07",
     "E98A73BD0D40C22597796F9D20FDC4C14C7CD73814856E7E6A000605A7AC69A9815C503A457873AC974F65C2EE5713609F59A33CDC3E817E82E71B90C4E11635"
     "52DB4C4B91414C2D4ABE10DE55054BDC58C4B1B5ACA469119C48FDF10ED1280F5D0E90017F6C893FCA619BBC07BE79E504B23F7CF9AEEDC00A11BA579BDF314A",
     "235B1D790AE696A100A99424649F7929923B110145ECD5856D25769E28C6430B498510E09E640EEDB615C9EB06594B0C70E9C26EC059765E2C9A133A8AF2B229",
     "7EBA74D39CCAE3824331FD858EF35820BC5C23CFA826E20C3D4AACCEBA36030F24D33588F2AF498F6FF1860AB0CCE30C0F81AF16FF5C7CAB4C3BE90C86B0BAC9",
     "2998DB38A996757D"))

class Curve:
    def __init__(self, bits, c, d, n, x, y):
        self.p, self.d, self.n = (1 << bits) - c, d, int(n, 16)
        self.P = int(x, 16), int(y, 16)
        self.size = bits // 8
        self.lh = {256: 4, 384: 8, 512: 8, 768: 16}[bits]       # 5.7, octets
        self.lmax = {256: 25, 384: 37, 512: 53, 768: 77}[bits]  # table 1, octets
        self.block = 32 if bits <= 384 else 64                  # table 2; KW-p where the block does not divide l(p)
        self.wrapped = len(wrap(self, 0, bytes(self.size)))

    def on(self, x, y): return (x * x + A * y * y - self.d * x * x * y * y - 1) % self.p == 0

    def add(self, s, t):                                        # B.4
        p = self.p
        a = s[2] * t[2] % p; b = a * a % p; c = s[0] * t[0] % p; d = s[1] * t[1] % p
        e = self.d * c * d % p; f = b - e; g = b + e
        return (a * g * (c - A * d)) % p, (a * f * ((s[0] + s[1]) * (t[0] + t[1]) - c - d)) % p, f * g % p

    def mul(self, k, point):                                    # 6.12; None - a special point
        t = point + (1,)
        s = t if k else (1, 0, 1)
        for bit in bin(k)[3:]:
            s = self.add(s, s)
            if bit == '1': s = self.add(s, t)
        if s[2] == 0: return None
        z = pow(s[2], -1, self.p)
        return s[0] * z % self.p, s[1] * z % self.p

    def sqrt(self, v):                                          # 6.7
        p = self.p
        f = pow(v, (p - 1) // 4, p)
        u = pow(v, (p + 3) // 8, p)
        return u * pow(2, (p - 1) // 4, p) % p if f == p - 1 else u

    def encode(self, *v): return b''.join(x.to_bytes(self.size, 'big') for x in v)

def wrap(c, xt, m):
    return kalyna.kw(kalyna.Kalyna((xt % (1 << 8 * c.block)).to_bytes(c.block, 'big'), c.block), m)

def unwrap(c, xt, t):                                           # DSTU 7624, 15.3 and 15.5
    K = kalyna.Kalyna((xt % (1 << 8 * c.block)).to_bytes(c.block, 'big'), c.block)
    n, h = c.block, c.block // 2
    b, *r = kalyna.cut(t, h)
    for j in range(6 * len(r), 0, -1):
        x = K.dec(r[-1] + kalyna.xor(b, j.to_bytes(h, 'little')))
        b, r = x[:h], [x[h:]] + r[:-1]
    m = b''.join([b] + r)
    if m[-n:] != bytes(n): return None
    m = m[:-n]
    if c.size % n:
        if m != kalyna.pad(m[:c.size] + (8 * c.size).to_bytes(h, 'little'), n): return None
        m = m[:c.size]
    return m

def header(c, m, i_h=1, bits=None, h=None):                     # steps 3 - 8 of clause 11, with possible errors
    tail = (8 * len(m) if bits is None else bits).to_bytes(2, 'big') + m.rjust(c.lmax, b'\0')
    return bytes([i_h]) + (kupyna.kupyna(8 * c.lh, tail) if h is None else h) + tail

def seal(c, point, r, m1): return c.encode(r) + wrap(c, point[0], m1)

def decrypt(c, e, ct):                                          # clause 12; None - refused
    p = c.p
    if len(ct) != c.size + c.wrapped: return None
    r = int.from_bytes(ct[:c.size], 'big')
    if r >= p: return None                                      # 5.4: elements of the field are 0 ... p - 1
    if r in (0, 1) or r * r % p == A * pow(c.d, -1, p) % p: return None         # step 2
    v = (1 - r * r) * pow(A - c.d * r * r, -1, p) % p           # step 3
    if pow(v, (p - 1) // 2, p) == p - 1: return None            # step 4
    t = c.mul(e, (r, c.sqrt(v)))                                # steps 5 - 7
    m = unwrap(c, t[0], ct[c.size:])                            # steps 8, 9
    if m is None or m[0] != 1: return None                      # step 10; the library has DSTU 7564 only
    tail = m[1 + c.lh:]
    if kupyna.kupyna(8 * c.lh, tail) != m[1:1 + c.lh]: return None              # step 16
    bits = int.from_bytes(tail[:2], 'big')
    if bits % 8 or bits > 8 * c.lmax: return None               # the library works with octets; step 17 needs l(M) <= lmax
    m = tail[2:]
    if any(m[:c.lmax - bits // 8]): return None                 # step 17
    return m[c.lmax - bits // 8:]

class Library:
    def __init__(self, path):
        c = self.c = ctypes.CDLL(path)
        P = self.P = ctypes.c_void_p
        for f in ('ba_alloc_from_uint8', 'ba_get_buf', 'ba_alloc'): getattr(c, f).restype = P
        c.ba_get_len.restype = c.dstu9041_key_size.restype = c.dstu9041_max_msg_size.restype = ctypes.c_size_t
        c.ba_get_len.argtypes = c.ba_get_buf.argtypes = c.ba_free.argtypes = [P]
        c.ba_alloc_from_uint8.argtypes = [ctypes.c_char_p, ctypes.c_size_t]

    def __call__(self, name, params, *args):                    # the output or None
        c, bas = self.c, []
        for a in args: bas.append(self.P(c.ba_alloc_from_uint8(a, len(a)) if a else c.ba_alloc()))
        out = self.P()
        no_out = name == 'dstu9041_check_pubkey'
        ret = getattr(c, name)(params, *bas, *([] if no_out else [ctypes.byref(out)]))
        for b in bas: c.ba_free(b)
        if ret: return None
        if no_out: return True
        r = ctypes.string_at(c.ba_get_buf(out), c.ba_get_len(out)) if c.ba_get_len(out) else b''
        c.ba_free(out)
        return r

passed = failed = 0
def ok(what, good):
    global passed, failed
    if good: passed += 1
    else: failed += 1; print('FAIL ' + what)

def prime(n, rnd, rounds=50):                                   # 6.10
    if n % 2 == 0: return False
    j, k = n - 1, 0
    while j % 2 == 0: j //= 2; k += 1
    for _ in range(rounds):
        b = pow(rnd.randrange(2, n - 1), j, n)
        if b in (1, n - 1): continue
        for _ in range(k - 1):
            b = b * b % n
            if b == n - 1: break
        else: return False
    return True

def random_point(c, rnd):                                       # 6.9
    while True:
        u = rnd.randrange(c.p)
        if c.d * u * u % c.p == A: continue
        f = (1 - u * u) * pow(A - c.d * u * u, -1, c.p) % c.p
        if f and pow(f, (c.p - 1) // 2, c.p) == 1: return u, c.sqrt(f)

def parameters(L, k, c, rnd):
    name, p = 'curve %d: ' % k, c.p
    ok(name + 'p (7.1)', prime(p, rnd) and p % 8 == 5 and p.bit_length() == 8 * c.size)
    ok(name + 'a and d are non-residues, a != d', pow(A, (p - 1) // 2, p) == p - 1 == pow(c.d, (p - 1) // 2, p) and c.d != A)
    ok(name + 'n is prime (6.10)', prime(c.n, rnd))
    ok(name + 'base point (8.3)', c.on(*c.P) and c.P != (1, 0) and c.mul(c.n, c.P) == (1, 0))
    ok(name + 'the order of the curve is 4n', all(c.mul(2 * c.n, c.mul(2, random_point(c, rnd))) == (1, 0) for _ in range(3)))
    j = 1
    mov = True
    for _ in range(50):                                         # 6.11
        j = j * p % c.n
        mov &= j != 1
    ok(name + 'the MOV condition (6.11)', mov)
    ok(name + 'sizes', (L.c.dstu9041_key_size(k), L.c.dstu9041_max_msg_size(k)) == (c.size, c.lmax))
    for e in (2, 3, c.n - 2, c.n // 2, rnd.randrange(2, c.n - 1)):
        ok(name + 'public key of %d' % e, L('dstu9041_get_pubkey', k, c.encode(e)) == c.encode(*c.mul(e, c.P)))
    for e in (0, 1, c.n - 1, c.n, c.n + 2, (1 << 8 * c.size) - 1):
        ok(name + 'private key out of the range', L('dstu9041_get_pubkey', k, c.encode(e)) is None)
    e = c.encode(2)
    ok(name + 'private key of another length', L('dstu9041_get_pubkey', k, e[1:]) is None and L('dstu9041_get_pubkey', k, b'\0' + e) is None)
    msg, eps = b'message', c.encode(rnd.randrange(2, c.n - 1))
    ct = L('dstu9041_encrypt_eps', k, c.encode(*c.mul(5, c.P)), msg, eps)
    ok(name + 'random key and one-time key', ct == seal(c, c.mul(int.from_bytes(eps, 'big'), c.mul(5, c.P)), c.mul(int.from_bytes(eps, 'big'), c.P)[0], header(c, msg)))
    ok(name + 'generated keys', all(L('dstu9041_decrypt', k, x, L('dstu9041_encrypt', k, L('dstu9041_get_pubkey', k, x), msg)) == msg
        for x in (L('dstu9041_generate_privkey', k) for _ in range(3))))

def public_keys(L, k, c, rnd):
    name = 'curve %d: ' % k
    x, y = c.mul(rnd.randrange(2, c.n - 1), c.P)
    good = [(x, y), (x, c.p - y)]
    bad = [('the neutral point', (1, 0)), ('a point of order 2', (c.p - 1, 0)), ('a point of order 2n', (c.p - x, c.p - y)),
        ('outside the curve', (x, (y + 1) % c.p)), ('x and y exchanged', (y, x)), ('zero', (0, 0))]
    bad += [('x + p', (x + c.p, y))] if x + c.p < 1 << 8 * c.size else []
    small = next(v for v in range(2, 1000) if c.on(v, c.sqrt((1 - v * v) * pow(A - c.d * v * v, -1, c.p) % c.p)))
    sy = c.sqrt((1 - small * small) * pow(A - c.d * small * small, -1, c.p) % c.p)
    bad.append(('x is not reduced', (small + c.p, sy)))
    points = [random_point(c, rnd) for _ in range(12)]
    good += [q for q in points if c.mul(c.n, q) == (1, 0)]
    bad += [('a random point of another order', q) for q in points if c.mul(c.n, q) != (1, 0)]
    eps = c.encode(7)
    for q in good:
        ok(name + 'correct key', L('dstu9041_check_pubkey', k, c.encode(*q)) is True
           and L('dstu9041_encrypt_eps', k, c.encode(*q), b'1', eps) == seal(c, c.mul(7, q), c.mul(7, c.P)[0], header(c, b'1')))
    for what, q in bad:
        ok(name + what, L('dstu9041_check_pubkey', k, c.encode(*q)) is None and L('dstu9041_encrypt_eps', k, c.encode(*q), b'1', eps) is None)
    q = c.encode(x, y)
    for what, bad_q in (('short', q[:-1]), ('long', q + b'\0'), ('empty', b'')):
        ok(name + what + ' key', L('dstu9041_check_pubkey', k, bad_q) is None and L('dstu9041_encrypt_eps', k, bad_q, b'1', eps) is None)

def encryption(L, k, c, rnd):
    name = 'curve %d: ' % k
    e = rnd.randrange(2, c.n - 1); q = c.mul(e, c.P)
    for n in range(0, c.lmax + 2):
        msg, eps = rnd.randbytes(n), rnd.randrange(2, c.n - 1)
        expected = seal(c, c.mul(eps, q), c.mul(eps, c.P)[0], header(c, msg)) if 1 <= n <= c.lmax else None
        ct = L('dstu9041_encrypt_eps', k, c.encode(*q), msg, c.encode(eps))
        ok(name + 'encryption of %d octets' % n, ct == expected)
        if ct: ok(name + 'decryption of %d octets' % n, L('dstu9041_decrypt', k, c.encode(e), ct) == msg == decrypt(c, e, ct))
    msg = bytes(c.lmax)
    for eps in (2, c.n - 2):
        ok(name + 'one-time key %d' % eps, L('dstu9041_encrypt_eps', k, c.encode(*q), msg, c.encode(eps))
           == seal(c, c.mul(eps, q), c.mul(eps, c.P)[0], header(c, msg)))
    for eps in (0, 1, c.n - 1, c.n, (1 << 8 * c.size) - 1):
        ok(name + 'one-time key out of the range', L('dstu9041_encrypt_eps', k, c.encode(*q), msg, c.encode(eps)) is None)
    ok(name + 'one-time key of another length', L('dstu9041_encrypt_eps', k, c.encode(*q), msg, c.encode(2)[1:]) is None)

def decryption(L, k, c, rnd):
    name, p = 'curve %d: ' % k, c.p
    e = rnd.randrange(2, c.n - 1) | 1
    for e in (e, e + 1 if e + 1 < c.n - 1 else e - 1):          # an odd and an even key: e * D0 = D0 or O
        q = c.mul(e, c.P)
        eps = rnd.randrange(2, c.n - 1); r = c.mul(eps, c.P)[0]; t = c.mul(eps, q)
        cases = [('correct', seal(c, t, r, header(c, b'message')), True)]
        cases.append(('all octets of the message are zero', seal(c, t, r, header(c, bytes(c.lmax))), True))
        cases.append(('l(M) = 0', seal(c, t, r, header(c, b'')), True))
        for what, m1 in (
            ('another hash function', header(c, b'message', i_h=2)), ('no hash function', header(c, b'message', i_h=0)),
            ('hash identifier with the top bit', header(c, b'message', i_h=0x81)),
            ('wrong hash', header(c, b'message', h=bytes(c.lh))), ('l(M) is too large', header(c, b'message', bits=8 * c.lmax + 8)),
            ('the largest l(M)', header(c, b'message', bits=0xFFFF)), ('l(M) is not whole octets', header(c, b'message', bits=57)),
            ('l(M) is less than the message', header(c, b'message', bits=48)), ('nonzero padding', header(c, bytes([1]) + bytes(c.lmax - 1), bits=8)),
            ('nonzero highest bit of the padding', header(c, bytes([0x80]) + bytes(c.lmax - 1), bits=8 * (c.lmax - 1)))):
            cases.append((what, seal(c, t, r, m1), False))
        cases.append(('one more octet than the message', seal(c, t, r, header(c, b'\0message', bits=64)), True))
        root = c.sqrt(A * pow(c.d, -1, p) % p)                  # step 2: r^2 = a / d
        nonresidue = next(x for x in range(2, 100) if pow((1 - x * x) * pow(A - c.d * x * x, -1, p) % p, (p - 1) // 2, p) == p - 1)
        for what, bad_r in (('r = 0', 0), ('r = 1', 1), ('r^2 = a/d', root), ('r^2 = a/d, the other root', p - root), ('no such point', nonresidue),
                            ('r = p', p), ('r = p + 1', p + 1), ('the largest r', (1 << 8 * c.size) - 1)):
            cases.append((what, seal(c, (1, 0), bad_r, header(c, b'message')), False))
        # Points outside <P>: the standard gives them no check, T' = e R' is what it is.  r = p - 1 is D0 of order 2,
        # x(e D0) = +-1; -r is R + D0, it is decrypted only with an even e
        points = [('r = p - 1', (p - 1, 0)), ('-r', (p - r, c.sqrt((1 - r * r) * pow(A - c.d * r * r, -1, p) % p)))]
        points += [('a random point', random_point(c, rnd)) for _ in range(12)]
        for what, point in points:
            cases.append((what, seal(c, c.mul(e, point), point[0], header(c, b'message')), True))
        cases.append(('-r with the key of r', c.encode(p - r) + cases[0][1][c.size:], e % 2 == 0))
        for i, (what, ct, good) in enumerate(cases):
            expected = decrypt(c, e, ct)
            ok(name + what + ' (model)', (expected is not None) == good)
            ok(name + what, L('dstu9041_decrypt', k, c.encode(e), ct) == expected)
        ct = cases[0][1]
        for n in (0, 1, c.size, len(ct) - 1, len(ct) - c.block, len(ct) + 1, len(ct) + c.block):
            ok(name + 'length %d of the ciphertext' % n, L('dstu9041_decrypt', k, c.encode(e), (ct + bytes(c.block))[:n]) is None)
        for i in range(len(ct)):
            x = bytearray(ct); x[i] ^= 1 << rnd.randrange(8)
            ok(name + 'octet %d is changed' % i, L('dstu9041_decrypt', k, c.encode(e), bytes(x)) == decrypt(c, e, bytes(x)))
        for bad_e in (0, 1, c.n - 1, c.n):
            ok(name + 'private key out of the range', L('dstu9041_decrypt', k, c.encode(bad_e), ct) is None)
        ok(name + 'another private key', L('dstu9041_decrypt', k, c.encode(e - 1 if e > 2 else 5), ct) is None)

def main():
    if len(sys.argv) != 2: sys.exit(__doc__)
    L, rnd = Library(sys.argv[1]), random.Random(9041)
    curves = [Curve(*v) for v in CURVES]
    for k, m, q, r, xt, h in EXAMPLES:
        c, m = curves[k - 1], bytes.fromhex(m)
        t = c.mul(7, c.mul(0x25, c.P))
        ok('annex G, curve %d' % k, c.encode(*c.mul(0x25, c.P)) == bytes.fromhex(q) and c.encode(c.mul(7, c.P)[0]) == bytes.fromhex(r)
           and c.encode(t[0]) == bytes.fromhex(xt) and header(c, m)[1:1 + c.lh] == bytes.fromhex(h))
        ok('annex G, curve %d, library' % k, L('dstu9041_get_pubkey', k, c.encode(0x25)) == bytes.fromhex(q)
           and L('dstu9041_encrypt_eps', k, bytes.fromhex(q), m, c.encode(7)) == seal(c, t, int(r, 16), header(c, m)))
    for params in (0, 21, -1):
        ok('parameters %d' % params, L.c.dstu9041_key_size(params) == 0 and L.c.dstu9041_max_msg_size(params) == 0
           and L('dstu9041_get_pubkey', params, bytes(32)) is None)
    for k, c in enumerate(curves, 1): parameters(L, k, c, rnd)
    for k in (1, 7, 13, 19):                                    # one curve of every size, all steps
        for part in (public_keys, encryption, decryption): part(L, k, curves[k - 1], rnd)
    print('TOTAL: passed %d, failed %d' % (passed, failed))
    return 1 if failed else 0

if __name__ == '__main__':
    sys.exit(main())
