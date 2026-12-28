#!/usr/bin/env python3
"""DSTU 8845:2019 (Strumok) written straight from the text of the standard, independently of uapkic.

    python3 dstu8845-ref.py > dstu8845-edge.txt

Implements 7.2 (Init), 7.3 (Next), 7.4 (Strm), 7.5 (FSM), 7.6 (T: the substitutions of annex B and
the matrix) and the multiplication by alpha and by its inverse in GF(2^64) from the polynomials of
7.1 (the way annex E builds the tables of annex G), not from the tables.  Before printing anything
it reproduces the eight key streams of annex D and three of its internal states.

A line of the output: the key, the initialisation vector, the number of the first octet of the
key stream, the octets of the key stream from there on.  The standard defines everything in
64-bit words; the octets here are in the order uapkic uses: the least significant word first
(K0, IV0, Z0, ...), the least significant octet of a word first.  dstu8845-edge.c also checks
the order that 3.15 and 7.1 of the standard name (big-endian).
"""

# annex B: pi0..pi3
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

U = (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)        # 7.6
MASK = (1 << 64) - 1

def gf_mul(a, b):                                           # GF(2^8), p(y) = y^8 + y^4 + y^3 + y^2 + 1 (7.1)
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return r

def beta(e):                                                # a power of the root of p(y)
    r = 1
    for _ in range(e):
        r = gf_mul(r, 2)
    return r

# 7.1: g(z) = z^8 + b^170 z^7 + b^166 z^6 + b^2 z^5 + b^224 z^4 + b^70 z^3 + b^2; G[i] is at z^i
G = (beta(2), 0, 0, beta(70), beta(224), beta(2), beta(166), beta(170))
G0_INV = next(x for x in range(256) if gf_mul(x, G[0]) == 1)

def mul_alpha(w):                                           # 7.7, annex E: z^8 = g7 z^7 + ... + g0
    top = w >> 56
    return (w << 8 & MASK) ^ sum(gf_mul(top, G[i]) << (8 * i) for i in range(8))

def mul_alpha_inv(w):                                       # 7.8, annex E: z^-1 = (z^7 + g7 z^6 + ... + g1) / g0
    low = gf_mul(w & 0xFF, G0_INV)
    return (w >> 8) ^ low << 56 ^ sum(gf_mul(low, G[i + 1]) << (8 * i) for i in range(7))

# 7.6: octet j of w goes through pi_(j mod 4), then q_i = sum of (U >>> i)[j] * r_j
T_OF = [[sum(gf_mul(U[(j - i) % 8], PI[j % 4][x]) << (8 * i) for i in range(8)) for x in range(256)]
        for j in range(8)]

def t(w):
    return (T_OF[0][w & 0xFF] ^ T_OF[1][w >> 8 & 0xFF] ^ T_OF[2][w >> 16 & 0xFF] ^ T_OF[3][w >> 24 & 0xFF]
            ^ T_OF[4][w >> 32 & 0xFF] ^ T_OF[5][w >> 40 & 0xFF] ^ T_OF[6][w >> 48 & 0xFF] ^ T_OF[7][w >> 56])

def fsm(x, y, z):                                           # 7.5
    return (x + y & MASK) ^ z

def next_state(s, r1, r2, init=False):                      # 7.3; s[j] is the cell s_j
    s15 = mul_alpha(s[0]) ^ mul_alpha_inv(s[11]) ^ s[13]
    if init:
        s15 ^= fsm(s[15], r1, r2)
    return s[1:] + [s15], r2 + s[13] & MASK, t(r1)

def init_state(k, iv):                                      # 7.2; k[i] is K_i, iv[i] is IV_i; the state S(-33)
    n = lambda x: x ^ MASK
    if len(k) == 4:
        s = [k[3] ^ iv[0], k[2], k[1] ^ iv[1], k[0] ^ iv[2], k[3], k[2] ^ iv[3], n(k[1]), n(k[0]),
             k[3], k[2], n(k[1]), k[0], k[3], n(k[2]), k[1], n(k[0])]
    else:
        s = [k[7] ^ iv[0], k[6], k[5], k[4] ^ iv[1], k[3], k[2] ^ iv[2], k[1], n(k[0]),
             k[4] ^ iv[3], n(k[6]), k[5], n(k[7]), k[3], k[2], n(k[1]), k[0]]
    return s, 0, 0

def states(k, iv):                                          # S(-33), S(-32), ..., S(0), S(1), ...
    state = init_state(k, iv)
    for _ in range(32):
        yield state
        state = next_state(*state, init=True)
    while True:
        yield state
        state = next_state(*state)

def key_stream(k, iv, count, skip=0):                       # Z_skip, ..., Z_(skip + count - 1), 7.4
    out = []
    for i, (s, r1, r2) in enumerate(states(k, iv)):
        if i >= 33 + skip + count:
            return out
        if i >= 33 + skip:
            out.append(fsm(s[15], r1, r2) ^ s[0])

# ---- annex D: K and IV from the most significant word, as printed; Z0..Z7
K256_1, K256_2 = [1 << 63, 0, 0, 0], [0xAAAAAAAAAAAAAAAA] * 4
K512_1, K512_2 = [1 << 63] + [0] * 7, [0xAAAAAAAAAAAAAAAA] * 8
IV_1, IV_2 = [0, 0, 0, 0], [4, 3, 2, 1]
EXAMPLES = (
    (K256_1, IV_1, "e442d15345dc66ca f47d700ecc66408a b4cb284b5477e641 a2afc9092e4124b0 "
                   "728e5fa26b11a7d9 e6a7b9288c68f972 70eb3606de8ba44c aced7956bd3e3de7"),
    (K256_2, IV_1, "a7510b38c7a95d1d cd5ea28a15b8654f c5e2e2771d0373b2 98ae829686d5fcee "
                   "45bddf65c523dbb8 32a93fcdd950001f 752a7fb588af8c51 9de92736664212d4"),
    (K256_1, IV_2, "fe44a2508b5a2acd af355b4ed21d2742 dcd7fdd6a57a9e71 5d267bd2739fb5eb "
                   "b22eee96b2832072 c7de6a4cdaa9a847 72d5da93812680f2 4a0acb7e93da2ce0"),
    (K256_2, IV_2, "e6d0efd9cea5abcd 1e78ba1a9b0e401e bcfbea2c02ba0781 1bd375588ae08794 "
                   "5493cf21e114c209 66cd5d7cc7d0e69a a5cdb9f3380d07fa 2940d61a4d4e9ce4"),
    (K512_1, IV_1, "f5b9ab51100f8317 898ef2086a4af395 59571fecb5158d0b b7c45b6744c71fbb "
                   "ff2efcf05d8d8db9 7a585871e5c419c0 6b5c4691b9125e71 a55be7d2b358ec6e"),
    (K512_2, IV_1, "d2a6103c50bd4e04 dc6a21af5eb13b73 df4ca6cb07797265 f453c253d8d01876 "
                   "039a64dc7a01800c 688ce327dccb7e84 41e0250b5e526403 9936e478aa200f22"),
    (K512_1, IV_2, "cca12eae8133aaaa 528d85507ce8501d da83c7fe3e1823f1 21416ebf63b71a42 "
                   "26d76d2bf1a625eb eec66ee0cd0b1efc 02dd68f338a345a8 47538790a5411adb"),
    (K512_2, IV_2, "965648e775c717d5 a63c2a7376e92df3 0b0eb0bbd47ca267 ea593d979ae5bd39 "
                   "d773b5e5193cafe1 b0a26671d259422b 85b2aa326b280156 511ace6451435f0c"),
)
for k, iv, z in EXAMPLES:
    assert key_stream(k[::-1], iv[::-1], 8) == [int(x, 16) for x in z.split()], z

# ---- annex D.1.2 and D.2.2 (K256_1 and K512_1 with IV_2): the state at the times -32 and 0, cells 15..0, r1, r2
def state_at(k, iv, time):
    for i, (s, r1, r2) in enumerate(states(k[::-1], iv[::-1])):
        if i == time + 33:
            return " ".join("%016x" % x for x in s[::-1] + [r1, r2])

assert state_at(K256_1, IV_2, -32) == (
    "dbf63af53c00013a ffffffffffffffff 0000000000000000 ffffffffffffffff 8000000000000000 0000000000000000 "
    "ffffffffffffffff 0000000000000000 8000000000000000 ffffffffffffffff ffffffffffffffff 0000000000000004 "
    "8000000000000000 0000000000000003 0000000000000002 0000000000000000 ffffffffffffffff 14e6cc3f14e6cc3f")
assert state_at(K256_1, IV_2, 0) == (
    "ea249cb2f04184b9 f425899289129044 15166d44ef78947c 144ef0620652bed3 95055feb17a98191 f4b557b586abcf93 "
    "c97bcb951614e621 bafa8735d3bafe42 7e8d68598e2e2d97 1a492acd428ff082 ed16129b2c88905d 923058d0493b3b36 "
    "e41d6d1fb745170f 28df1e00ed7c9876 4a6066d44f152be3 886b00ba81577683 a11db1ad31be3fe5 fd6dec8a2bf298d0")
assert state_at(K512_1, IV_2, 7) == (
    "c10385d438a104d7 44f54931d2bfc58b 940103ddb03d83cf 705e07090cd663a6 8ab52cb97dd20a07 5ae0ff3921a9a295 "
    "7a50b6c128d2b5a1 cf850ae47ab01eff b0d56f843b3cb9cf 1644dd4202dd04a3 3c0bdd1b2f92ae0e 238d816187c8da42 "
    "88a6f6bfc2f96066 9370d6202e81b223 056a5661b3d9630f 63437982568378ec 64a800602abe29f5 01bb7826909d4cfb")

# ---- the lines for dstu8845-edge.c
def words(octets):
    return [int.from_bytes(octets[i:i + 8], "little") for i in range(0, len(octets), 8)]

def line(key, iv, first, count):
    assert first % 8 == 0 and count % 8 == 0
    z = key_stream(words(key), words(iv), count // 8, first // 8)
    print(key.hex().upper(), iv.hex().upper(), first, b"".join(x.to_bytes(8, "little") for x in z).hex().upper())

def octets_of(k):                                           # words from the most significant one to octets
    return b"".join(x.to_bytes(8, "little") for x in k[::-1])

PAIRS = [(octets_of(k), octets_of(iv)) for k, iv, _ in EXAMPLES] + [
    (bytes(32), bytes(32)), (bytes(64), bytes(32)),                             # all bits 0
    (b"\xFF" * 32, b"\xFF" * 32), (b"\xFF" * 64, b"\xFF" * 32),                 # all bits 1
    (bytes(range(32)), bytes(range(255, 223, -1))), (bytes(range(64)), bytes(range(255, 223, -1))),
]
for key, iv in PAIRS:
    line(key, iv, 0, 1040)                                  # 130 words: more than eight times 16 words
for key, iv in PAIRS[-2:]:
    line(key, iv, (1 << 22) - 64, 64)                       # the end of 4 MiB of the key stream
