#!/usr/bin/env python3
"""DSTU 7564:2014 (Kupyna) written straight from the text of the standard, independently of uapkic.

    python3 dstu7564-ref.py [--long] > dstu7564-edge.txt

Implements clause 6 (iteration, IV, R), clause 7 (padding of a message of N bits), clause 8
(kappa, eta, pi', tau, psi), annex A (substitutions) and annex V (the MAC mode).  Before printing
anything it reproduces the examples of annexes B and V, so a wrong line here cannot pass unnoticed.

A line of the output: "hash" or "kmac", the length of the result in octets, the length of the
message in octets, the result.  The message is 00 01 02 ... (octet i is i mod 256), the key of
the MAC is n-1 ... 01 00 - as in the examples of the standard.  --long adds the message of 2^29
octets (N = 2^32 bits, the fifth octet of the length field); it takes about 12 minutes.
"""
import sys

# annex A: pi0..pi3 (the same four substitutions are printed in DSTU 8845:2019, annex B)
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

V = (0x01, 0x01, 0x05, 0x01, 0x08, 0x06, 0x07, 0x04)        # 8.5
MASK = (1 << 64) - 1

def gf_mul(a, b):                                           # GF(2^8), x^8 + x^4 + x^3 + x^2 + 1 (8.5)
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
        b >>= 1
    return r

# A column is a 64-bit number, row 0 is its least significant octet (8.1, 8.2).
# COL[i][x]: what the octet x of row i gives to its column after pi' (8.3) and psi (8.5):
# row k of the result is (V >>> k)[i] * pi_(i mod 4)[x].
COL = [[sum(gf_mul(V[(i - k) % 8], PI[i % 4][x]) << (8 * k) for k in range(8)) for x in range(256)]
       for i in range(8)]

def shifts(c):                                              # 8.4
    return (0, 1, 2, 3, 4, 5, 6, 7 if c == 8 else 11)

def rounds(c):                                              # table 8.1
    return 10 if c == 8 else 14

def sub_shift_mix(g):                                       # psi . tau . pi'
    c, sh = len(g), shifts(len(g))
    return [COL[0][g[(j - sh[0]) % c] & 0xFF] ^ COL[1][g[(j - sh[1]) % c] >> 8 & 0xFF]
            ^ COL[2][g[(j - sh[2]) % c] >> 16 & 0xFF] ^ COL[3][g[(j - sh[3]) % c] >> 24 & 0xFF]
            ^ COL[4][g[(j - sh[4]) % c] >> 32 & 0xFF] ^ COL[5][g[(j - sh[5]) % c] >> 40 & 0xFF]
            ^ COL[6][g[(j - sh[6]) % c] >> 48 & 0xFF] ^ COL[7][g[(j - sh[7]) % c] >> 56]
            for j in range(c)]

def t_xor(g):                                               # T(+) of clause 8, kappa is 8.2
    c = len(g)
    for v in range(rounds(c)):
        g = sub_shift_mix([g[j] ^ (j << 4) ^ v for j in range(c)])
    return g

def t_add(g):                                               # T+ of clause 8, eta is 8.2
    c = len(g)
    for v in range(rounds(c)):
        g = sub_shift_mix([(g[j] + (0x00F0F0F0F0F0F0F3 | (((c - 1 - j) << 4) ^ v) << 56)) & MASK for j in range(c)])
    return g

def columns(block):
    return [int.from_bytes(block[i:i + 8], "little") for i in range(0, len(block), 8)]

def octets(g):
    return b"".join(x.to_bytes(8, "little") for x in g)

def pad(msg, nbits, l):                                     # clause 7
    d = (-nbits - 97) % l
    out = bytearray((nbits + 1 + d + 96) // 8)
    out[:(nbits + 7) // 8] = msg[:(nbits + 7) // 8]
    if nbits % 8:
        out[nbits // 8] &= 0xFF00 >> (nbits % 8)
    out[nbits // 8] |= 0x80 >> (nbits % 8)
    out[-12:] = nbits.to_bytes(12, "little")
    return bytes(out)

def kupyna(n, msg, nbits=None):                             # clause 6; n is the length of the result in bits
    l = 512 if n <= 256 else 1024
    data = pad(msg, 8 * len(msg) if nbits is None else nbits, l)
    h = columns(bytes([0x40 if l == 512 else 0x80]) + bytes(l // 8 - 1))    # IV = 1 << 510, 1 << 1023
    known = {}                                              # T+(m) of the blocks already seen
    for i in range(0, len(data), l // 8):
        block = data[i:i + l // 8]
        m = columns(block)
        if block not in known:
            known[block] = t_add(m)
        h = [a ^ b ^ c for a, b, c in zip(t_xor([a ^ b for a, b in zip(h, m)]), known[block], h)]
    return octets([a ^ b for a, b in zip(t_xor(h), h)])[-n // 8:]

def kmac(key, msg):                                         # annex V: H(Pad(K) || Pad(M) || ~K)
    n = 8 * len(key)
    l = 512 if n <= 256 else 1024
    return kupyna(n, pad(key, n, l) + pad(msg, 8 * len(msg), l) + bytes(b ^ 0xFF for b in key))

def message(length):
    return bytes(i & 0xFF for i in range(length))

def mac_key(length):
    return bytes(range(length - 1, -1, -1))

def check(got, expected):
    assert got.hex().upper() == expected.replace(" ", ""), (got.hex().upper(), expected)

# ---- the examples of annex B: the transformations of a block 00 01 02 ... (OUTPUT of each trace)
check(octets(t_xor(columns(message(64)))),
      "20A066016C8DAA5AA2ACA450D21F2796FBDC2E0CC452AF0AAF67E27A0755CB32"
      "718C2C7909201D3E7A3F256234C80B70D51AE3936DB26CF56E1F1BA8A0A7E1C0")
check(octets(t_add(columns(message(64)))),
      "2D6F3A8E12F162AEC3F76E0402575068671824EF72FEA1CD7D71FD4D8E6A27A1"
      "0C2BA7EBF31C277F91DD384731025A8DF3013049279CF47251B2434F2632F00A")
check(octets(t_xor(columns(message(128)))),
      "604B9DCF7EAA578594D183EEF2DD97A32C111C8170C0A5086A08C9E428811132"
      "31BEC7B71D0EE31DE8363B4AA6AF890BDEEE5C96663A44383A40093060E76515"
      "2DEBECD25B8342C4EF4E750FC3F4814FA9E1D11FE7F6F8CF3272E7E1614F91AD"
      "6F01F728D8DBBE1F2AC197771E378F8DD7D131327BF1A943A955F1F7C832ADF3")
check(octets(t_add(columns(message(128)))),
      "36575D993036AFDEB2654C1E13660A9D4F0E105CA2336F2BB3690045259A1A9D"
      "3F248507C342A70B42F74981ECE46DD05E1D309F774E1ED213247CC821461673"
      "C7419AE12B9361F32C7538C15909B197E20F9E09DD28CDD4D7C234DBDB479318"
      "A258A7180B1833178A20FCFE05A6064FD7B1EA9607995E98D90D2D55DCF72F5F")

# ---- the examples of annex B: n, N in bits, the message when it is not 00 01 02 ..., the hash value
EXAMPLES = (
    (256, 512, None, "08F4EE6F1BE6903B324C4E27990CB24EF69DD58DBE84813EE0A52F6631239875"),
    (256, 1024, None, "0A9474E645A7D25E255E9E89FFF42EC7EB31349007059284F0B182E452BDA882"),
    (256, 2048, None, "D305A32B963D149DC765F68594505D4077024F836C1BF03806E1624CE176C08F"),
    (256, 8, "FF", "EA7677CA4526555680441C117982EA14059EA6D0D7124D6ECDB3DEEC49E890F4"),
    (256, 760, None, "1075C8B0CB910F116BDA5FA1F19C29CF8ECC75CAFF7208BA2994B68FC56E8D16"),
    (256, 0, None, "CD5101D1CCDF0D1D1F4ADA56E888CD724CA1A0838A3521E7131D4FB78D0F5EB6"),
    (256, 510, None, "875C0023DAA0C077809FDD6A9672B49E03903BFF98EBE48740AE998C7BE3851E"),
    (256, 655, None, "4237D7DE1A00C4CC8037EDE9C54BA60D1C705CD1495DE19E5245BF3509DB59CE"),
    (48, 512, None, "2F6631239875"),
    (512, 512, None, "3813E2109118CDFB5A6D5E72F7208DCCC80A2DFB3AFDFB02F46992B5EDBE536B"
                     "3560DD1D7E29C6F53978AF58B444E37BA685C0DD910533BA5D78EFFFC13DE62A"),
    (512, 1024, None, "76ED1AC28B1D0143013FFA87213B4090B356441263C13E03FA060A8CADA32B97"
                      "9635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE"),
    (512, 2048, None, "0DD03D7350C409CB3C29C25893A0724F6B133FA8B9EB90A64D1A8FA93B565566"
                      "11EB187D715A956B107E3BFC76482298133A9CE8CBC0BD5E1436A5B197284F7E"),
    (512, 8, "FF", "871B18CF754B72740307A97B449ABEB32B64444CC0D5A4D65830AE5456837A72"
                   "D8458F12C8F06C98C616ABE11897F86263B5CB77C420FB375374BEC52B6D0292"),
    (512, 1536, None, "B189BFE987F682F5F167F0D7FA565330E126B6E592B1C55D44299064EF95B1A5"
                      "7F3C2D0ECF17869D1D199EBBD02E8857FB8ADD67A8C31F56CD82C016CF743121"),
    (512, 0, None, "656B2F4CD71462388B64A37043EA55DBE445D452AECD46C3298343314EF04019"
                   "BCFA3F04265A9857F91BE91FCE197096187CEDA78C9C1C021C294A0689198538"),
    (512, 510, None, "2F3BBAC98E8771D6E3B8AA30153ABC4D0C2985E91DA1B5568FD1BDD705CCAB7E"
                     "E8D95D2FC98BFA5322A241E09C896B58284C83F2488CF943E4B3DE43E05F0DEA"),
    (512, 655, None, "01B7BDA1DBA77D7379F53C2A498A390DE5E688A12BC75FEE9E010CB6FEBED3B9"
                     "C7023931C74A7B55168A15047D5E2CB78A8B5CA2F75E05E80CA398030E02C7AA"),
    (304, 1024, None, "0A8CADA32B979635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE"),
    (384, 760, None, "D9021692D84E5175735654846BA751E6D0ED0FAC36DFBC0841287DCB0B5584C7"
                     "5016C3DECC2A6E47C50B2F3811E351B8"),
    (384, 33, "0000FF0000", "B0331847CB0F28E0A7ECCBDF72386F492B8A07BD6AE6B4AF8C279F1C1E8D771C"
                           "D033917FCDFD22EB20A0C4F663C3611D"),
    (384, 1, "80", "801BA7ACEFFF771FC331690512D432EF031829EDF1705B487D90B8A333C29868"
                   "F586B377BE9C92F08D63F79277C82221"),
)
for n, nbits, msg, expected in EXAMPLES:
    check(kupyna(n, message((nbits + 7) // 8) if msg is None else bytes.fromhex(msg), nbits), expected)

# ---- the examples of annex V: the message 00 .. 1E (N = 248)
check(kmac(mac_key(32), message(31)), "B60594D56FA79BA210314C72C2495087CCD0A99FC04ACFE2A39EF669925D98EE")
check(kmac(mac_key(48), message(31)), "BEBFD8D730336F043ABACB41829E79A4D320AEDDD8D14024D5B805DA70C396FA"
                                      "295C281A38B30AE728A304B3F5AE490E")
check(kmac(mac_key(64), message(31)), "F270043C06A5C37E65D9D791C5FBFB966E5EE709F8F54019C9A55B76CA40B701"
                                      "00579F269CEC24E347A9D864614CF3ABBF6610742E4DB3BD2ABC000387C49D24")

# ---- the lines for dstu7564-edge.c
def line(kind, length, n, value):
    print(kind, n, length, value.hex().upper())

def main():
    # every length of the result (3.6: n = 8s, s = 1..64); 256 and 264 bits are the two sides of the change of l (clause 6)
    for n in range(1, 65):
        for length in (0, 52, 116):
            line("hash", length, n, kupyna(8 * n, message(length)))

    # the lengths around the block and around the place where 1 + 96 bits no longer fit (clause 7):
    # with B octets in a block the padding stays in the block of the last octets up to B - 13 of them
    for n, b in ((32, 64), (48, 128), (64, 128)):
        lengths = sorted({1, 2, b - 14, b - 13, b - 12, b - 11, b - 1, b, b + 1, 2 * b - 14, 2 * b - 13, 2 * b - 12,
                          2 * b - 1, 2 * b, 2 * b + 1, 3 * b - 13, 3 * b - 12, 3 * b, 1000})
        for length in lengths:
            line("hash", length, n, kupyna(8 * n, message(length)))
        for length in sorted({0, 1, 31, b - 14, b - 13, b - 12, b - 11, b - 1, b, b + 1, 2 * b - 13, 2 * b - 12, 2 * b, 1000}):
            line("kmac", length, n, kmac(mac_key(n), message(length)))

    if "--long" in sys.argv:
        line("hash", 1 << 29, 32, kupyna(256, message(1 << 29)))

if __name__ == "__main__":
    main()
