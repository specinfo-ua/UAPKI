#!/usr/bin/env python3
"""The examples of DSTU 8961:2019 (annexes B, V, G) as plain lines for dstu8961-kat.c.

    python3 dstu8961-vectors.py VECTORS.h > dstu8961.txt

VECTORS.h holds the values of the standard as C arrays mN_key, mN_iv, mN_F, mN_h_os, mN_m, mN_b,
mN_E, mN_kb, mN_Cc, mN_skey (N is the mode, 1..3).  A line: mode, key || iv, the public key,
the private key R3OS(F) || h (R3OS is computed here from the polynomial F of the standard), the
message, b, the ciphertext, b of the key encapsulation, its result, the key of the session.
"""
import re, sys

src = open(sys.argv[1]).read()
T = {"1": 159, "2": 192, "3": 255}

def numbers(name):
    body = re.search(r"m%s\[\d+\] = \{([^}]*)\}" % name, src).group(1)
    return [int(x) for x in re.findall(r"-?\d+", body)]

def octets(name):
    return bytes(numbers(name)).hex().upper()

def pack(bits, length):
    bits = bits + [0] * (8 * length - len(bits))
    return bytes(sum(bits[8 * i + j] << (7 - j) for j in range(8)) for i in range(length))

def r3os(f, t):
    signs = [1 if c == 1 else 0 for c in f if c != 0]
    assert len(signs) == 2 * t
    return (pack(signs, (2 * t + 7) // 8) + pack([1 if c else 0 for c in f], (len(f) + 15) // 16 * 2)).hex().upper()

for m in "123":
    p = m + "_"
    print(m, octets(p + "key") + octets(p + "iv"), octets(p + "h_os"), r3os(numbers(p + "F"), T[m]) + octets(p + "h_os"),
          octets(p + "m"), octets(p + "b"), octets(p + "E"), octets(p + "kb"), octets(p + "Cc"), octets(p + "skey"))
