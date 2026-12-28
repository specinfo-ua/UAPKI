#!/usr/bin/env python3
"""The examples of DSTU 9212:2023 (annexes G, D, E, Zh) as plain lines for dstu9212-kat.c.

    python3 dstu9212-vectors.py VECTORS.h > dstu9212.txt

VECTORS.h holds the octet strings of the standard as C arrays mN_rho, mN_rho1, mN_key, mN_pk,
mN_sk, mN_ds (N is the mode, 1..4).  A line: mode, rho || rho1 || key, pk, sk, ds; the message
of the examples is 61 61 61 00.
"""
import re, sys

src = open(sys.argv[1]).read()
def octets(name):
    body = re.search(r"uint8_t %s\[\d+\] = \{([^}]*)\}" % name, src).group(1)
    return bytes(int(x) for x in re.findall(r"\d+", body)).hex().upper()

for m in "1234":
    print(m, octets("m%s_rho" % m) + octets("m%s_rho1" % m) + octets("m%s_key" % m),
          octets("m%s_pk" % m), octets("m%s_sk" % m), octets("m%s_ds" % m))
