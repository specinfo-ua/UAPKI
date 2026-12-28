#!/usr/bin/env python3
"""The ML-DSA test vectors of NIST (ACVP, FIPS 204) as plain lines for mldsa-kat.c.

    python3 acvp-mldsa.py DIR > mldsa.txt

DIR holds ML-DSA-keyGen.json, ML-DSA-sigGen.json, ML-DSA-sigVer.json: internalProjection.json of
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204
"""
import json, sys

def mode(group):
    if group["signatureInterface"] == "internal":
        return "mu" if group["externalMu"] else "internal"
    return "prehash" if group["preHash"] == "preHash" else "pure"

def field(value):
    return value if value else "-"

d = sys.argv[1]
for g in json.load(open(d + "/ML-DSA-keyGen.json"))["testGroups"]:
    for t in g["tests"]:
        print("KG", g["parameterSet"][-2:], t["tcId"], t["seed"], t["pk"], t["sk"])
for g in json.load(open(d + "/ML-DSA-sigGen.json"))["testGroups"]:
    for t in g["tests"]:
        m = mode(g)
        print("SG", g["parameterSet"][-2:], t["tcId"], m, field(t.get("hashAlg")).replace("none", "-"), t["sk"],
              field(t["mu"] if m == "mu" else t["message"]), field(t.get("context")),
              t["rnd"] if not g["deterministic"] else "00" * 32, t["signature"])
for g in json.load(open(d + "/ML-DSA-sigVer.json"))["testGroups"]:
    for t in g["tests"]:
        m = mode(g)
        print("SV", g["parameterSet"][-2:], t["tcId"], m, field(t.get("hashAlg")).replace("none", "-"), t["pk"],
              field(t["mu"] if m == "mu" else t["message"]), field(t.get("context")), t["signature"],
              1 if t["testPassed"] else 0)
