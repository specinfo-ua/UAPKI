#!/usr/bin/env python3
"""The SLH-DSA test vectors of NIST (ACVP, FIPS 205) as plain lines for slhdsa-kat.c.

    python3 acvp-slhdsa.py DIR > slhdsa.txt

DIR holds SLH-DSA-keyGen.json, SLH-DSA-sigGen.json, SLH-DSA-sigVer.json: internalProjection.json of
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205
"""
import json, sys

def name(group):
    return group["parameterSet"][len("SLH-DSA-"):]

def mode(group):
    if group["signatureInterface"] == "internal":
        return "internal"
    return "prehash" if group["preHash"] == "preHash" else "pure"

def field(value):
    return value if value else "-"

def pk_seed(sk):
    n = len(sk) // 4
    return sk[2 * n:3 * n]

d = sys.argv[1]
for g in json.load(open(d + "/SLH-DSA-keyGen.json"))["testGroups"]:
    for t in g["tests"]:
        print("KG", name(g), t["tcId"], t["skSeed"] + t["skPrf"] + t["pkSeed"], t["pk"], t["sk"])
for g in json.load(open(d + "/SLH-DSA-sigGen.json"))["testGroups"]:
    for t in g["tests"]:
        print("SG", name(g), t["tcId"], mode(g), field(t.get("hashAlg")).replace("none", "-"), t["sk"],
              field(t["message"]), field(t.get("context")),
              pk_seed(t["sk"]) if g["deterministic"] else t["additionalRandomness"], t["signature"])
for g in json.load(open(d + "/SLH-DSA-sigVer.json"))["testGroups"]:
    for t in g["tests"]:
        print("SV", name(g), t["tcId"], mode(g), field(t.get("hashAlg")).replace("none", "-"), t["pk"],
              field(t["message"]), field(t.get("context")), t["signature"], 1 if t["testPassed"] else 0)
