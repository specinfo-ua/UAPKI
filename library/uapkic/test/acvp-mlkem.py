#!/usr/bin/env python3
"""The ML-KEM test vectors of NIST (ACVP, FIPS 203) as plain lines for mlkem-kat.c.

    python3 acvp-mlkem.py DIR > mlkem.txt

DIR holds ML-KEM-keyGen.json and ML-KEM-encapDecap.json: internalProjection.json of
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203
"""
import json, sys

d = sys.argv[1]
for g in json.load(open(d + "/ML-KEM-keyGen.json"))["testGroups"]:
    for t in g["tests"]:
        print("KG", g["parameterSet"][7:], t["tcId"], t["d"] + t["z"], t["ek"], t["dk"])
for g in json.load(open(d + "/ML-KEM-encapDecap.json"))["testGroups"]:
    ps, f = g["parameterSet"][7:], g["function"]
    for t in g["tests"]:
        if f == "encapsulation":
            print("EN", ps, t["tcId"], t["ek"], t["m"], t["c"], t["k"])
        elif f == "decapsulation":
            print("DE", ps, t["tcId"], t["dk"], t["c"], t["k"])
        elif f == "encapsulationKeyCheck":
            print("EK", ps, t["tcId"], t["ek"], 1 if t["testPassed"] else 0)
        elif f == "decapsulationKeyCheck":
            print("DK", ps, t["tcId"], t["dk"], 1 if t["testPassed"] else 0)
