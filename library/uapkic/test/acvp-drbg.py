#!/usr/bin/env python3
"""The HMAC_DRBG test vectors of NIST (ACVP, SP 800-90A) for SHA-512 as plain lines for drbg-kat.c.

    python3 acvp-drbg.py DIR > drbg.txt

DIR holds hmacDRBG-1.0.json: internalProjection.json of
https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/hmacDRBG-1.0

A line: number, seed material of the instantiation, steps, the output of the last step.  A step is "g" (generate
as many octets as the output has) or "r:entropy:additional" (reseed).  With prediction resistance a request
reseeds with its additional input first and then generates without it (SP 800-90A, 9.3.1, step 7).  The library
has no additional input for a request itself, so the groups without prediction resistance are left out.
"""
import json, sys

for g in json.load(open(sys.argv[1] + "/hmacDRBG-1.0.json"))["testGroups"]:
    if g["mode"] != "SHA2-512": continue
    for t in g["tests"]:
        steps = []
        for s in t["otherInput"]:
            if s["intendedUse"] == "generate" and s["additionalInput"] and not g["predResistance"]: break
            if s["entropyInput"]: steps.append("r:" + s["entropyInput"] + ":" + (s["additionalInput"] or "-"))
            if s["intendedUse"] == "generate": steps.append("g")
        else:
            print(t["tcId"], t["entropyInput"] + t["nonce"] + t["persoString"], ",".join(steps), t["returnedBits"])
